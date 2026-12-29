# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

import base64
import json
import random
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from email.utils import parsedate_to_datetime
from enum import Enum
from http import HTTPStatus
from typing import (
    Any,
    Dict,
    List,
    Literal,
    Optional,
    TypeVar,
    Union,
    overload,
)

import cbor2
import httpx
from loguru import logger as LOG

from . import crypto
from .governance import CCF_GOV_API_VERSION, GovernanceClient
from .receipt import Receipt

CCF_TX_ID_HEADER = "x-ms-ccf-transaction-id"
CT_APPLICATION_JSON = "application/json"
CT_APPLICATION_CBOR = "application/cbor"
CT_APPLICATION_COSE = "application/cose"
CT_SCITT_RECEIPT = "application/scitt-receipt+cose"
CT_SCITT_STATEMENT = "application/scitt-statement+cose"
CT_APPLICATION_CBOR_ERROR = "application/concise-problem-details+cbor"
CBOR_ERR_TITLE_TAG = -1
CBOR_ERR_DETAIL_TAG = -2

SCITT_API_VERSION_2026_03_26 = "2026-03-26"
SCITT_API_VERSION_2027_01_31 = "2027-01-31"
SCITT_API_VERSIONS = (SCITT_API_VERSION_2026_03_26, SCITT_API_VERSION_2027_01_31)
SCITT_API_VERSION_DEFAULT = SCITT_API_VERSION_2027_01_31

# How often to ask a node whether it has caught up with a transaction yet.
NODE_CATCHUP_POLL_INTERVAL = 0.05


class MemberAuthenticationMethod(ABC):
    cert: str

    @abstractmethod
    def cose_sign(self, data: bytes, cose_headers: Optional[Dict] = None) -> bytes:
        """Generates a COSE payload for the specified request with the specified headers.

        https://microsoft.github.io/CCF/main/use_apps/issue_commands.html#signing

        :param data: The intended body for the HTTP request.
        :type data: bytes
        :param cose_headers: The headers to include in the COSE payload.
        :type cose_headers: Optional[Dict]

        :return: The full payload, with signature, to be sent to CCF.
        :rtype: bytes
        """


@dataclass
class ServiceError(Exception):
    headers: httpx.Headers
    code: str
    message: str

    def __str__(self):
        return f"{self.code}: {self.message}"


def _problem_text(value: Any) -> str:
    # RFC 9290 oltext: plain text or tag 38 [language, text, ?direction].
    if (
        isinstance(value, cbor2.CBORTag)
        and value.tag == 38
        and isinstance(value.value, (tuple, list))
        and len(value.value) in (2, 3)
    ):
        value = value.value[1]
    if not isinstance(value, str):
        raise ValueError("Expected problem detail text")
    return value


def _retry_after_seconds(value: str) -> Optional[float]:
    if value.isascii() and value.isdecimal():
        return float(value)
    try:
        return max(0, parsedate_to_datetime(value).timestamp() - time.time())
    except (ValueError, OverflowError, OSError):
        return None


SelfClient = TypeVar("SelfClient", bound="BaseClient")


# When running functional tests, we may send identical proposals that,
# if signed within the same second, they may hit the ProposalReplay
# protection error from CCF.
# We use a custom clock that can be manually advanced, same as
# implemented by CCF, to avoid sleeping for 1 second between
# identical proposals.
# Source: https://github.com/microsoft/CCF/blob/d6efe6664045968dc4f191b9ae672e686f05279b/tests/infra/clients.py#L40
class OffSettableSecondsSinceEpoch:
    offset = 0

    def count(self):
        return self.offset + int(datetime.now().timestamp())

    def advance(self, amount=1):
        LOG.info(f"Advancing clock by {amount} seconds")
        self.offset += amount


CLOCK = OffSettableSecondsSinceEpoch()


def cose_protected_headers(request_path: str, method: str):
    """
    Generate the COSE protected headers for CCF governance given a request path and HTTP method.

    :param request_path: The path of the request.
    :type request_path: str
    :param method: The method of the request.
    :type method: str

    :return: The COSE protected headers.
    :rtype: dict
    """

    cose_headers: Dict[str, Any] = {}

    # Set the created_at header to the current time
    cose_headers = {
        "ccf.gov.msg.created_at": CLOCK.count(),
    }

    # Set headers based on the request path and method
    if "state-digests/" in request_path and request_path.endswith(":update"):
        cose_headers["ccf.gov.msg.type"] = "state_digest"
    elif "state-digests/" in request_path and request_path.endswith(":ack"):
        cose_headers["ccf.gov.msg.type"] = "ack"
    elif request_path.endswith("proposals:create"):
        cose_headers["ccf.gov.msg.type"] = "proposal"
    elif "/ballots/" in request_path and ":submit" in request_path:
        pid = request_path.split("proposals/")[1].split("/")[0]
        cose_headers["ccf.gov.msg.type"] = "ballot"
        cose_headers["ccf.gov.msg.proposal_id"] = pid
    elif "proposals/" in request_path and request_path.endswith(":withdraw"):
        pid = request_path.split("proposals/")[1].split(":")[0]
        cose_headers["ccf.gov.msg.type"] = "withdrawal"
        cose_headers["ccf.gov.msg.proposal_id"] = pid
    elif "recovery/members/" in request_path and ":recover" in request_path:
        cose_headers["ccf.gov.msg.type"] = "recovery_share"

    return cose_headers


def get_content_data(body: Optional[Union[dict, str, bytes]]) -> bytes:
    """
    Get the request body from the body parameter

    :param body: The body of the request. Can be a string, bytes, or dict.
    :type body: Optional[Union[dict, str, bytes]]

    :return: The request body
    :rtype: bytes
    """

    if isinstance(body, str):
        request_body = body.encode()
    elif isinstance(body, dict):
        request_body = json.dumps(body).encode()
    elif isinstance(body, bytes):
        request_body = body
    else:
        raise ValueError(f"Invalid body type: {type(body)}")

    return request_body


class BaseClient:
    """
    Wrapper around an HTTP client, with facilities to interact with a CCF-based
    service.

    Provides support for authentication, request signing, logging, configurable
    retry conditions, etc...
    """

    url: str
    auth_token: Optional[str]
    member_auth: Optional[MemberAuthenticationMethod]
    wait_time: Optional[float]
    development: bool
    cacert: Optional[str]

    session: httpx.Client

    def __init__(
        self,
        url: str,
        *,
        auth_token: Optional[str] = None,
        member_auth: Optional[MemberAuthenticationMethod] = None,
        wait_time: Optional[float] = None,
        development: bool = False,
        cacert: Optional[str] = None,
        api_version: Optional[str] = SCITT_API_VERSION_DEFAULT,
    ):
        """
        Create a new BaseClient instance.

        auth_token:
            A bearer token for all requests made by this instance.

        member_auth:
            MemberAuthenticationMethod include A pair of certificate and private key in PEM format, used to sign requests.
            Each request that needs signing must also be given the `sign_request=True` parameter.

        wait_time:
            Initial backoff in seconds. The default is 0.1 seconds.

        development:
            If true, the TLS certificate of the server will not be verified.

        cacert:
            If set and development is False, will be used in TLS verification instead of the default bundle.

        api_version:
            The api-version query parameter sent with SCITT requests.
            Defaults to RFC 10103 (2027-01-31). Select 2026-03-26 for
            Draft 09 or None for the unversioned operations protocol.
        """

        # Even though these are passed to the httpx.Client and not used
        # directly, we save them so we can create a new Client with modified
        # settings in the `replace` method.
        self.url = url
        self.auth_token = auth_token
        self.member_auth = member_auth
        self.wait_time = wait_time
        self.development = development
        self.cacert = cacert
        self.api_version = api_version

        headers = {}
        if auth_token:
            headers["Authorization"] = "Bearer " + auth_token

        params = {}
        if api_version:
            params["api-version"] = api_version

        tls_verification: Union[str, bool] = (
            cacert if cacert is not None else not development
        )

        self.session = httpx.Client(
            base_url=url, headers=headers, params=params, verify=tls_verification
        )

        # Clients addressing one specific node, used to check how far each node
        # in the network has caught up. Created on demand, and kept so that
        # their connections are reused.
        self._node_clients: Dict[str, Any] = {}

    def replace(self: SelfClient, **kwargs) -> SelfClient:
        """
        Create a new instance with certain parameters modified. Any parameters
        that weren't specified will be inherited from the current instance.

        The accepted keyword arguments are the same as those of the constructor.
        """
        values: dict = {
            "url": self.url,
            "auth_token": self.auth_token,
            "member_auth": self.member_auth,
            "wait_time": self.wait_time,
            "development": self.development,
            "cacert": self.cacert,
            "api_version": self.api_version,
        }
        values.update(kwargs)
        return self.__class__(**values)

    def _check_target(self, target: httpx.URL) -> None:
        """Redirects and receipt URLs are used with the session's credentials."""
        base = self.session.base_url
        if target.scheme != base.scheme:
            raise ValueError(
                f"Refusing redirect to {target.scheme} URL; expected {base.scheme}"
            )
        if target.userinfo:
            raise ValueError("Refusing redirect to a URL containing credentials")
        if not target.host:
            raise ValueError("Refusing redirect to a URL without a host")

    def _resolve_redirect(self, response: httpx.Response, location: str) -> str:
        target = response.request.url.join(location)
        self._check_target(target)
        return str(target)

    def parse_response_error(self, response: httpx.Response) -> Optional[ServiceError]:
        """
        Parse the error response from the server and return a ServiceError instance.
        """
        if response.is_success or response.is_redirect:
            return None

        content_type = response.headers.get("content-type", "").split(";")[0].lower()
        try:
            if content_type in (
                CT_APPLICATION_CBOR,
                CT_APPLICATION_COSE,
                CT_SCITT_RECEIPT,
                CT_SCITT_STATEMENT,
                CT_APPLICATION_CBOR_ERROR,
            ):
                error = cbor2.loads(response.read())
                return ServiceError(
                    response.headers,
                    _problem_text(error[CBOR_ERR_TITLE_TAG]),
                    _problem_text(error[CBOR_ERR_DETAIL_TAG]),
                )
            error = response.json()["error"]
            return ServiceError(response.headers, error["code"], error["message"])
        except (cbor2.CBORDecodeError, KeyError, IndexError, TypeError, ValueError):
            # Intermediaries need not know the service's error format.
            return ServiceError(
                response.headers, f"HTTP {response.status_code}", response.reason_phrase
            )

    def _wait_before_retry(
        self, url: str, retry_after: Optional[str], backoff: float, deadline: float
    ) -> float:
        minimum = _retry_after_seconds(retry_after) if retry_after else None
        wait = max(minimum or 0, random.uniform(0.5, 1.0) * backoff)
        if time.monotonic() + wait >= deadline:
            raise ValueError(f"Too many retries for {url}")
        time.sleep(wait)
        return min(5.0, backoff * 2)

    def request(
        self,
        method,
        url,
        *,
        retry_on=[],
        initial_retry_after=None,
        sign_request=False,
        wait_for_confirmation=False,
        follow_redirects=True,
        **kwargs,
    ) -> httpx.Response:
        """
        Issue a request to the server.

        retry_on: a list of predicates on the response.
            Each predicate can be one of an HTTP status code, a pair of a status code and a error
            code or a callable that accepts a response object and returns True if the request
            should be retried. If any predicate matches, the request is retried after a short delay.

        initial_retry_after:
            Retry-After from the registration response, before the first receipt poll.

        sign_request:
            Sign the request with the member private key. A key and certificate must have been
            provided to the constructor.

        wait_for_confirmation:
            Wait for the transaction created by this request to be globally committed. If True, the
            client will wait for confirmation and raise an error if the transaction was rolled-back.
            Otherwise, any write to the key-value store caused by this request could be silently
            rolled-back.

        follow_redirects:
            If True (default), automatically follow redirect responses:
            - 302 Found: poll Location with backoff
            - 303 See Other: follow Location as GET, dropping the request body
            If False, 302 and 303 responses are returned as-is, which callers
            use where the redirect carries protocol meaning, such as the 303
            returned by POST /entries.

            307/308 responses are always followed, preserving the HTTP method
            and body. CCF uses them to redirect a write away from a backup and
            onto the primary, so they are a property of the node which happened
            to serve the request rather than part of the API contract.

        Other keyword-arguments are passed to httpx.
        """
        if sign_request:
            # Check that the request is not already signed
            if "auth" in kwargs:
                raise ValueError("Cannot use `auth` with `sign_request`")

            # Sign with COSE
            if self.member_auth:
                # Advance the clock to avoid ProposalReplay protection errors
                if self.development:
                    CLOCK.advance()

                # Get the COSE headers
                cose_headers = cose_protected_headers(url, method)

                def _get_data():
                    """Get the data to sign from the request keywords"""

                    # The data is either in `content` or `json` kwarg.
                    # We assume that other keywords used to pass the
                    # content for HTTPX requests are not used
                    # (e.g., such as the deprecated `data`).
                    content = kwargs.get("content")
                    if content:
                        content = get_content_data(content)

                    json_data = kwargs.get("json")
                    if json_data:
                        json_data = get_content_data(json_data)

                    # If both are specified, raise an error
                    if content and json_data:
                        raise ValueError("Cannot use both `content` and `json`")

                    # Return the data to sign
                    # If both are not specified, return an empty bytes string
                    # (e.g., for GET requests)
                    return content or json_data or b""

                # Sign the data
                payload = self.member_auth.cose_sign(_get_data(), cose_headers)

                # Set the request data and the content-type header
                kwargs["content"] = payload
                kwargs.setdefault("headers", {})["content-type"] = CT_APPLICATION_COSE
            else:
                raise ValueError("Cannot sign request")

        timeout = 30
        deadline = time.monotonic() + timeout
        backoff = self.wait_time or 0.1
        if initial_retry_after is not None:
            self._wait_before_retry(url, initial_retry_after, backoff, deadline)
        attempt = 1
        redirects = 0
        max_redirects = 5
        response_error = None
        while True:
            response = self.session.request(method, url, **kwargs)

            # Handle redirects (302 Found, 303 See Other, 307/308).
            # A 307/308 is CCF redirecting a write to the primary and is
            # followed even when the caller asked for redirects to be returned,
            # as it says nothing about the outcome of the request.
            redirect_statuses = (302, 303, 307, 308) if follow_redirects else (307, 308)
            if response.status_code in redirect_statuses:
                location = response.headers.get("location")
                if location:
                    if response.status_code == 302:
                        # 302 Found is used as a polling pattern (same URL).
                        backoff = self._wait_before_retry(
                            url, response.headers.get("retry-after"), backoff, deadline
                        )
                        attempt += 1
                    else:
                        redirects += 1
                        if redirects > max_redirects:
                            raise ValueError(
                                f"Too many redirects (exceeded {max_redirects})"
                            )

                    # 302/303: switch to GET and drop the request body
                    # (standard HTTP redirect semantics)
                    if response.status_code in (302, 303):
                        method = "GET"
                        kwargs.pop("content", None)
                        kwargs.pop("json", None)
                        if "headers" in kwargs:
                            kwargs["headers"].pop("Content-Type", None)
                            kwargs["headers"].pop("content-type", None)

                    url = self._resolve_redirect(response, location)
                    LOG.debug(f"Following {response.status_code} redirect to {url}")
                    continue

            log_parts = [method, url]
            if attempt > 1:
                log_parts.append(f"(attempt #{attempt})")
            log_parts.append(response.status_code)

            response_error = self.parse_response_error(response)
            if response_error is not None:
                log_parts.append(response_error.code)

            LOG.debug(" ".join(str(p) for p in log_parts))

            for code in retry_on:
                if isinstance(code, tuple):
                    if (
                        response.status_code == code[0]
                        and response_error is not None
                        and response_error.code == code[1]
                    ):
                        break
                elif callable(code):
                    if code(response):
                        break
                else:
                    if response.status_code == code:
                        break
            else:
                break

            backoff = self._wait_before_retry(
                url, response.headers.get("retry-after"), backoff, deadline
            )
            attempt += 1

        if response_error is not None:
            LOG.error(f"Request failed: {response_error.code} {response_error.message}")
            raise response_error

        if wait_for_confirmation:
            self.wait_for_confirmation(response.headers[CCF_TX_ID_HEADER])

        return response

    def wait_for_confirmation(self, tx: str):
        """
        Wait until a transaction has either been globally committed or was rolled back.

        In the latter case, an exception is raised.
        """
        response = self.get(
            "/node/tx",
            params={"transaction_id": tx},
            # A node which has not yet received the transaction reports it as
            # Unknown, which is only a definitive answer once the transaction
            # is known to exist elsewhere in the network.
            retry_on=[
                lambda r: r.is_success and r.json()["status"] in ("Pending", "Unknown")
            ],
        )

        status = response.json()["status"]
        if status != "Committed":
            raise RuntimeError(
                f"Transaction {tx} was not committed. Status is {status}"
            )

    def get_node_urls(self) -> List[str]:
        """
        Return the URL of every trusted node in the network.
        """
        nodes = self.get("/node/network/nodes").json()["nodes"]
        urls = []
        for node in nodes:
            if node.get("status") != "Trusted":
                continue
            for interface in node["rpc_interfaces"].values():
                urls.append(f"https://{interface['published_address']}")
                break
        return urls

    def _node_client(self: SelfClient, url: str) -> SelfClient:
        """
        Return a client for one specific node, reusing its connection pool.
        """
        client = self._node_clients.get(url)
        if client is None:
            # Nodes catch up with each other in a few hundred milliseconds, so
            # poll far more often than the default retry interval.
            client = self.replace(url=url, wait_time=NODE_CATCHUP_POLL_INTERVAL)
            self._node_clients[url] = client
        return client

    def wait_for_confirmation_on_all_nodes(self, tx: str):
        """
        Wait until a transaction has been applied by every trusted node.

        Only a majority of the network is needed for a transaction to commit,
        and a node which has not applied it yet keeps answering reads from its
        older state. Where requests are spread over the network by a load
        balancer, waiting for every node to catch up is what makes a read
        issued after a write actually observe that write.

        This is a no-op against a single node network, which is always
        immediately consistent with itself.
        """
        urls = self.get_node_urls()
        if len(urls) <= 1:
            return

        for url in urls:
            try:
                self._node_client(url).wait_for_confirmation(tx)
            except httpx.TransportError as e:
                # A node which cannot be reached cannot be serving reads
                # either, so it does not affect what a subsequent request
                # observes. This is expected of a node which has only just been
                # trusted and is still starting up.
                LOG.warning(f"Skipping unreachable node {url}: {e}")
                self._node_clients.pop(url, None)

    def get(self, *args, **kwargs) -> httpx.Response:
        return self.request("GET", *args, **kwargs)

    def post(self, *args, **kwargs) -> httpx.Response:
        return self.request("POST", *args, **kwargs)

    def get_historical(self, *args, retry_on=[], **kwargs):
        """
        Issue a request, retrying on codes commonly used by CCF applications to indicate that a
        historical query to the KV is in progress and needs to be retried.

        302 Found (SCRAPI v09 section 2.4.1, transaction still pending) is
        handled automatically by the request method's redirect logic.
        """
        return self.get(
            *args,
            **kwargs,
            retry_on=[
                (HTTPStatus.SERVICE_UNAVAILABLE, "TransactionNotCached"),
            ]
            + retry_on,
        )


@dataclass
class PendingSubmission:
    """
    The pending result of submitting a statement to the service.
    """

    operation_tx: str
    receipt_url: Optional[str] = field(default=None, kw_only=True)
    retry_after: Optional[str] = field(default=None, kw_only=True)


@dataclass
class Submission(PendingSubmission):
    """
    The result of submitting a statement to the service.
    """

    tx: str
    response_bytes: bytes
    is_receipt_embedded: bool

    @property
    def seqno(self) -> int:
        """Extract the sequence number from the transaction ID."""
        view, seqno = self.tx.split(".")
        return int(seqno)

    @property
    def receipt(self) -> Receipt:
        """Parse the receipt bytes and return a Receipt object."""
        if self.is_receipt_embedded:
            embedded_receipt = crypto.get_last_embedded_receipt_from_cose(
                self.response_bytes
            )
            if embedded_receipt:
                return Receipt.decode(embedded_receipt)
            raise ValueError("No embedded receipt found in COSE message header")
        return Receipt.decode(self.response_bytes)


class Client(BaseClient):
    """
    Specialization of the BaseClient, aimed at interacting with a SCITT CCF ledger instance.
    """

    def get_constitution(self) -> str:
        return self.get(
            "/gov/service/constitution",
            params={"api-version": CCF_GOV_API_VERSION},
        ).text

    def get_version(self) -> dict:
        return self.get("/version").json()

    def get_jwks(self) -> dict:
        resp = self.get("/jwks")
        resp.raise_for_status()
        return resp.json()

    def get_scitt_keys(self) -> list:
        resp = self.get(
            "/.well-known/scitt-keys", headers={"Accept": CT_APPLICATION_CBOR}
        )
        resp.raise_for_status()
        return cbor2.loads(resp.read())

    def get_scitt_key(self, kid: Union[str, bytes]) -> dict:
        raw = kid.encode() if isinstance(kid, str) else kid
        if not raw:
            raise ValueError("Empty key ID")
        # CCF's hex IDs work as-is on every version. Opaque IDs must stay
        # within a single path segment, even if they aren't UTF-8.
        if raw not in (b".", b"..") and re.fullmatch(rb"[A-Za-z0-9._~-]+", raw):
            kid = raw.decode("ascii")
        else:
            kid = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        resp = self.get(
            f"/.well-known/scitt-keys/{kid}", headers={"Accept": CT_APPLICATION_CBOR}
        )
        resp.raise_for_status()
        return cbor2.loads(resp.read())

    @staticmethod
    def _extract_tx_from_location(location: str) -> str:
        """Extract and validate the transaction ID from a Location header."""
        parts = location.rsplit("/entries/", 1)
        if len(parts) != 2:
            raise ValueError(f"Location header does not contain /entries/: {location}")
        tx = parts[1]
        if not re.fullmatch(r"[0-9]+\.[0-9]+", tx):
            raise ValueError(f"Invalid transaction ID in Location header: {tx}")
        return tx

    @staticmethod
    def _receipt_bytes(response: httpx.Response) -> bytes:
        media_type = response.headers.get("content-type", "").split(";")[0].lower()
        if not response.content or media_type not in (
            CT_APPLICATION_COSE,
            CT_SCITT_RECEIPT,
        ):
            raise ValueError(f"Expected a COSE receipt from {response.request.url}")
        return response.content

    def _post_entry(
        self, signed_statement: bytes, *, wait_for_commit: bool, accept: str
    ) -> httpx.Response:
        return self.post(
            "/entries",
            params={"waitForCommit": "true"} if wait_for_commit else None,
            headers={"Content-Type": CT_APPLICATION_COSE, "Accept": accept},
            content=signed_statement,
            # Inspect the registration response (notably Draft 09's 303).
            # request() still follows CCF primary redirects (307/308).
            follow_redirects=False,
        )

    def _register_legacy(
        self, signed_statement: bytes, *, wait_for_commit: bool
    ) -> PendingSubmission:
        """Legacy: inline receipt or a CBOR operation to poll."""
        response = self._post_entry(
            signed_statement,
            wait_for_commit=wait_for_commit,
            accept=f"{CT_APPLICATION_COSE}, {CT_APPLICATION_CBOR}",
        )
        if response.status_code == HTTPStatus.CREATED:
            tx = response.headers[CCF_TX_ID_HEADER]
            return Submission(tx, tx, self._receipt_bytes(response), False)
        if response.status_code != HTTPStatus.ACCEPTED or not response.content:
            raise ValueError(f"Expected a legacy operation, got {response.status_code}")

        operation = cbor2.loads(response.content)
        return PendingSubmission(
            operation["OperationId"], retry_after=response.headers.get("retry-after")
        )

    def _wait_for_legacy_operation(self, pending: PendingSubmission) -> str:
        response = self.get(
            f"/operations/{pending.operation_tx}",
            headers={"Accept": CT_APPLICATION_CBOR},
            initial_retry_after=pending.retry_after,
            retry_on=[
                HTTPStatus.ACCEPTED,
                HTTPStatus.TOO_MANY_REQUESTS,
                HTTPStatus.SERVICE_UNAVAILABLE,
                lambda r: r.status_code == HTTPStatus.OK
                and cbor2.loads(r.content)["Status"] == "running",
            ],
        )
        operation = cbor2.loads(response.content)
        if operation["Status"] == "failed":
            error = operation["Error"]
            raise ServiceError(
                response.headers,
                _problem_text(error[CBOR_ERR_TITLE_TAG]),
                _problem_text(error[CBOR_ERR_DETAIL_TAG]),
            )
        if operation["Status"] != "succeeded":
            raise ValueError(f"Unexpected operation status: {operation['Status']}")
        return operation["EntryId"]

    def _register_draftv9(
        self, signed_statement: bytes, *, wait_for_commit: bool
    ) -> PendingSubmission:
        """Draft 09: inline receipt or a 303 pointing at the entry."""
        response = self._post_entry(
            signed_statement, wait_for_commit=wait_for_commit, accept=CT_SCITT_RECEIPT
        )
        if response.status_code == HTTPStatus.CREATED:
            tx = response.headers[CCF_TX_ID_HEADER]
            return Submission(tx, tx, self._receipt_bytes(response), False)
        if response.status_code != HTTPStatus.SEE_OTHER:
            raise ValueError(
                f"Expected 303 See Other from POST /entries, got {response.status_code}"
            )
        target = response.request.url.join(response.headers.get("location", ""))
        tx = self._extract_tx_from_location(target.path)
        return PendingSubmission(tx, retry_after=response.headers.get("retry-after"))

    def _register_rfc10103(
        self, signed_statement: bytes, *, wait_for_commit: bool
    ) -> PendingSubmission:
        """RFC 10103: both 201 and an empty 202 identify the receipt URL."""
        response = self._post_entry(
            signed_statement,
            wait_for_commit=wait_for_commit,
            accept=f"{CT_APPLICATION_COSE}, {CT_APPLICATION_CBOR}",
        )
        location = response.headers.get("location")
        tx_header = response.headers.get(CCF_TX_ID_HEADER)
        if response.status_code not in (HTTPStatus.CREATED, HTTPStatus.ACCEPTED):
            raise ValueError(f"Unexpected POST /entries status: {response.status_code}")
        if not location or (
            response.status_code == HTTPStatus.ACCEPTED and response.content
        ):
            # Older deployments accept unknown versions as legacy writes.
            # Never retry the POST: it may already have registered the entry.
            raise ValueError(
                f"Expected RFC 10103 registration, got {response.status_code} "
                f"with Location {location!r}, transaction {tx_header!r}"
            )
        target = response.request.url.join(location)
        self._check_target(target)
        tx = self._extract_tx_from_location(target.path)
        if (
            target.path != f"/entries/{tx}"
            or target.fragment
            or (tx_header is not None and tx_header != tx)
        ):
            raise ValueError(
                f"Invalid receipt Location for transaction {tx_header!r}: {target}"
            )

        if response.status_code == HTTPStatus.CREATED:
            return Submission(
                tx, tx, self._receipt_bytes(response), False, receipt_url=str(target)
            )
        return PendingSubmission(
            tx, receipt_url=str(target), retry_after=response.headers.get("retry-after")
        )

    def _register(
        self, signed_statement: bytes, *, wait_for_commit: bool
    ) -> PendingSubmission:
        if self.api_version == SCITT_API_VERSION_2027_01_31:
            return self._register_rfc10103(
                signed_statement, wait_for_commit=wait_for_commit
            )
        if self.api_version == SCITT_API_VERSION_2026_03_26:
            return self._register_draftv9(
                signed_statement, wait_for_commit=wait_for_commit
            )
        if self.api_version is None:
            return self._register_legacy(
                signed_statement, wait_for_commit=wait_for_commit
            )
        raise ValueError(
            f"Submission requires api_version in {SCITT_API_VERSIONS} or None, "
            f"got {self.api_version}"
        )

    def submit_signed_statement(self, signed_statement: bytes) -> PendingSubmission:
        """Register without waiting. Pass the result to wait_for_entry to poll."""
        return self._register(signed_statement, wait_for_commit=False)

    def submit_signed_statement_and_wait(
        self,
        signed_statement: bytes,
    ) -> Submission:
        """Submit a signed statement and wait for the transparent statement."""
        submission = self.submit_signed_statement_and_wait_for_receipt(signed_statement)
        statement = self.get_transparent_statement(submission.tx)
        return Submission(
            submission.operation_tx,
            submission.tx,
            statement,
            True,
            receipt_url=submission.receipt_url,
        )

    def submit_signed_statement_and_wait_for_receipt(
        self,
        signed_statement: bytes,
    ) -> Submission:
        """Submit a signed statement and wait for its receipt."""
        return self._complete_registration(
            self.submit_signed_statement(signed_statement)
        )

    def submit_signed_statement_wait_for_commit(
        self,
        signed_statement: bytes,
    ) -> Submission:
        """
        Submit a signed statement and wait for global commit.

        Request an inline receipt with `waitForCommit=true`. If CCF forwards
        the write and returns a pending registration, poll its receipt instead.
        """
        pending = self._register(signed_statement, wait_for_commit=True)
        result = self._complete_registration(pending)
        return Submission(
            "", result.tx, result.response_bytes, False, receipt_url=result.receipt_url
        )

    def _complete_registration(self, pending: PendingSubmission) -> Submission:
        if isinstance(pending, Submission):
            return pending
        if self.api_version is None:
            tx = self._wait_for_legacy_operation(pending)
            receipt = self._poll_receipt(tx)
        else:
            tx = pending.operation_tx
            receipt = self._poll_receipt(tx, pending.receipt_url, pending.retry_after)
        return Submission(
            pending.operation_tx, tx, receipt, False, receipt_url=pending.receipt_url
        )

    def wait_for_entry(self, tx: Union[str, PendingSubmission]) -> bytes:
        """Resolve a registration or transaction ID to its receipt."""
        if isinstance(tx, Submission) and tx.is_receipt_embedded:
            tx = tx.tx
        if isinstance(tx, PendingSubmission):
            return self._complete_registration(tx).response_bytes
        return self._poll_receipt(tx)

    def _poll_receipt(
        self,
        tx: str,
        receipt_url: Optional[str] = None,
        retry_after: Optional[str] = None,
    ) -> bytes:
        path = f"/entries/{tx}"
        if receipt_url:
            target = httpx.URL(receipt_url)
            self._check_target(target)
            if target.path != path or target.fragment:
                raise ValueError("Receipt location does not match the registration")
        response = self.get(
            receipt_url or path,
            headers={"Accept": f"{CT_APPLICATION_COSE}, {CT_SCITT_RECEIPT}"},
            initial_retry_after=retry_after,
            retry_on=[
                HTTPStatus.NO_CONTENT,
                HTTPStatus.TOO_MANY_REQUESTS,
                HTTPStatus.SERVICE_UNAVAILABLE,
            ],
        )
        if response.status_code != HTTPStatus.OK:
            raise ValueError(f"Unexpected receipt status: {response.status_code}")
        return self._receipt_bytes(response)

    def get_claim(self, tx: str) -> bytes:
        return self.get_receipt(tx)

    def get_receipt(self, tx: str) -> bytes:
        """Get a receipt from the ledger."""
        return self.wait_for_entry(tx)

    def get_transparent_statement(self, tx: str) -> bytes:
        """
        Get a transparent statement from the ledger.
        """
        # A statement read can reach a replica that has not applied the
        # registration yet, even after the primary has returned a receipt.
        response = self.get_historical(
            f"/entries/{tx}/statement",
            headers={"Accept": f"{CT_SCITT_STATEMENT}, {CT_APPLICATION_COSE}"},
            retry_on=[
                HTTPStatus.TOO_MANY_REQUESTS,
                (HTTPStatus.SERVICE_UNAVAILABLE, "TransactionPendingOrUnknown"),
            ],
        )
        return response.content

    def wait_for_network_open(self):
        self.get(
            "/node/network",
            retry_on=[lambda r: r.is_success and r.json()["service_status"] != "Open"],
        )
        # CCF can report Open before the application frontend is serving.
        self.get("/version", retry_on=[(HTTPStatus.NOT_FOUND, "FrontendNotOpen")])

    def get_service_certificate(self) -> crypto.Pem:
        return self.get("/node/network").json()["service_certificate"]

    def get_previous_service_identity(self) -> crypto.Pem:
        return self.get("/node/service/previous_identity").json()[
            "previous_service_identity"
        ]

    @property
    def governance(self):
        return GovernanceClient(self)
