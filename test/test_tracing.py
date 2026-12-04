# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

import json
import re
import time
from uuid import uuid4

import pytest

from pyscitt import crypto
from pyscitt.client import Client

from .infra.cchost import CCHost

REQUEST_ID_HEADER = "x-ms-request-id"
CLIENT_REQUEST_ID_HEADER = "x-ms-client-request-id"
REQUEST_ID_REGEX = re.compile(r"[0-9a-f]+")
JSON_ENDPOINTS = ["/version", "/configuration"]


def wait_for_request_logs(
    cchost: CCHost, client_request_id: str, expected_end_marker: str
):
    deadline = time.monotonic() + 5
    while True:
        entries = [
            json.loads(line)
            for line in (cchost.workspace / "std.out")
            .read_text()
            .splitlines(keepends=True)
            if line.endswith("\n")
        ]
        request_logs = [
            entry
            for entry in entries
            if f"ClientRequestId={client_request_id} " in entry["msg"]
        ]
        if any(f"::{expected_end_marker}::" in entry["msg"] for entry in request_logs):
            return request_logs
        assert (
            time.monotonic() < deadline
        ), f"No {expected_end_marker} log for {client_request_id}: {request_logs}"
        time.sleep(0.05)


def test_tracing_headers(client: Client):
    response = client.get("/version")
    assert CLIENT_REQUEST_ID_HEADER not in response.headers
    assert REQUEST_ID_REGEX.match(response.headers[REQUEST_ID_HEADER])

    response = client.get("/version", headers={CLIENT_REQUEST_ID_HEADER: "123 456"})
    assert response.headers[CLIENT_REQUEST_ID_HEADER] == "123 456"


@pytest.mark.parametrize("path", JSON_ENDPOINTS)
def test_tracing_json_content_negotiation_error(client: Client, path):
    client.get(path)
    response = client.session.get(
        path,
        headers={
            "accept": "application/cbor",
            CLIENT_REQUEST_ID_HEADER: "json-adapter-error",
        },
    )

    assert response.status_code == 406
    assert response.headers["content-type"] == "application/json"
    error = response.json()["error"]
    assert error["code"] == "UnsupportedContentType"
    assert "No supported content type in accept header" in error["message"]
    assert REQUEST_ID_REGEX.fullmatch(response.headers[REQUEST_ID_HEADER])
    assert response.headers[CLIENT_REQUEST_ID_HEADER] == "json-adapter-error"


@pytest.mark.isolated_test(log_level="debug")
class TestJsonAdapterLogging:
    @pytest.mark.parametrize("path", JSON_ENDPOINTS)
    def test_json_error_logging(self, client: Client, cchost: CCHost, path):
        client.get(path)
        client_request_id = uuid4().hex
        response = client.session.get(
            path,
            headers={
                "accept": "application/cbor",
                CLIENT_REQUEST_ID_HEADER: client_request_id,
            },
        )
        assert response.status_code == 406
        assert response.headers["content-type"] == "application/json"
        assert response.json()["error"]["code"] == "UnsupportedContentType"
        assert response.headers[CLIENT_REQUEST_ID_HEADER] == client_request_id
        request_id = response.headers[REQUEST_ID_HEADER]
        assert REQUEST_ID_REGEX.fullmatch(request_id)

        deadline = time.monotonic() + 5
        while True:
            # Host logs arrive asynchronously and may end with a partial line.
            entries = [
                json.loads(line)
                for line in (cchost.workspace / "std.out")
                .read_text()
                .splitlines(keepends=True)
                if line.endswith("\n")
            ]
            request_logs = [
                entry
                for entry in entries
                if f"ClientRequestId={client_request_id} " in entry["msg"]
            ]
            end_logs = [
                entry for entry in request_logs if "::END:: Stage=MAIN " in entry["msg"]
            ]
            if end_logs:
                break
            assert (
                time.monotonic() < deadline
            ), f"No request-end log for {request_id}: {request_logs}"
            time.sleep(0.05)

        error_logs = [
            entry
            for entry in request_logs
            if entry["level"].upper() == "DEBUG"
            and "Code=UnsupportedContentType " in entry["msg"]
        ]
        assert len(error_logs) == 1, request_logs
        assert len(end_logs) == 1, request_logs
        assert end_logs[0]["level"].upper() == "INFO"
        assert f"Verb=GET Path={path} " in end_logs[0]["msg"]
        assert "Status=406 Code=UnsupportedContentType " in end_logs[0]["msg"]
        assert all(f"RequestId={request_id} " in entry["msg"] for entry in request_logs)
        assert all(
            entry["level"].upper() not in ("FAIL", "FATAL")
            and "Unhandled exception in endpoint" not in entry["msg"]
            for entry in request_logs
        )


@pytest.mark.isolated_test(log_level="info")
class TestRegistrationLogging:
    @pytest.fixture
    def signed_statement(self, cert_authority, configure_service):
        identity = cert_authority.create_identity(
            alg="ES256", kty="ec", ec_curve="P-256", add_eku="2.999"
        )
        configure_service(
            {
                "policy": {
                    "policyScript": (
                        "export function apply(phdr) { return "
                        f'phdr.cwt.iss === "{identity.issuer}"; }}'
                    )
                }
            }
        )
        return crypto.sign_json_statement(identity, {"foo": "bar"}, cwt=True)

    @pytest.mark.parametrize(
        ("wait_for_commit", "completion_stage", "completion_status"),
        [(False, "POSTCOMMIT", 303), (True, "CONSENSUS", 201)],
    )
    def test_successful_registration_has_one_completion_log(
        self,
        client: Client,
        cchost: CCHost,
        signed_statement: bytes,
        wait_for_commit: bool,
        completion_stage: str,
        completion_status: int,
    ):
        client_request_id = uuid4().hex
        params = {"waitForCommit": "true"} if wait_for_commit else None
        response = client.post(
            "/entries",
            params=params,
            headers={
                "Content-Type": "application/cose",
                CLIENT_REQUEST_ID_HEADER: client_request_id,
            },
            content=signed_statement,
            follow_redirects=False,
        )
        assert response.status_code == completion_status

        request_logs = wait_for_request_logs(cchost, client_request_id, "END")
        lifecycle_logs = [
            entry
            for entry in request_logs
            if entry["msg"].startswith(("::START::", "::END::"))
        ]
        assert len(lifecycle_logs) == 2, request_logs
        assert "::START:: Stage=MAIN " in lifecycle_logs[0]["msg"]
        assert f"::END:: Stage={completion_stage} " in lifecycle_logs[1]["msg"]
        assert f"Status={completion_status} " in lifecycle_logs[1]["msg"]
        assert "TxId=" in lifecycle_logs[1]["msg"]

    def test_rejected_registration_keeps_main_completion_log(
        self, client: Client, cchost: CCHost
    ):
        client_request_id = uuid4().hex
        response = client.session.post(
            "/entries",
            headers={
                "Content-Type": "application/cose",
                CLIENT_REQUEST_ID_HEADER: client_request_id,
            },
            content=b"not a COSE statement",
            follow_redirects=False,
        )
        assert response.status_code == 400

        request_logs = wait_for_request_logs(cchost, client_request_id, "END")
        lifecycle_logs = [
            entry
            for entry in request_logs
            if entry["msg"].startswith(("::START::", "::END::"))
        ]
        assert len(lifecycle_logs) == 2, request_logs
        assert "::START:: Stage=MAIN " in lifecycle_logs[0]["msg"]
        assert "::END:: Stage=MAIN " in lifecycle_logs[1]["msg"]
        assert "Status=400 Code=InvalidInput " in lifecycle_logs[1]["msg"]
