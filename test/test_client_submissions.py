# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

from email.utils import formatdate

import cbor2
import httpx
import pytest

from pyscitt.client import (
    CT_APPLICATION_CBOR_ERROR,
    SCITT_API_VERSION_2027_01_31,
    Client,
    PendingSubmission,
    ServiceError,
)


@pytest.mark.parametrize("api_version", [None, "2025-01-31-preview", "unknown"])
@pytest.mark.parametrize(
    "submit",
    [
        "submit_signed_statement",
        "submit_signed_statement_and_wait",
        "submit_signed_statement_and_wait_for_receipt",
    ],
)
def test_async_submission_rejects_unsupported_api_version(api_version, submit):
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(202)

    url = "https://ledger.example.com"
    client = Client(url, api_version=api_version)
    client.session = httpx.Client(base_url=url, transport=httpx.MockTransport(handler))

    with pytest.raises(ValueError, match="requires api_version"):
        getattr(client, submit)(b"statement")
    assert sent == []


@pytest.fixture
def rfc_client(monkeypatch):
    requests = []
    waits = []
    responses = []

    def handler(request):
        requests.append(request)
        return responses.pop(0)

    monkeypatch.setattr("pyscitt.client.time.sleep", waits.append)
    client = Client(
        "https://ledger.example.com", api_version=SCITT_API_VERSION_2027_01_31
    )
    with httpx.Client(
        base_url=client.url,
        params=client.session.params,
        transport=httpx.MockTransport(handler),
    ) as session:
        client.session.close()
        client.session = session
        yield client, requests, responses, waits


@pytest.mark.parametrize("blocking", [False, True])
def test_rfc10103_polling(rfc_client, monkeypatch, blocking):
    client, requests, responses, waits = rfc_client
    location = "/entries/3.14?api-version=2027-01-31"
    monkeypatch.setattr("pyscitt.client.time.time", lambda: 1000)
    responses.extend(
        [
            httpx.Response(202, headers={"Location": location, "Retry-After": "2"}),
            httpx.Response(204, headers={"Retry-After": formatdate(1003, usegmt=True)}),
            httpx.Response(429, headers={"Retry-After": "4"}, text="Busy"),
            httpx.Response(503, headers={"Retry-After": "1"}),
            httpx.Response(
                200, headers={"Content-Type": "application/cose"}, content=b"receipt"
            ),
        ]
    )
    if blocking:
        result = client.submit_signed_statement_wait_for_commit(b"statement")
        assert requests[0].url.params["waitForCommit"] == "true"
    else:
        result = client.submit_signed_statement_and_wait_for_receipt(b"statement")
        assert "waitForCommit" not in requests[0].url.params
    assert result.tx == "3.14"
    assert result.response_bytes == b"receipt"
    assert waits == [2, 3, 4, 1]
    assert requests[0].method == "POST"
    assert requests[0].headers["accept"] == "application/cose, application/cbor"
    assert requests[0].url.params["api-version"] == "2027-01-31"
    for request in requests[1:]:
        assert request.method == "GET"
        assert str(request.url) == client.url + location
        assert request.headers["accept"] == "application/cose"
        assert not request.content


def test_rfc10103_inline_receipt_after_primary_redirect(rfc_client):
    client, requests, responses, waits = rfc_client
    responses.extend(
        [
            httpx.Response(
                307, headers={"Location": "https://primary.ledger.example.com/entries"}
            ),
            httpx.Response(
                201,
                headers={
                    "Location": client.url + "/entries/1.2?api-version=2027-01-31",
                    "Content-Type": "application/cose",
                },
                content=b"inline",
            ),
        ]
    )
    result = client.submit_signed_statement_wait_for_commit(b"statement")
    assert result.tx == "1.2"
    assert result.response_bytes == b"inline"
    assert not waits
    assert [r.method for r in requests] == ["POST", "POST"]
    assert requests[1].url.params == requests[0].url.params
    assert requests[1].content == b"statement"


@pytest.mark.parametrize(
    "location, body",
    [
        ("/operations/1.2", cbor2.dumps({"OperationId": "1.2"})),
        ("", b""),
        ("/entries/1.2?api-version=2026-03-26", b""),
        ("https://other.example.com/entries/1.2", b""),
        ("/entries/1.3", b""),
    ],
)
def test_rfc10103_invalid_registration_is_not_replayed(rfc_client, location, body):
    client, requests, responses, _ = rfc_client
    responses.append(
        httpx.Response(
            202,
            headers={"Location": location, "x-ms-ccf-transaction-id": "1.2"},
            content=body,
        )
    )
    with pytest.raises(ValueError):
        client.submit_signed_statement_and_wait_for_receipt(b"statement")
    assert len(requests) == 1


def test_rfc10103_retry_scope_and_terminal_problem(rfc_client):
    client, requests, responses, waits = rfc_client
    responses.extend(
        [
            httpx.Response(204),
            httpx.Response(204),
            httpx.Response(204),
            httpx.Response(
                404,
                headers={"Content-Type": CT_APPLICATION_CBOR_ERROR},
                content=cbor2.dumps(
                    {-1: "Not Found", -2: cbor2.CBORTag(38, ["en", "No receipt"])}
                ),
            ),
        ]
    )
    assert client.get("/unrelated").status_code == 204
    with pytest.raises(ServiceError, match="Not Found: No receipt"):
        client.get_claim("1.2")
    assert len(requests) == 4
    assert len(waits) == 2
    assert 0 < waits[0] < waits[1]


def test_rfc10103_retry_deadline(rfc_client):
    client, requests, responses, waits = rfc_client
    responses.append(httpx.Response(204, headers={"Retry-After": "3600"}))
    with pytest.raises(ValueError, match="/entries/1.2"):
        client.get_receipt("1.2")
    assert not waits
    assert len(requests) == 1


def test_rfc10103_statement_on_lagging_replica(rfc_client):
    client, requests, responses, waits = rfc_client
    responses.extend(
        [
            httpx.Response(
                503,
                headers={"Content-Type": CT_APPLICATION_CBOR_ERROR},
                content=cbor2.dumps({-1: "TransactionPendingOrUnknown", -2: "Pending"}),
            ),
            httpx.Response(200, content=b"statement"),
        ]
    )
    assert client.get_transparent_statement("1.2") == b"statement"
    assert len(waits) == 1
    assert all(r.url.path == "/entries/1.2/statement" for r in requests)


def test_rfc10103_pending_is_bound_to_ledger(rfc_client):
    client, requests, _, _ = rfc_client
    pending = PendingSubmission(
        "1.2", receipt_url="https://other.example.com/entries/1.2"
    )
    with pytest.raises(ValueError, match="outside the ledger"):
        client.wait_for_entry(pending)
    assert not requests


def test_rfc10103_binary_kid(rfc_client):
    client, requests, responses, _ = rfc_client
    responses.extend([httpx.Response(200, content=cbor2.dumps(k)) for k in ([], {})])
    client.get_scitt_keys()
    client.get_scitt_key(b"\xfb\xff")
    assert requests[1].url.path == "/.well-known/scitt-keys/-_8"
    assert all(r.headers["accept"] == "application/cbor" for r in requests)
