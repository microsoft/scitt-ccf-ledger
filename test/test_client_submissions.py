# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

from email.utils import formatdate

import cbor2
import httpx
import pytest

from pyscitt.client import (
    CT_APPLICATION_CBOR_ERROR,
    SCITT_API_VERSION_2026_03_26,
    SCITT_API_VERSION_DEFAULT,
    SCITT_API_VERSIONS,
    Client,
    ServiceError,
)


@pytest.mark.parametrize("api_version", ["2025-01-31-preview", "unknown"])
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
def mock_client(monkeypatch, request):
    requests = []
    waits = []
    responses = []

    def handler(request):
        requests.append(request)
        return responses.pop(0)

    monkeypatch.setattr("pyscitt.client.time.sleep", waits.append)
    client = Client(
        "https://ledger.example.com",
        api_version=getattr(request, "param", SCITT_API_VERSION_DEFAULT),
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
def test_rfc10103_polling(mock_client, monkeypatch, blocking):
    client, requests, responses, waits = mock_client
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
        assert "application/cose" in request.headers["accept"].split(", ")
        assert not request.content


@pytest.mark.parametrize("mock_client", [None, *SCITT_API_VERSIONS], indirect=True)
@pytest.mark.parametrize("redirect", [307, 308])
def test_inline_receipt_after_primary_redirect(mock_client, redirect):
    client, requests, responses, waits = mock_client
    responses.extend(
        [
            httpx.Response(
                redirect,
                headers={"Location": "https://node.example.com:8443/entries"},
            ),
            httpx.Response(
                201,
                headers={
                    "Location": client.url + "/entries/1.2",
                    "x-ms-ccf-transaction-id": "1.2",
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
    assert requests[1].url.netloc == b"node.example.com:8443"
    assert requests[1].url.params == requests[0].url.params
    assert requests[1].content == b"statement"


@pytest.mark.parametrize(
    "location, body",
    [
        ("/operations/1.2", cbor2.dumps({"OperationId": "1.2"})),
        ("", b""),
        ("/operations/1.2", b""),
        ("/entries/1.2#fragment", b""),
        ("/entries/1.3", b""),
    ],
)
def test_rfc10103_invalid_registration_is_not_replayed(mock_client, location, body):
    client, requests, responses, _ = mock_client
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


def test_rfc10103_retry_scope_and_terminal_problem(mock_client):
    client, requests, responses, waits = mock_client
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


@pytest.mark.parametrize("mock_client", [None, *SCITT_API_VERSIONS], indirect=True)
def test_retry_deadline(mock_client):
    client, requests, responses, waits = mock_client
    responses.append(httpx.Response(204, headers={"Retry-After": "3600"}))
    with pytest.raises(ValueError, match="/entries/1.2"):
        client.get_receipt("1.2")
    assert not waits
    assert len(requests) == 1


@pytest.mark.parametrize("mock_client", [None, *SCITT_API_VERSIONS], indirect=True)
def test_statement_on_lagging_replica(mock_client):
    client, requests, responses, waits = mock_client
    responses.extend(
        [
            httpx.Response(
                307,
                headers={
                    "Location": "https://primary.example.com/entries/1.2/statement"
                },
            ),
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
    assert requests[-1].url.host == "primary.example.com"
    assert all(r.url.path == "/entries/1.2/statement" for r in requests)
    assert all(
        "application/scitt-statement+cose" in r.headers["accept"] for r in requests
    )


@pytest.mark.parametrize("mock_client", [None, *SCITT_API_VERSIONS], indirect=True)
@pytest.mark.parametrize("path", ["/node/tx", "/entries/1.2"])
def test_backoff_is_deadline_based_on_any_path(mock_client, monkeypatch, path):
    client, _, responses, waits = mock_client
    monkeypatch.setattr("pyscitt.client.time.monotonic", lambda: sum(waits))
    monkeypatch.setattr("pyscitt.client.random.uniform", lambda low, high: high)
    client.wait_time = 0.00001
    responses.extend(httpx.Response(503) for _ in range(18))
    responses.append(httpx.Response(200))
    assert client.get(path, retry_on=[503]).status_code == 200
    assert len(waits) == 18
    assert all(b == 2 * a for a, b in zip(waits, waits[1:]))
    assert sum(waits) < 30


@pytest.mark.parametrize("mock_client", [None], indirect=True)
@pytest.mark.parametrize("blocking", [False, True])
def test_legacy_operation_resolves_entry_id(mock_client, blocking):
    client, requests, responses, _ = mock_client
    responses.extend(
        [
            httpx.Response(
                202, content=cbor2.dumps({"OperationId": "1.2", "Status": "running"})
            ),
            httpx.Response(202),
            httpx.Response(
                200, content=cbor2.dumps({"Status": "succeeded", "EntryId": "1.3"})
            ),
            httpx.Response(503),
            httpx.Response(
                200, headers={"Content-Type": "application/cose"}, content=b"receipt"
            ),
        ]
    )
    if blocking:
        result = client.submit_signed_statement_wait_for_commit(b"statement")
    else:
        result = client.submit_signed_statement_and_wait_for_receipt(b"statement")
        assert result.operation_tx == "1.2"
    assert result.tx == "1.3"
    assert result.response_bytes == b"receipt"
    assert [r.url.path for r in requests] == [
        "/entries",
        "/operations/1.2",
        "/operations/1.2",
        "/entries/1.3",
        "/entries/1.3",
    ]
    assert all("api-version" not in r.url.params for r in requests)


@pytest.mark.parametrize("mock_client", [None], indirect=True)
def test_legacy_failed_operation(mock_client):
    client, requests, responses, _ = mock_client
    responses.extend(
        [
            httpx.Response(202, content=cbor2.dumps({"OperationId": "2.5"})),
            httpx.Response(
                200,
                content=cbor2.dumps(
                    {
                        "Status": "failed",
                        "Error": {-1: "TransactionInvalid", -2: "Rolled back"},
                    }
                ),
            ),
        ]
    )
    pending = client.submit_signed_statement(b"statement")
    assert len(requests) == 1
    with pytest.raises(ServiceError, match="TransactionInvalid: Rolled back"):
        client.wait_for_entry(pending)
    assert len(requests) == 2


@pytest.mark.parametrize("mock_client", [SCITT_API_VERSION_2026_03_26], indirect=True)
def test_draftv9_forwarded_wait_polls_303_then_302(mock_client):
    client, requests, responses, waits = mock_client
    responses.extend(
        [
            httpx.Response(303, headers={"Location": "/entries/1.2"}),
            httpx.Response(
                302, headers={"Location": "/entries/1.2", "Retry-After": "2"}
            ),
            httpx.Response(
                200,
                headers={"Content-Type": "application/scitt-receipt+cose"},
                content=b"receipt",
            ),
        ]
    )
    result = client.submit_signed_statement_wait_for_commit(b"statement")
    assert result.tx == "1.2"
    assert result.response_bytes == b"receipt"
    assert [r.method for r in requests] == ["POST", "GET", "GET"]
    assert all("waitForCommit" not in r.url.params for r in requests[1:])
    assert waits == [2]


def test_receipt_follows_primary_across_host_port_and_query(mock_client):
    client, requests, responses, _ = mock_client
    responses.extend(
        [
            httpx.Response(
                307,
                headers={
                    "Location": "https://node.example.com:8443/entries/1.2?api-version=2026-03-26"
                },
            ),
            httpx.Response(
                200, headers={"Content-Type": "application/cose"}, content=b"receipt"
            ),
        ]
    )
    assert client.get_receipt("1.2") == b"receipt"
    assert requests[1].url.netloc == b"node.example.com:8443"
    assert requests[1].url.params == requests[0].url.params


@pytest.mark.parametrize("mock_client", [None, *SCITT_API_VERSIONS], indirect=True)
@pytest.mark.parametrize(
    "kid, segment", [(b"\xfb\xff", "-_8"), (b"..", "Li4"), ("a/b", "YS9i")]
)
def test_binary_kid(mock_client, kid, segment):
    client, requests, responses, _ = mock_client
    responses.extend([httpx.Response(200, content=cbor2.dumps(k)) for k in ([], {})])
    client.get_scitt_keys()
    client.get_scitt_key(kid)
    assert requests[1].url.path == f"/.well-known/scitt-keys/{segment}"
    assert all(r.headers["accept"] == "application/cbor" for r in requests)
