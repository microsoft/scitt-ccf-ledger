# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

import re
from http import HTTPStatus

import pytest


def test_get_version(client):
    version_response = client.get_version()
    version = version_response["version"]
    assert re.match(r"\d+\.\d+\.\d+.*", version)


@pytest.mark.parametrize(
    "accept",
    [
        "application/json",
        "Application/JSON; charset=utf-8; Q=0.9",
        'application/json;profile="a,b;c";q=1.000',
        "application/*;q=0.5, */*;q=0.1",
    ],
)
def test_get_version_accept(client, accept):
    response = client.get("/version", headers={"Accept": accept})
    assert response.status_code == HTTPStatus.OK
    assert response.headers["content-type"] == "application/json"
    assert response.json() == client.get_version()


@pytest.mark.parametrize(
    "accept, status, code",
    [
        ("application/json;q=1.001", HTTPStatus.BAD_REQUEST, "InvalidHeaderValue"),
        ("application/json;q=0.1234", HTTPStatus.BAD_REQUEST, "InvalidHeaderValue"),
        ("application/json;q=0.5;q=0.2", HTTPStatus.BAD_REQUEST, "InvalidHeaderValue"),
        ('application/json;q="0.5"', HTTPStatus.BAD_REQUEST, "InvalidHeaderValue"),
        ("application/json,", HTTPStatus.BAD_REQUEST, "InvalidHeaderValue"),
        ("*/json", HTTPStatus.BAD_REQUEST, "InvalidHeaderValue"),
        ("text/plain", HTTPStatus.NOT_ACCEPTABLE, "UnsupportedContentType"),
        ("", HTTPStatus.NOT_ACCEPTABLE, "UnsupportedContentType"),
    ],
)
def test_get_version_rejects_accept(client, accept, status, code):
    response = client.session.get("/version", headers={"Accept": accept})
    assert response.status_code == status
    assert response.headers["content-type"] == "application/json"
    assert response.json()["error"]["code"] == code
