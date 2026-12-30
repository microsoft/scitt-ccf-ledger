# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
import json
import subprocess
from hashlib import sha256
from pathlib import Path

import cbor2
import pytest
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwcrypto import jwk

from pyscitt import crypto
from pyscitt.client import (
    CT_APPLICATION_COSE,
    Client,
    ServiceError,
    cose_protected_headers,
)
from pyscitt.governance import CCF_GOV_API_VERSION
from pyscitt.verify import (
    DynamicTrustStore,
    DynamicTrustStoreClient,
    verify_transparent_statement,
)

CURVE_TO_COSE_CRV = {
    "secp256r1": 1,  # P-256
    "secp384r1": 2,  # P-384
    "secp521r1": 3,  # P-521
}

# The algorithm that CCF signs with, for a service key on each curve
CURVE_TO_COSE_ALG = {
    "secp256r1": -7,  # ES256
    "secp384r1": -35,  # ES384
    "secp521r1": -36,  # ES512
}


def pem_cert_to_ccf_cose_key(cert_pem: str) -> dict:
    cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
    pub_key = cert.public_key()
    assert isinstance(pub_key, EllipticCurvePublicKey)
    ccf_kid = (
        sha256(
            pub_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        .digest()
        .hex()
    )
    numbers = pub_key.public_numbers()
    curve = pub_key.curve
    crv = CURVE_TO_COSE_CRV[curve.name]
    key_size = (curve.key_size + 7) // 8
    return {
        1: 2,  # kty: EC2
        2: ccf_kid.encode(),  # kid (bstr per RFC 9052 Section 7)
        3: CURVE_TO_COSE_ALG[curve.name],  # alg
        -1: crv,  # crv
        -2: numbers.x.to_bytes(key_size, "big"),  # x
        -3: numbers.y.to_bytes(key_size, "big"),  # y
    }


def pem_cert_to_ccf_jwk(cert_pem: str) -> dict:
    cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
    pkey_pem = cert.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key = jwk.JWK.from_pem(pkey_pem)
    jwk_from_cert = json.loads(key.export(private_key=False))
    # jwcrypto sets the kid to the JWK thumbprint, which is not what CCF does
    # because it would not work in CBOR/COSE contexts. Instead, CCF uses the
    # SHA-256 hash of the DER-encoded public key, encoded as hex.
    # The kid is to be used as an opaque handler by clients, but we want this
    # test to be precise.
    ccf_kid = (
        sha256(
            cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        .digest()
        .hex()
    )
    jwk_from_cert["kid"] = ccf_kid
    return jwk_from_cert


def test_member_encryption_key_size(tmp_path):
    keygenerator = Path(__file__).resolve().parents[1] / "docker/keygenerator.sh"
    subprocess.run(
        [str(keygenerator), "--name", "member", "--gen-enc-key"],
        cwd=tmp_path,
        capture_output=True,
        check=True,
    )
    public_key = serialization.load_pem_public_key(
        (tmp_path / "member_enc_pubk.pem").read_bytes()
    )
    assert isinstance(public_key, RSAPublicKey)
    assert public_key.key_size == 3072


@pytest.mark.isolated_test
def test_governance_proposal_replay(client: Client):
    member_auth = client.member_auth
    assert member_auth is not None
    path = "/gov/members/proposals:create"
    payload = json.dumps({"actions": []}).encode("ascii")
    protected_headers = cose_protected_headers(path, "POST")
    original = member_auth.cose_sign(payload, protected_headers)
    tag = cbor2.loads(original)
    assert isinstance(tag, cbor2.CBORTag)
    protected, unprotected, body, signature = tag.value

    public_key = x509.load_pem_x509_certificate(member_auth.cert.encode()).public_key()
    assert isinstance(public_key, EllipticCurvePublicKey)
    width = (public_key.curve.key_size + 7) // 8
    assert len(signature) == 2 * width
    s = int.from_bytes(signature[width:], "big")
    # ECDSA (r, n-s) is a distinct valid signature over the same signed bytes.
    other_signature = signature[:width] + (public_key.curve.group_order - s).to_bytes(
        width, "big"
    )
    assert other_signature != signature
    resigned = cbor2.dumps(
        cbor2.CBORTag(tag.tag, [protected, unprotected, body, other_signature])
    )

    params = {"api-version": CCF_GOV_API_VERSION}
    headers = {"content-type": CT_APPLICATION_COSE}
    response = client.post(path, content=original, params=params, headers=headers)
    proposal_id = response.json()["proposalId"]
    for envelope in (original, resigned):
        with pytest.raises(ServiceError) as exc_info:
            client.post(path, content=envelope, params=params, headers=headers)
        assert exc_info.value.code == "ProposalReplay"
        assert proposal_id in exc_info.value.message

    protected_headers["ccf.gov.msg.created_at"] += 1
    repeated = member_auth.cose_sign(payload, protected_headers)
    response = client.post(path, content=repeated, params=params, headers=headers)
    assert response.json()["proposalId"] != proposal_id


def test_jwks(client: Client):
    """
    Test that the JWKS endpoint returns the expected keys.
    """

    jwks = client.get_jwks()
    assert len(jwks["keys"]) == 1

    cert_pem = client.get("/node/network").json()["service_certificate"]
    svc_jwk = pem_cert_to_ccf_jwk(cert_pem)
    assert svc_jwk == jwks["keys"][0]


def test_scitt_keys(client: Client):
    """
    Test that the SCITT keys endpoint returns the expected keys.
    """

    keys = client.get_scitt_keys()
    assert len(keys) == 1

    cert_pem = client.get("/node/network").json()["service_certificate"]
    expected = pem_cert_to_ccf_cose_key(cert_pem)
    assert expected == keys[0]


def test_scitt_key_by_kid(client: Client):
    """
    Test that a single key can be retrieved by kid.
    """
    keys = client.get_scitt_keys()
    assert len(keys) == 1
    kid = keys[0][2]  # label 2 is kid
    # Returns a single COSE Key (map), not a COSE Key Set (array)
    single_key = client.get_scitt_key(kid)
    assert isinstance(single_key, dict)
    assert single_key == keys[0]


def test_scitt_key_by_kid_not_found(client: Client):
    """
    Test that requesting a non-existent kid returns 404.
    """
    with pytest.raises(ServiceError) as exc_info:
        client.get("/.well-known/scitt-keys/nonexistent-kid")
    assert exc_info.value.code == "No such key"


@pytest.mark.parametrize(
    "path", ["/app/api", "/app/commit", "/app/tx", "/app/receipt", "/app/receipt/cose"]
)
def test_ccf_builtin_app_endpoints_not_installed(client: Client, path: str):
    """
    Test that the endpoints CCF installs on every application are not exposed.
    """
    with pytest.raises(ServiceError) as exc_info:
        client.get(path)
    assert exc_info.value.code == "ResourceNotFound"


@pytest.mark.parametrize(
    "params",
    [
        {"alg": "ES256", "kty": "ec", "ec_curve": "P-256", "add_eku": "2.999"},
        {"alg": "ES384", "kty": "ec", "ec_curve": "P-384", "add_eku": "2.999"},
        {"alg": "PS256", "kty": "rsa", "add_eku": "2.999"},
        {"alg": "PS384", "kty": "rsa", "add_eku": "2.999"},
        {"alg": "PS512", "kty": "rsa", "add_eku": "2.999"},
        {"alg": "EdDSA", "kty": "ed25519", "add_eku": "2.999"},
    ],
)
def test_make_signed_statement_transparent(
    client: Client, cert_authority, trust_store, params, configure_service
):
    """
    Register a signed statement in the SCITT CCF ledger and verify the resulting transparent statement.
    """
    identity = cert_authority.create_identity(**params)
    configure_service(
        {
            "policy": {
                "policyScript": f'export function apply(phdr) {{ return phdr.cwt.iss === "{identity.issuer}"; }}'
            }
        }
    )

    signed_statement = crypto.sign_json_statement(identity, {"foo": "bar"}, cwt=True)
    transparent_statement = client.submit_signed_statement_and_wait(
        signed_statement
    ).response_bytes
    verify_transparent_statement(transparent_statement, trust_store, signed_statement)

    dynamic_trust_store = DynamicTrustStore(
        client=DynamicTrustStoreClient(forced_httpclient=client.session),
        authorized_domains=["*"],
    )
    verify_transparent_statement(
        transparent_statement, dynamic_trust_store, signed_statement
    )


@pytest.mark.isolated_test
def test_recovery(client, cert_authority, restart_service, configure_service):
    identity = cert_authority.create_identity(alg="PS384", kty="rsa", add_eku="2.999")
    configure_service(
        {
            "policy": {
                "policyScript": f'export function apply(phdr) {{ return phdr.cwt.iss === "{identity.issuer}"; }}'
            }
        }
    )

    first_signed_statement = crypto.sign_json_statement(
        identity, {"foo": "bar"}, cwt=True
    )
    first_transparent_statement = client.submit_signed_statement_and_wait(
        first_signed_statement
    ).response_bytes

    old_network = client.get("/node/network").json()
    assert old_network["recovery_count"] == 0
    old_jwk = pem_cert_to_ccf_jwk(old_network["service_certificate"])
    old_cose_key = pem_cert_to_ccf_cose_key(old_network["service_certificate"])

    restart_service()

    new_network = client.get("/node/network").json()
    assert new_network["recovery_count"] == 1
    assert new_network["service_certificate"] != old_network["service_certificate"]
    new_jwk = pem_cert_to_ccf_jwk(new_network["service_certificate"])
    new_cose_key = pem_cert_to_ccf_cose_key(new_network["service_certificate"])

    # Check that the service is still operating correctly
    second_signed_statement = crypto.sign_json_statement(
        identity, {"foo": "hello"}, cwt=True
    )
    second_transparent_statement = client.submit_signed_statement_and_wait(
        second_signed_statement
    ).response_bytes

    jwks = client.get_jwks()
    assert len(jwks["keys"]) == 2
    assert old_jwk in jwks["keys"]
    assert new_jwk in jwks["keys"]

    keys = client.get_scitt_keys()
    assert len(keys) == 2
    assert old_cose_key in keys
    assert new_cose_key in keys

    dynamic_trust_store = DynamicTrustStore(
        client=DynamicTrustStoreClient(forced_httpclient=client.session),
        authorized_domains=["*"],
    )
    verify_transparent_statement(
        first_transparent_statement, dynamic_trust_store, first_signed_statement
    )
    verify_transparent_statement(
        second_transparent_statement, dynamic_trust_store, second_signed_statement
    )


@pytest.mark.isolated_test
def test_transparency_configuration(client, cchost):
    issuer = f"127.0.0.1:{cchost.rpc_port}"
    reference = {"issuer": issuer, "jwks_uri": f"https://{issuer}/jwks"}
    config = client.get("/.well-known/transparency-configuration")
    assert config.status_code == 200
    assert config.headers["Content-Type"] == "application/cbor"
    assert cbor2.loads(config.content) == reference
