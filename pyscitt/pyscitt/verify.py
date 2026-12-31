# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

import base64
import json
import ssl
from abc import ABC, abstractmethod
from hashlib import sha256
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import cbor2
import ccf.receipt
import httpx
from azure.confidentialledger.certificate import ConfidentialLedgerCertificateClient
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric.types import CertificatePublicKeyTypes
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)
from cryptography.x509 import load_der_x509_certificate
from jwcrypto import jwk
from pycose.headers import KID
from pycose.keys.cosekey import CoseKey

from . import crypto
from .crypto import CWT_ISS, CWTClaims
from .receipt import extract_receipt_details, is_hostname

CONFIDENTIAL_LEDGER_DOMAIN_SUFFIX = ".confidential-ledger.azure.com"

# Issuers whose keys may be downloaded automatically during verification.
DEFAULT_AUTHORIZED_DOMAINS = [f"*{CONFIDENTIAL_LEDGER_DOMAIN_SUFFIX}"]


def _domain_matches(issuer: str, pattern: str) -> bool:
    issuer = issuer.lower()
    pattern = pattern.lower()
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        first_label, _, suffix = issuer.partition(".")
        return bool(first_label) and is_hostname(pattern[2:]) and suffix == pattern[2:]
    return issuer == pattern


class TrustStore(ABC):
    @property
    @abstractmethod
    def services(self):
        pass

    @abstractmethod
    def get_key(self, receipt: bytes) -> CertificatePublicKeyTypes:
        """
        Look up a service's public key based on the protected headers from a
        receipt. Raises an exception if not matching service is found.
        """
        raise NotImplementedError()


def verify_cose_sign1(buf: bytes, cert_pem: str):
    msg = crypto.decode_cose_sign1(buf)
    msg.key = msg.key = CoseKey.from_pem_public_key(cert_pem)
    if not msg.verify_signature():
        raise ValueError("signature is invalid")


def verify_statement_receipt(
    receipt: bytes, service_trust_store: TrustStore, signed_statement: bytes
) -> dict:
    service_key = service_trust_store.get_key(receipt)
    ccf.receipt.verify_cose(receipt, service_key, sha256(signed_statement).digest())
    return extract_receipt_details(crypto.decode_cose_sign1(receipt))


def verify_transparent_statement(
    transparent_statement: bytes,
    service_trust_store: TrustStore,
    input_signed_statement: bytes,
) -> list:
    st = crypto.decode_cose_sign1(transparent_statement)
    receipts = st.uhdr.get(crypto.SCITTReceipts)
    if not receipts:
        raise ValueError(
            "The statement carries no receipt, so it is not a transparent statement"
        )
    return [
        verify_statement_receipt(receipt, service_trust_store, input_signed_statement)
        for receipt in receipts
    ]


class StaticTrustStore(TrustStore):
    """
    A static trust store, based on a list of trusted COSE keys from /.well-known/scitt-keys
    or DER-encoded service certificates (legacy format).
    """

    trust_store_keys: dict = {}

    def __init__(
        self,
        cose_keys: Optional[list] = None,
        certificates: Optional[list] = None,
    ):
        self.trust_store_keys = {}

        # Load keys from COSE_Key_Set (from /.well-known/scitt-keys)
        if cose_keys:
            for cose_key_dict in cose_keys:
                cose_key = CoseKey.from_dict(cose_key_dict)  # type: ignore[var-annotated]
                kid = cose_key.kid
                if isinstance(kid, str):
                    kid = kid.encode()
                # Convert COSE_Key to cryptography public key
                pub_key = self._cose_key_to_cryptography_key(cose_key)
                self.trust_store_keys[kid] = pub_key

        # Load keys from DER-encoded certificates (legacy format)
        if certificates:
            for cert_der in certificates:
                cert = load_der_x509_certificate(cert_der, default_backend())
                key = cert.public_key()
                # Compute kid as hex-encoded SHA256 of public key DER
                kid = (
                    sha256(
                        key.public_bytes(
                            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
                        )
                    )
                    .digest()
                    .hex()
                    .encode()
                )
                self.trust_store_keys[kid] = key

    @property
    def services(self):
        return {}

    @staticmethod
    def _cose_key_to_cryptography_key(cose_key: CoseKey) -> CertificatePublicKeyTypes:
        """Convert a pycose CoseKey to a cryptography public key."""
        from cryptography.hazmat.primitives.asymmetric.ec import (
            SECP256R1,
            SECP384R1,
            SECP521R1,
            EllipticCurvePublicNumbers,
        )
        from pycose.keys.curves import P256, P384, P521

        # Map COSE curve to cryptography curve
        curve_map = {
            P256: SECP256R1(),
            P384: SECP384R1(),
            P521: SECP521R1(),
        }

        curve = curve_map.get(cose_key.crv)  # type: ignore[attr-defined] # CodeQL [SM04458] The curve_map is using the approved cryptographic curves P256, P384, and P521. Anything other than it will be rejected and not used for verification, so it does not pose a security risk.
        if curve is None:
            raise ValueError(f"Unsupported curve: {cose_key.crv}")  # type: ignore[attr-defined]

        x_int = int.from_bytes(cose_key.x, "big")  # type: ignore[attr-defined]
        y_int = int.from_bytes(cose_key.y, "big")  # type: ignore[attr-defined]
        pub_numbers = EllipticCurvePublicNumbers(x_int, y_int, curve)
        return pub_numbers.public_key(default_backend())

    @staticmethod
    def load(path: Path) -> "StaticTrustStore":
        """
        Populate a static trust store from a directory containing:
        - CBOR files with COSE_Key_Set (from /.well-known/scitt-keys)
        - JSON files with service certificates (legacy format for backwards compatibility)
        """
        cose_keys = []
        certificates = []

        # Load CBOR files (COSE_Key_Set from /.well-known/scitt-keys)
        for cbor_path in path.glob("**/*.cbor"):
            with open(cbor_path, "rb") as f:
                data = cbor2.loads(f.read())
            # COSE_Key_Set is an array of COSE_Key maps
            if isinstance(data, list):
                cose_keys.extend(data)

        # Load JSON files (legacy format with service certificates)
        for json_path in path.glob("**/*.json"):
            with open(json_path, encoding="utf-8") as json_file:
                data = json.load(json_file)

            def _extract_certificates(param: dict):
                cert_b64 = param.get("serviceCertificate")
                if cert_b64:
                    certificates.append(base64.b64decode(cert_b64))

            # If the JSON file contains a list of parameters, extract from each
            params = data.get("parameters")
            if params and isinstance(params, list):
                for param in params:
                    _extract_certificates(param)
            # Otherwise, assume the JSON file contains a single set of parameters
            else:
                _extract_certificates(data)

        return StaticTrustStore(
            cose_keys=cose_keys if cose_keys else None,
            certificates=certificates if certificates else None,
        )

    def get_key(self, receipt: bytes) -> CertificatePublicKeyTypes:
        parsed = crypto.decode_cose_sign1(receipt)
        kid = parsed.phdr[KID]
        if kid not in self.trust_store_keys:
            try:
                kid_str = kid.decode("ascii")
            except UnicodeDecodeError:
                kid_str = kid.hex()
            raise ValueError(f"Key ID {kid_str} not found in the trust store")
        return self.trust_store_keys[kid]


class DynamicTrustStoreClient:
    """
    A client for retrieving public keys from a transparency service identified by an issuer.
    """

    def __init__(self, forced_httpclient: Optional[httpx.Client] = None):
        self.clients: Dict[str, httpx.Client] = {}
        self.confidential_ledger_certs: Dict[str, str] = {}
        self.retries = 5
        # forced client is used in testing
        self._forced_httpclient = forced_httpclient

    def _client(self, cadata: Optional[str] = None) -> httpx.Client:
        if self._forced_httpclient is not None:
            return self._forced_httpclient

        if cadata is not None:
            ssl_context = ssl.create_default_context(cadata=cadata)
            transport = httpx.HTTPTransport(verify=ssl_context, retries=self.retries)
        else:
            transport = httpx.HTTPTransport(retries=self.retries)
        return httpx.Client(transport=transport)

    def _client_for_issuer(self, issuer: str) -> httpx.Client:
        """
        Lightweight caching of clients based on issuer.
        """
        if issuer not in self.clients:
            if self.is_confidential_ledger_issuer(issuer):
                pem = self.get_confidential_ledger_tls_pem(issuer)
                self.confidential_ledger_certs[issuer] = pem
                self.clients[issuer] = self._client(cadata=pem)
            else:
                self.clients[issuer] = self._client()
        return self.clients[issuer]

    def _assert_tls_in_jwks(self, tls_pem: str, jwks: dict):
        """Parse JSON web keys to find the KID of the TLS certificate public key."""
        if not tls_pem:
            raise ValueError("TLS PEM certificate is required")
        if not jwks:
            raise ValueError("JWKS is required")
        if "keys" not in jwks:
            raise ValueError("JWKS does not contain 'keys'")
        cert = x509.load_pem_x509_certificate(tls_pem.encode(), default_backend())
        cert_digest = (
            sha256(
                cert.public_key().public_bytes(
                    Encoding.DER, PublicFormat.SubjectPublicKeyInfo
                )
            )
            .digest()
            .hex()
        )
        jwks_keys_digests = []
        for jwks_key in jwks["keys"]:
            try:
                pem_b = jwk.JWK.from_json(json.dumps(jwks_key)).export_to_pem()
                pub_key = load_pem_public_key(pem_b, default_backend())
                pubhash = (
                    sha256(
                        pub_key.public_bytes(
                            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
                        )
                    )
                    .digest()
                    .hex()
                )
                jwks_keys_digests.append(pubhash)
            except Exception as e:
                print(f"Warning: Could not parse JWKS key: {e}")

        if cert_digest not in jwks_keys_digests:
            raise ValueError(f"TLS public key digest {cert_digest} not found in JWKS")

    def _validate_jwks_uri(self, issuer: str, jwks_uri: str) -> str:
        """Ensure a JWKS URI stays on the same HTTPS origin as the issuer."""
        if not isinstance(jwks_uri, str):
            raise ValueError("JWKS URI must be a string")

        parsed = urlsplit(jwks_uri)
        if parsed.scheme.lower() != "https":
            raise ValueError(f"JWKS URI {jwks_uri} must use HTTPS")
        if parsed.username or parsed.password:
            raise ValueError(f"JWKS URI {jwks_uri} must not include credentials")
        if not parsed.hostname:
            raise ValueError(f"JWKS URI {jwks_uri} does not include a hostname")

        # Compare the full authority so the port must match the issuer's too.
        if parsed.netloc.lower().rstrip(".") != issuer.lower().rstrip("."):
            raise ValueError(f"JWKS URI {jwks_uri} host does not match issuer {issuer}")

        return jwks_uri

    def get_jwks(self, issuer: str) -> dict:
        """
        Retrieve the JWKS from the issuer.
        """
        issuer = issuer.lower()
        transparency_configuration = self.get_configuration(issuer)
        transparency_configuration.raise_for_status()
        config_response = cbor2.loads(transparency_configuration.content)
        if not isinstance(config_response, dict):
            raise ValueError("Transparency configuration must decode to a dictionary")
        jwks_uri = self._validate_jwks_uri(issuer, config_response["jwks_uri"])
        jwks_response = self._client_for_issuer(issuer).get(
            jwks_uri, headers={"Accept": "application/json"}
        )
        jwks_response.raise_for_status()
        jwks = jwks_response.json()

        # If issuer is a Confidential Ledger issuer, ensure the TLS certificate public key is in the JWKS.
        # This step adds an additional layer of trustworthiness of the public keys used for verification.
        if self.is_confidential_ledger_issuer(issuer):
            pem = self.confidential_ledger_certs.get(issuer)
            if pem is None:
                raise ValueError(f"No TLS certificate for issuer {issuer}.")
            self._assert_tls_in_jwks(pem, jwks)

        return jwks

    def get_configuration(self, issuer: str):
        """
        Retrieve the transparency configuration from the issuer.
        """
        if not issuer:
            raise ValueError("Issuer cannot be empty")
        if not is_hostname(issuer):
            raise ValueError(f"Issuer {issuer} is not a bare hostname or host:port")

        issuer = issuer.lower()
        return self._client_for_issuer(issuer).get(
            "https://" + issuer + "/.well-known/transparency-configuration",
            headers={"Accept": "application/cbor"},
        )

    def is_confidential_ledger_issuer(self, issuer: str) -> bool:
        # Classify the entire namespace so invalid ledger names cannot fall back
        # to ordinary TLS. Validate the ledger name before looking up its identity.
        hostname, _, _ = issuer.lower().partition(":")
        return hostname.endswith(CONFIDENTIAL_LEDGER_DOMAIN_SUFFIX)

    def get_confidential_ledger_tls_pem(self, issuer: str):
        """
        Retrieve the TLS certificate for a Confidential Ledger issuer.
        """
        hostname, _, _ = issuer.lower().partition(":")
        if not is_hostname(issuer) or not _domain_matches(
            hostname, f"*{CONFIDENTIAL_LEDGER_DOMAIN_SUFFIX}"
        ):
            raise ValueError(f"Issuer {issuer} is not a valid Confidential Ledger host")
        service_name = hostname.split(".", 1)[0]
        identity_client = ConfidentialLedgerCertificateClient()  # type: ignore
        network_identity = identity_client.get_ledger_identity(ledger_id=service_name)
        tls_pem = (
            network_identity.get("ledgerTlsCertificate") if network_identity else None
        )
        if not isinstance(tls_pem, str) or not tls_pem.strip():
            raise ValueError(f"No TLS certificate found for issuer: {issuer}")
        return tls_pem


class DynamicTrustStore(TrustStore):
    """
    A dynamic trust store, based on a single service identity used to retrieve
    all keys from the service's transparency configuration endpoint.

    By default only issuers matching `DEFAULT_AUTHORIZED_DOMAINS` are resolved;
    any other issuer is rejected rather than implicitly trusted. Pass
    `authorized_domains` to override the patterns, which are hostnames
    optionally with a port. A leading "*." matches exactly one DNS label,
    e.g. "*.confidential-ledger.azure.com". Pass ["*"] to explicitly allow
    any issuer authority.
    """

    def __init__(
        self,
        client: Optional[DynamicTrustStoreClient] = None,
        authorized_domains: Optional[List[str]] = None,
    ):
        if client is None:
            client = DynamicTrustStoreClient()
        self.client = client
        self.authorized_domains = (
            DEFAULT_AUTHORIZED_DOMAINS
            if authorized_domains is None
            else authorized_domains
        )

    @property
    def services(self):
        raise NotImplementedError()

    def is_authorized_issuer(self, issuer: str) -> bool:
        # The issuer is unverified input which is used to address the service
        # the keys are downloaded from, so require a hostname or host:port
        # before matching.
        if not is_hostname(issuer):
            return False
        return any(
            _domain_matches(issuer, pattern) for pattern in self.authorized_domains
        )

    def get_key(self, receipt: bytes) -> CertificatePublicKeyTypes:
        """
        Look up a service's public key based on the protected headers from a receipt.
        """
        parsed = crypto.decode_cose_sign1(receipt)
        cwt = parsed.phdr[CWTClaims]
        key_id = parsed.phdr[KID]
        issuer = cwt[CWT_ISS]
        if not self.is_authorized_issuer(issuer):
            raise ValueError(
                f"Issuer {issuer} is not an authorized domain; "
                f"refusing to download its keys"
            )
        jwk_set = self.client.get_jwks(issuer.lower())
        jwks = jwk_set["keys"]
        keys = {key["kid"].encode(): key for key in jwks}
        if key_id not in keys:
            raise ValueError(f"Key ID {key_id} not found in JWKS for issuer {issuer}")
        key = keys[key_id]
        pem_key = jwk.JWK.from_json(json.dumps(key)).export_to_pem()
        key = load_pem_public_key(pem_key, default_backend())
        return key  # type: ignore


class FallbackTrustStore(TrustStore):
    """
    A trust store which resolves keys from a local trust store first and, when
    the key is not held locally, downloads it from the issuing service.

    This makes verification work out of the box for services whose keys can be
    retrieved online, such as *.confidential-ledger.azure.com, while still
    preferring keys that were provisioned offline.

    The source used for each successive lookup is recorded in `verification_key_sources`,
    in the order the keys were requested.
    """

    def __init__(self, local: TrustStore, remote: DynamicTrustStore):
        self.local = local
        self.remote = remote
        self.verification_key_sources: List[str] = []

    @property
    def services(self):
        return self.local.services

    def get_key(self, receipt: bytes) -> CertificatePublicKeyTypes:
        try:
            key = self.local.get_key(receipt)
            self.verification_key_sources.append("trust_store")
            return key
        except (KeyError, ValueError) as local_error:
            try:
                key = self.remote.get_key(receipt)
            except Exception as remote_error:
                raise ValueError(
                    f"Key not found in the local trust store ({local_error}) "
                    f"and could not be downloaded ({remote_error})"
                ) from remote_error
            self.verification_key_sources.append("downloaded")
            return key
