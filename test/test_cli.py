# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

import json
import shlex
from hashlib import sha256
from pathlib import Path

import pycose.headers
import pytest
from cryptography.x509 import ExtendedKeyUsage, load_der_x509_certificate
from loguru import logger as LOG

from pyscitt import crypto
from pyscitt.cli.governance import (
    SCITT_CONSTITUTION_MARKER_END,
    SCITT_CONSTITUTION_MARKER_START,
)
from pyscitt.cli.main import main
from pyscitt.client import SCITT_API_VERSION_2027_01_31, Client
from pyscitt.governance import ProposalNotAccepted
from pyscitt.receipt import decode_inclusion_proofs

from .infra.assertions import service_error
from .infra.generate_cacert import generate_ca_cert_and_key


@pytest.fixture
def run(request):
    def f(*cmd, with_service_url=False, with_member_auth=False):
        args = [str(c) for c in cmd]

        # We necessary, we insert extra flags that depend on the service we are running against.
        # We request the fixtures dynamically by using `getfixturevalue` rather than as
        # dependencies of the `run` fixture, to avoid needlessly start a cchost process
        # if only running "offline" tests.
        if with_service_url:
            url = request.getfixturevalue("service_url")
            args.extend(["--url", url, "--development"])

        if with_member_auth:
            paths = request.getfixturevalue("member_auth_path")
            args.extend(["--member-cert", str(paths[0])])
            args.extend(["--member-key", str(paths[1])])

        LOG.info(shlex.join(["scitt"] + args))
        main(args)

    return f


def test_local_development(run, service_url, tmp_path: Path):
    # Note that unlike other commands, we don't need to set the --development flag, since that is
    # the default.
    run(
        "governance",
        "local_development",
        "--service-trust-store",
        tmp_path / "trust_store",
        "--url",
        service_url,
        with_member_auth=True,
    )


def test_adhoc_signer(run, tmp_path: Path):

    generate_ca_cert_and_key(
        output_dir=str(tmp_path),
        key_filename="cacert_privk.pem",
        cacert_filename="cacert.pem",
        alg="ES256",
        ec_curve="P-256",
        key_type="ec",
        eku="1.2.3",
    )
    (tmp_path / "statement.json").write_text(json.dumps({"foo": "bar"}))

    run(
        "sign",
        "--uses-cwt",
        "--key",
        tmp_path / "cacert_privk.pem",
        "--x5c",
        tmp_path / "cacert.pem",
        "--issuer",
        "foo.bar.baz",
        "--feed",
        "https://example.com/feed",
        "--statement",
        tmp_path / "statement.json",
        "--content-type",
        "application/json",
        "--out",
        tmp_path / "signed_statement.cose",
    )

    data = (tmp_path / "signed_statement.cose").read_bytes()
    msg = crypto.decode_cose_sign1(data)
    x5c = msg.get_attr(pycose.headers.X5chain)
    assert isinstance(x5c, list)
    assert len(x5c) == 2
    signing_cert = load_der_x509_certificate(x5c[0])
    eku_extension = signing_cert.extensions.get_extension_for_class(ExtendedKeyUsage)
    ekus = eku_extension.value
    assert len(ekus) == 1
    eku = ekus[0]
    assert eku.dotted_string == "1.2.3"
    content_type = msg.get_attr(pycose.headers.ContentType)
    assert content_type == "application/json"
    cwt = msg.get_attr(crypto.CWTClaims)
    assert cwt == {
        crypto.CWT_ISS: "foo.bar.baz",
        crypto.CWT_SUB: "https://example.com/feed",
    }


def test_extract_payload_from_cose(run, tmp_path: Path):
    generate_ca_cert_and_key(
        output_dir=str(tmp_path),
        key_filename="cacert_privk.pem",
        cacert_filename="cacert.pem",
        alg="ES256",
        ec_curve="P-256",
        key_type="ec",
    )
    (tmp_path / "statement.json").write_text(json.dumps({"foo": "bar"}))

    run(
        "sign",
        "--key",
        tmp_path / "cacert_privk.pem",
        "--x5c",
        tmp_path / "cacert.pem",
        "--content-type",
        "application/json",
        "--statement",
        tmp_path / "statement.json",
        "--out",
        tmp_path / "signed_statement.cose",
    )

    run(
        "split-payload",
        tmp_path / "signed_statement.cose",
        "--out",
        tmp_path / "payload.json",
    )

    data = (tmp_path / "payload.json").read_bytes()
    claims = json.loads(data)
    assert claims.get("foo") == "bar"


@pytest.mark.parametrize(
    "version_args", [[], ["--api-version", SCITT_API_VERSION_2027_01_31]]
)
def test_submit_wait_for_commit(
    run, tmp_path, cert_authority, configure_service, version_args
):
    """
    Test the CLI submit command with --wait-for-commit flag.
    This uses the synchronous flow (POST /entries?waitForCommit=true)
    and saves the receipt to the --transparent-statement output path.
    """
    identity = cert_authority.create_identity(
        alg="ES256", kty="ec", ec_curve="P-256", add_eku="2.999"
    )
    configure_service(
        {
            "policy": {
                "policyScript": f'export function apply(phdr) {{ return phdr.cwt.iss === "{identity.issuer}"; }}'
            }
        }
    )

    signed_statement = crypto.sign_json_statement(identity, {"foo": "bar"}, cwt=True)
    cose_path = tmp_path / "statement.cose"
    cose_path.write_bytes(signed_statement)

    output_path = tmp_path / "receipt.cose"

    run(
        "submit",
        cose_path,
        *version_args,
        "--transparent-statement",
        output_path,
        "--wait-for-commit",
        with_service_url=True,
    )

    assert output_path.exists()
    receipt_bytes = output_path.read_bytes()
    assert len(receipt_bytes) > 0

    # Verify the output is valid COSE
    msg = crypto.decode_cose_sign1(receipt_bytes)
    assert msg is not None


@pytest.mark.parametrize(
    "version_args", [[], ["--api-version", SCITT_API_VERSION_2027_01_31]]
)
def test_submit_default_async_flow(
    run, tmp_path, cert_authority, configure_service, version_args
):
    """
    Test the CLI submit command without --wait-for-commit (default).
    This uses the async flow (POST /entries → poll → receipt)
    and saves the transparent statement to the --transparent-statement output path.
    """
    identity = cert_authority.create_identity(
        alg="ES256", kty="ec", ec_curve="P-256", add_eku="2.999"
    )
    configure_service(
        {
            "policy": {
                "policyScript": f'export function apply(phdr) {{ return phdr.cwt.iss === "{identity.issuer}"; }}'
            }
        }
    )

    signed_statement = crypto.sign_json_statement(identity, {"foo": "bar"}, cwt=True)
    cose_path = tmp_path / "statement.cose"
    cose_path.write_bytes(signed_statement)

    output_path = tmp_path / "transparent_statement.cose"

    run(
        "submit",
        cose_path,
        *version_args,
        "--transparent-statement",
        output_path,
        with_service_url=True,
    )

    assert output_path.exists()
    receipt_bytes = output_path.read_bytes()
    assert len(receipt_bytes) > 0

    # Verify the output is valid COSE
    msg = crypto.decode_cose_sign1(receipt_bytes)
    assert msg is not None


def test_rfc10103_skip_confirmation(run, configure_service, receipt_issuer, capsys):
    configure_service(
        {"policy": {"policyScript": "export function apply() { return true; }"}}
    )
    run(
        "submit",
        "test/payloads/cts-hashv-cwtclaims-b64url.cose",
        "--api-version",
        SCITT_API_VERSION_2027_01_31,
        "--skip-confirmation",
        with_service_url=True,
    )
    output = capsys.readouterr().out
    assert f"receipt URL: https://{receipt_issuer}/entries/" in output
    assert "?api-version=2027-01-31" in output


@pytest.fixture
def service_trust_store_dir(client: Client, tmp_path: Path) -> Path:
    directory = tmp_path / "trust_store"
    directory.mkdir()
    keys = client.get("/.well-known/scitt-keys")
    keys.raise_for_status()
    (directory / "scitt-keys.cbor").write_bytes(keys.content)
    return directory


@pytest.mark.parametrize(
    "filepath",
    [
        "test/payloads/cts-hashv-cwtclaims-b64url.cose",
        "test/payloads/manifest.spdx.json.sha384.digest.cose",
        "test/payloads/css-attested-cosesign1-20250925.cose",
        "test/payloads/css-attested-cosesign1-20260302.cose",
        "test/payloads/proofbundle-s0-hash-envelope.cose",
    ],
)
def test_submit_and_validate(
    run, tmp_path, client: Client, configure_service, filepath, service_trust_store_dir
):
    allow_all_policy_script = "export function apply(phdr) {return true}"
    configure_service({"policy": {"policyScript": allow_all_policy_script}})

    with open(filepath, "rb") as f:
        cts_hashv_cwtclaims = f.read()

    statement = client.submit_signed_statement_and_wait(
        cts_hashv_cwtclaims
    ).response_bytes

    (tmp_path / "transparent_statement.cose").write_bytes(statement)

    run(
        "validate",
        tmp_path / "transparent_statement.cose",
        "--service-trust-store",
        service_trust_store_dir,
    )

    run(
        "pretty-receipt",
        tmp_path / "transparent_statement.cose",
    )


@pytest.mark.parametrize(
    "variant, expected_digest",
    [
        # S0 uses the shortest length encoding for each byte string.
        (
            "s0-hash-envelope",
            "2f83303fd413952b83b333f2149f22842a24b4c29be79bfe7e10876b8fb5e027",
        ),
        # S1 encodes the 64-byte signature length in two bytes instead of one.
        (
            "s1-hash-envelope-wide-signature-length",
            "5bdc357014b21eb5520c85abd9305b331a6a23c01e6d39b625d7698b6c8abb4e",
        ),
        # S2 encodes the 32-byte payload length in two bytes instead of one.
        (
            "s2-hash-envelope-wide-payload-length",
            "d1224d7591c72d4a0eba4f0ae2aab457dd6f67d1d6f82737c21bd34a245173df",
        ),
        # S3 encodes the 1024-byte protected-header length in four bytes instead of two.
        (
            "s3-hash-envelope-wide-protected-length",
            "131105d07cb1add97c77f385cd76116b9843d4f5087ca96fc6a96d67b44c3f61",
        ),
    ],
)
def test_submit_preserves_statement_encoding(
    run,
    tmp_path,
    client: Client,
    configure_service,
    service_trust_store_dir,
    variant,
    expected_digest,
):
    """Registration must not canonically re-encode differently encoded statements.

    Each raw receipt must bind the original bytes to the distinct digest from #500.
    """
    configure_service(
        {"policy": {"policyScript": "export function apply(phdr) {return true}"}}
    )
    path = Path(__file__).parent / "payloads" / f"proofbundle-{variant}.cose"
    statement = path.read_bytes()
    receipt = client.submit_signed_statement_and_wait_for_receipt(
        statement
    ).response_bytes
    (proof,) = decode_inclusion_proofs(crypto.decode_cose_sign1(receipt).uhdr)[396][-1]
    claims_digest = proof[1][2]  # Third field of the inclusion proof's leaf.
    assert claims_digest == sha256(statement).digest() == bytes.fromhex(expected_digest)

    receipt_path = tmp_path / "receipt.cose"
    receipt_path.write_bytes(receipt)
    run(
        "validate",
        path,
        "--receipt",
        receipt_path,
        "--offline",
        "--service-trust-store",
        service_trust_store_dir,
    )


def test_production_transparent_statement(run, capsys):
    fixtures = Path(__file__).parent / "transparent_statements" / "esrp-cts-cp"
    statement = fixtures / "1227.572226.cose"

    run("validate", statement, "--offline", "--service-trust-store", fixtures)
    result = json.loads(capsys.readouterr().out)
    assert result["transparent"] is True
    (receipt,) = result["receipts"]
    assert receipt["verification_key_source"] == "trust_store"
    assert receipt["issuer"] == "esrp-cts-cp.confidential-ledger.azure.com"
    assert receipt["registration_txid"] == "1227.572226"
    assert receipt["signature_txid"] == "1227.572227"

    run("pretty-receipt", statement)
    metadata = json.loads(capsys.readouterr().out)["extracted_metadata"]
    assert metadata["kind"] == "transparent_statement"
    assert metadata["receipts"][0]["registration_txid"] == receipt["registration_txid"]


@pytest.mark.isolated_test
class TestUpdateScittConstitution:
    # These tests run in an isolated cchost process. This ensures that if
    # something goes wrong with the test and leaves the service with an invalid
    # constitution, the other tests can carry on unaffected.
    #
    # The isolated process is shared by the entire class though, so one broken
    # test could still affect other tests of this class.

    @pytest.fixture(autouse=True)
    def original_constitution(self, run, tmp_path_factory):
        """
        Save the original constitution and restore it after the test has run.
        The fixture provides the core constitution's contents, that is with the
        SCITT amendments stripped.

        It is marked as autouse, making the save/restore automatic for all tests
        in this class.
        """
        tmp = tmp_path_factory.mktemp("original_constitution")
        path = tmp / "constitution.js"
        run(
            "governance",
            "constitution",
            "--output",
            path,
            with_service_url=True,
        )

        try:
            parts = path.read_text().split(SCITT_CONSTITUTION_MARKER_START)
            core_constitution = parts[0]

            # Propose a new constitution, truncating anything after the marker.
            # This provides a consistent starting point for all the tests.
            core_path = tmp / "core_constitution.js"
            core_path.write_text(core_constitution)
            run(
                "governance",
                "propose_constitution",
                "--constitution-file",
                core_path,
                with_service_url=True,
                with_member_auth=True,
            )

            yield core_constitution

        finally:
            # Whatever happens in the test, do our best to restore it.
            run(
                "governance",
                "propose_constitution",
                "--constitution-file",
                path,
                with_service_url=True,
                with_member_auth=True,
            )

    @pytest.fixture
    def update_scitt_constitution(self, run, tmp_path):
        def f(script, include_markers=True, yes=True):
            path = tmp_path / "scitt.js"
            if include_markers:
                path.write_text(
                    SCITT_CONSTITUTION_MARKER_START
                    + script
                    + SCITT_CONSTITUTION_MARKER_END
                )
            else:
                path.write_text(script)

            run(
                "governance",
                "update_scitt_constitution",
                "--scitt-constitution-file",
                path,
                *(["--yes"] if yes else []),
                with_service_url=True,
                with_member_auth=True,
            )

        return f

    def test_update_scitt_constitution(self, run, tmp_path, update_scitt_constitution):
        proposal = tmp_path / "proposal.json"
        proposal.write_text(json.dumps({"actions": [{"name": "my_action"}]}))

        # The my_action action does not exist yet.
        with service_error("my_action: no such action"):
            run(
                "governance",
                "propose_generic",
                "--proposal-path",
                proposal,
                with_service_url=True,
                with_member_auth=True,
            )

        update_scitt_constitution(
            'actions.set("my_action", new Action(function(args) { }, function(args) { }))'
        )

        run(
            "governance",
            "propose_generic",
            "--proposal-path",
            proposal,
            with_service_url=True,
            with_member_auth=True,
        )

        update_scitt_constitution(
            'actions.set("another_action", new Action(function(args) { }, function(args) { }))'
        )

        # After updating the constitution again, the my_action action will
        # fail to run, showing that we actually modified the SCITT constitution,
        # and didn't just append to it.
        with service_error("my_action: no such action"):
            run(
                "governance",
                "propose_generic",
                "--proposal-path",
                proposal,
                with_service_url=True,
                with_member_auth=True,
            )

    def test_invalid_constitution(self, update_scitt_constitution):
        with pytest.raises(RuntimeError, match="does not start with marker"):
            update_scitt_constitution("", include_markers=False)

        with pytest.raises(RuntimeError, match="does not end with marker"):
            update_scitt_constitution(
                SCITT_CONSTITUTION_MARKER_START, include_markers=False
            )

        with pytest.raises(RuntimeError, match="does not end with marker"):
            update_scitt_constitution(
                SCITT_CONSTITUTION_MARKER_START
                + SCITT_CONSTITUTION_MARKER_END
                + "// Trailing",
                include_markers=False,
            )

    def test_trailing_text(
        self, run, original_constitution, update_scitt_constitution, tmp_path
    ):
        # Write a constitution with the right markers, but with some text after it.
        # We can't use update_scitt_constitution for this because of its safety rails so
        # we use the more low-level propose_constitution.
        tmp_path.joinpath("constitution.js").write_text(
            original_constitution
            + SCITT_CONSTITUTION_MARKER_START
            + SCITT_CONSTITUTION_MARKER_END
            + "// Trailing stuff"
        )

        run(
            "governance",
            "propose_constitution",
            "--constitution-file",
            tmp_path / "constitution.js",
            with_service_url=True,
            with_member_auth=True,
        )

        # Allowing this would be bad, as it would risk dropping the trailing text.
        with pytest.raises(
            RuntimeError,
            match="Existing constitution does not end with the right marker",
        ):
            update_scitt_constitution("")

    def test_race_condition(self, update_scitt_constitution, monkeypatch):
        # We want to make two concurrent modifications to the constitution, and
        # make sure update_scitt_constitution detects this.
        # The way we do this is by running update_scitt_constitution in interactive mode (yes=False),
        # but monkeypatch the input() function. The input will always return yes
        # to proceed, but before doing so it makes its own change to the constitution
        def confirm(*args):
            try:
                update_scitt_constitution("// Concurrent change")
            except ProposalNotAccepted:
                raise RuntimeError("concurrent change not accepted")
            return "yes"

        monkeypatch.setattr("builtins.input", confirm)
        with pytest.raises(ProposalNotAccepted):
            update_scitt_constitution("// Main change", yes=False)
