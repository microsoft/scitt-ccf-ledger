# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""
Request logging on a three-node network.

Single-node tests cannot exercise how SCITT's END records interact with CCF's
forwarding and redirection. This checks, across all nodes, that each request
gets exactly one END with its final status:

- Internally forwarded writes: the backup, which only forwards the request,
  must not log a completion, and the primary logs one END. CCF never invokes
  the consensus callback for forwarded responses, so forwarded waitForCommit is
  logged synchronously and returns 303 rather than 201.
- Redirected writes: the backup logs an END for its 307, and the primary logs
  the followed request. waitForCommit is logged after commit with 201.

Run from the repository root with CCF's test infrastructure importable, for
example through run_request_logging_network_tests.sh.
"""

import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import httpx

import infra.e2e_args
import infra.interfaces
import infra.network
from pyscitt import crypto, governance
from pyscitt.client import Client
from pyscitt.local_key_sign_client import LocalKeySignClient

from .infra.x5chain_certificate_authority import X5ChainCertificateAuthority

CLIENT_REQUEST_ID_HEADER = "x-ms-client-request-id"
REQUEST_ID_HEADER = "x-ms-request-id"
TX_ID_HEADER = "x-ms-ccf-transaction-id"
API_VERSION = "2026-03-26"
CONSTITUTION = Path(__file__).resolve().parent.parent / "app" / "constitution"
CONCURRENT_WRITES = 12


def add_arguments(parser):
    routing = parser.add_mutually_exclusive_group(required=True)
    routing.add_argument("--forwarding", action="store_true")
    routing.add_argument("--redirect", action="store_true")
    parser.set_defaults(
        initial_member_count=1,
        initial_user_count=0,
        constitution=[
            str(CONSTITUTION / name)
            for name in (
                "validate.js",
                "apply.js",
                "resolve.js",
                "actions.js",
                "scitt.js",
            )
        ],
    )


class Logs:
    def __init__(self, args, nodes):
        self.paths = {
            node.local_node_id: Path(args.workspace)
            / f"{args.label}_{node.local_node_id}"
            / "out"
            for node in nodes
        }

    def read(self, client_request_id):
        return {
            node_id: [
                line
                for line in path.read_text(errors="replace").splitlines()
                if f"ClientRequestId={client_request_id} " in line
            ]
            for node_id, path in self.paths.items()
        }

    def wait(self, client_request_id, expected_ends):
        deadline = time.monotonic() + 30
        while True:
            logs = self.read(client_request_id)
            ends = sum("::END::" in line for lines in logs.values() for line in lines)
            if ends >= expected_ends:
                break
            assert time.monotonic() < deadline, logs
            time.sleep(0.1)
        # Wait for any duplicate END that a regression might emit later.
        time.sleep(1)
        return self.read(client_request_id)


def check_end(lines, response, *, started, tx_id):
    starts = [line for line in lines if "::START::" in line]
    ends = [line for line in lines if "::END::" in line]
    assert len(starts) == int(started), lines
    assert len(ends) == 1, lines
    end = ends[0]
    assert "::END:: Stage=MAIN " in end, end
    assert f" Status={response.status_code} " in end, end
    request_id = response.headers[REQUEST_ID_HEADER]
    assert re.search(rf" RequestId={request_id}(\s|$)", end), end
    if tx_id is None:
        assert " TxId=" not in end, end
    else:
        assert f" TxId={tx_id} " in end, end


def check_no_logs(logs, node_ids):
    for node_id in node_ids:
        assert not logs[node_id], (node_id, logs[node_id])


def main():
    args = infra.e2e_args.cli_args(
        add_arguments,
        additional_cli_argument_config_paths={"forwarding": None, "redirect": None},
    )
    hosts = []
    for _ in range(3):
        host = infra.interfaces.HostSpec().with_args(args)
        interface = host.get_primary_interface()
        interface.host = "127.0.0.1"
        interface.port = 0
        interface.redirections = (
            infra.interfaces.RedirectionConfig() if args.redirect else None
        )
        hosts.append(host)

    with infra.network.network(
        hosts,
        binary_directory=args.binary_dir,
        library_directory=args.library_dir,
        check_file_invariants=False,
    ) as network:
        network.start(args)
        network.open(args)
        primary, _ = network.find_primary()
        backup = network.find_any_backup(primary)
        others = [
            node.local_node_id
            for node in network.nodes
            if node.local_node_id not in (primary.local_node_id, backup.local_node_id)
        ]
        primary_url = f"https://{primary.get_public_rpc_address()}"
        backup_url = f"https://{backup.get_public_rpc_address()}"
        common = Path(network.common_dir)
        client = Client(
            primary_url,
            development=True,
            member_auth=LocalKeySignClient(
                (common / "member0_cert.pem").read_text(),
                (common / "member0_privk.pem").read_text(),
            ),
        )
        client.governance.propose(
            governance.set_scitt_configuration_proposal(
                {
                    "authentication": {"allowUnauthenticated": True},
                    "policy": {
                        "policyScript": "export function apply(phdr) { return true; }"
                    },
                }
            ),
            must_pass=True,
        )
        network.wait_for_all_nodes_to_commit(primary)
        client.session.close()

        authority = X5ChainCertificateAuthority(kty="ec")
        identity = authority.create_identity(
            alg="ES256", kty="ec", ec_curve="P-256", add_eku="2.999"
        )
        statement = crypto.sign_json_statement(identity, {"logging": True}, cwt=True)
        logs = Logs(args, network.nodes)

        with httpx.Client(verify=False, timeout=30) as http:

            def register(url, client_request_id, wait_for_commit):
                return http.post(
                    url + "/entries",
                    params={
                        "api-version": API_VERSION,
                        "waitForCommit": str(wait_for_commit).lower(),
                    },
                    headers={
                        CLIENT_REQUEST_ID_HEADER: client_request_id,
                        "content-type": "application/cose",
                    },
                    content=statement,
                )

            def check_registration(target, wait_for_commit):
                client_request_id = uuid4().hex
                url = primary_url if target is primary else backup_url
                response = register(url, client_request_id, wait_for_commit)
                assert response.headers[CLIENT_REQUEST_ID_HEADER] == client_request_id
                if target is primary:
                    assert response.status_code == (
                        201 if wait_for_commit else 303
                    ), response.text
                    found = logs.wait(client_request_id, 1)
                    check_end(
                        found[primary.local_node_id],
                        response,
                        started=True,
                        tx_id=response.headers[TX_ID_HEADER],
                    )
                    check_no_logs(found, [backup.local_node_id, *others])
                elif args.redirect:
                    assert response.status_code == 307, response.text
                    redirect = response
                    response = http.post(
                        redirect.headers["location"],
                        headers={
                            CLIENT_REQUEST_ID_HEADER: client_request_id,
                            "content-type": "application/cose",
                        },
                        content=statement,
                    )
                    assert response.status_code == (
                        201 if wait_for_commit else 303
                    ), response.text
                    found = logs.wait(client_request_id, 2)
                    check_end(
                        found[backup.local_node_id],
                        redirect,
                        started=False,
                        tx_id=None,
                    )
                    check_end(
                        found[primary.local_node_id],
                        response,
                        started=True,
                        tx_id=response.headers[TX_ID_HEADER],
                    )
                    check_no_logs(found, others)
                else:
                    # Forwarded responses bypass the consensus callback.
                    assert response.status_code == 303, response.text
                    found = logs.wait(client_request_id, 1)
                    check_end(
                        found[primary.local_node_id],
                        response,
                        started=True,
                        tx_id=response.headers[TX_ID_HEADER],
                    )
                    check_no_logs(found, [backup.local_node_id, *others])

            for target in (primary, backup):
                for wait_for_commit in (False, True):
                    check_registration(target, wait_for_commit)

            with ThreadPoolExecutor(max_workers=CONCURRENT_WRITES) as executor:
                futures = [
                    executor.submit(
                        check_registration, (primary, backup)[index % 2], index % 4 > 1
                    )
                    for index in range(CONCURRENT_WRITES)
                ]
                for future in futures:
                    future.result()

    print(f"PASS: request logging, {'redirect' if args.redirect else 'forwarding'}")


if __name__ == "__main__":
    main()
