# scitt-ccf-ledger

[![Build and test](https://github.com/microsoft/scitt-ccf-ledger/actions/workflows/build-test.yml/badge.svg)](https://github.com/microsoft/scitt-ccf-ledger/actions/workflows/build-test.yml) [![Build Status](https://dev.azure.com/github-private/microsoft/_apis/build/status%2FOneBranch%2Fscitt-ccf-ledger-wrapper%2Fscitt-ccf-ledger-wrapper-Official?repoName=microsoft%2Fscitt-ccf-ledger&branchName=main)](https://dev.azure.com/github-private/microsoft/_build/latest?definitionId=1209&repoName=microsoft%2Fscitt-ccf-ledger&branchName=main)

This repository contains the source code for scitt-ccf-ledger, an application
that runs on top of [CCF](https://github.com/microsoft/CCF) implementing draft standards developed within the IETF. See [SCITT Standard alignment](docs/scitt.md).

The purpose of scitt-ccf-ledger is to provide transparent provenance for artefacts in digital supply chains. It achieves this by allowing signed claims about artefacts to be submitted to a secure, immutable ledger and returning receipts that prove the claims have been stored and registration policies applied.

This project is open source to facilitate auditability and academic collaboration. We are keen to engage in research collaboration on this project. Please reach out to discuss this by opening an issue.

## Quick start

The instructions below guide you through building and deploying a local instance of scitt-ccf-ledger for development and testing purposes.

Being a CCF application, scitt-ccf-ledger targets AMD SEV-SNP, but also supports running on x86-64 hardware without TEE support in what is called *virtual* mode.

All instructions below assume a Linux operating system and the availability of Docker and Python.

> Note that `run-dev.sh` configures the network in a way that is not suitable for production; in particular it generates an ad-hoc governance member key pair, disables API authentication, and sets a permissive policy.

First, start the service in one terminal window:

```sh
./docker/build.sh
./docker/run-dev.sh

# Output will show:
# ...
# 2025-11-06T13:10:51.559932Z        100 [info ] CCF/src/host/socket.h:49             | TCP RPC Client listening on 0.0.0.0:8000
# ...
# 2025-11-06T13:11:01.743871Z -0.012 0   [info ] CCF/src/node/rpc/frontend.h:949      | Opening frontend
# 2025-11-06T13:11:01.743882Z -0.012 0   [info ] CCF/src/node/node_state.h:2581       | Service open at seqno 9
# ...
```

Then, in **another terminal** window, you can submit a test signed statement and obtain a transparent statement. The CLI defaults to `api-version=2027-01-31`. For a Draft 09 ledger, add `--api-version 2026-03-26`.

```sh
# Use the Python virtual environment that was set up in the previous step
source venv/bin/activate
# Use the CLI to submit a test payload
scitt submit test/payloads/manifest.spdx.json.sha384.digest.cose --development --url "https://localhost:8000" --transparent-statement output.cose

# Registered test/payloads/manifest.spdx.json.sha384.digest.cose as transaction 2.13
# Received output.cose
```

The CLI follows the receipt URL returned with `202 Accepted`, polls through any `204 No Content` responses, and downloads the transparent statement once the receipt is available.

Alternatively, `--wait-for-commit` requests an inline `201 Created` receipt and saves the receipt rather than a transparent statement. If the service returns `202`, the CLI polls for the receipt instead:

```sh
scitt submit test/payloads/manifest.spdx.json.sha384.digest.cose --development --url "https://localhost:8000" --transparent-statement receipt.cose --wait-for-commit
```

## Supported inputs

See [inputs.md](./docs/inputs.md) to understand what you can register and store in the service.

## Usage examples

See the [demo/](demo/) directory for steps to launch and use the service.

## Development and testing

See [DEVELOPMENT.md](DEVELOPMENT.md) for instructions on building, running, and testing scitt-ccf-ledger.

## Available clients

See [clients.md](./docs/clients.md) for a list of available clients to interact with the service.

## Configuration

See [configuration.md](./docs/configuration.md) for instructions on how to configure registration policies and authentication.

## Reproducing builds

See [reproducibility.md](./docs/reproducibility.md) for instructions on reproducing builds.

## Contributing

This project welcomes contributions and suggestions. Please see the [Contribution guidelines](CONTRIBUTING.md).

### Trademarks 

This project may contain trademarks or logos for projects, products, or services. Authorized use of Microsoft trademarks or logos is subject to and must follow Microsoft’s Trademark & Brand Guidelines. Use of Microsoft trademarks or logos in modified versions of this project must not cause confusion or imply Microsoft sponsorship. Any use of third-party trademarks or logos are subject to those third-party’s policies.
