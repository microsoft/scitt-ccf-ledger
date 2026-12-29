# pyscitt: Python CLI tools for SCITT CCF Ledger

Tools to interact with a SCITT CCF Ledger and to verify transparent statements.

For more information, please find the `scitt-ccf-ledger` repository at https://github.com/microsoft/scitt-ccf-ledger.

Package sources are available at https://github.com/microsoft/scitt-ccf-ledger/tree/main/pyscitt.

## Installation

```bash
pip install pyscitt
```

## API version

pyscitt 0.18.0 and the CLI default to `2027-01-31` (RFC 10103):

```python
from pyscitt.client import Client

client = Client(url)
pending = client.submit_signed_statement(signed_statement)
receipt = client.wait_for_entry(pending)
```

Passing the pending submission preserves the receipt URL and any initial
`Retry-After` hint. For a single call, use `submit_signed_statement_and_wait_for_receipt`
or `submit_signed_statement_wait_for_commit`. To obtain a transparent
statement instead, use `submit_signed_statement_and_wait` or the CLI:

```sh
scitt submit signed.cose --url "$LEDGER_URL" --transparent-statement transparent.cose
```

For deployments that only support Draft 09, use
`Client(url, api_version="2026-03-26")` or `scitt submit --api-version 2026-03-26`.
`api_version=None` still omits the query parameter and selects the legacy protocol.
An older server can accept the new version as a legacy submission. If pyscitt
reports an operation URL instead of a receipt URL, check the returned
transaction ID before resubmitting. The client does not replay the write.

