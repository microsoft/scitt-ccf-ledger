# pyscitt: Python CLI tools for SCITT CCF Ledger

Tools to interact with a SCITT CCF Ledger and to verify transparent statements.

For more information, please find the `scitt-ccf-ledger` repository at https://github.com/microsoft/scitt-ccf-ledger.

Package sources are available at https://github.com/microsoft/scitt-ccf-ledger/tree/main/pyscitt.

## Installation

```bash
pip install pyscitt
```

## API version

Use `2027-01-31` to opt into RFC 10103 on a ledger running that version:

```python
from pyscitt.client import Client

client = Client(url, api_version="2027-01-31")
pending = client.submit_signed_statement(signed_statement)
receipt = client.wait_for_entry(pending)
```

Passing the pending submission preserves the receipt URL and any initial
`Retry-After` hint. For a single call, use `submit_signed_statement_and_wait_for_receipt`
or `submit_signed_statement_wait_for_commit`. To obtain a transparent
statement instead, use `submit_signed_statement_and_wait` or the CLI:

```sh
scitt submit signed.cose --url "$LEDGER_URL" --api-version 2027-01-31 --transparent-statement transparent.cose
```

The default is still `2026-03-26`. Keep that version for older deployments.
An older server can accept the new version as a legacy submission. If pyscitt
reports an operation URL instead of a receipt URL, check the returned
transaction ID before resubmitting.

