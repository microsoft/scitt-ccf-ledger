# SCITT Standard alignment

## Signed Statement Inputs

scitt-ccf-ledger accepts Signed Statement inputs as specified in Section 4.2 of the [Architecture Draft 11](https://datatracker.ietf.org/doc/draft-ietf-scitt-architecture/11/). See tests for details.

## Registration Policy

scitt-ccf-ledger implements registration policy as specified in Section 4.1.1 of the [Architecture Draft 11](https://datatracker.ietf.org/doc/draft-ietf-scitt-architecture/11/). See configuration for details. 

## Hashed Envelope Format

scitt-ccf-ledger has no specific support for the [Hashed Envelope Format Draft](https://cose-wg.github.io/draft-ietf-cose-hash-envelope/draft-ietf-cose-hash-envelope.html), which is not currently implementable because the Header Parameters it introduces have undefined value.

Alignment will require that scitt-ccf-ledger passes these values through correctly, and exposes them to registration policy, which can be captured by a testcase.

## Transparent Statement Output

scitt-ccf-ledger returns Transparent Statement outputs as specified in Section 4.4 of the [Architecture Draft 11](https://datatracker.ietf.org/doc/draft-ietf-scitt-architecture/11/). See tests for details.

## Receipts

scitt-ccf-ledger returns COSE Receipts, either standalone or embedded in Transparent Statement outputs, as specified in Section 4 of the [COSE Receipt Draft 8](https://datatracker.ietf.org/doc/draft-ietf-cose-merkle-tree-proofs/08/), using proofs that follow the [CCF Tree algorithm profile Draft 3](https://datatracker.ietf.org/doc/draft-birkholz-cose-receipts-ccf-profile/03/).

Transparent Statements and their embedded receipts can be verified independently of the service, for example with [scitt-verifier](https://github.com/microsoft/scitt-verifier). See [Available clients](clients.md#scitt-verifier-cli).

## API

Select the registration protocol with the `api-version` query parameter.
The version changes the HTTP exchange, not the registration policy, stored
statement, receipt proof or transaction ID.

| `api-version` | `POST /entries` without `waitForCommit` | Pending `GET /entries/{txid}` | Receipt media type |
| --- | --- | --- | --- |
| `2027-01-31` ([RFC 10103](https://www.rfc-editor.org/rfc/rfc10103.html)) | `202` with an empty body and receipt `Location` | `204` with `Cache-Control: no-store` | `application/cose` |
| `2026-03-26` ([SCRAPI Draft 09](https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/09/)) | `303` to the entry | `302` to the entry | `application/scitt-receipt+cose` |
| Omitted or unrecognized | `202` with a CBOR operation and `Location` pointing to `/operations/{txid}` | `503` (poll the operation instead) | `application/cose` |

For `2027-01-31`, configure [the receipt issuer](configuration.md#receipt-issuance)
as the public service hostname and optional port. Submit a signed statement
as `application/cose`. Both `202` and an inline `201` (`waitForCommit=true`)
return an HTTPS `Location` that includes the API version. A forwarded write
can return `202` even when `waitForCommit` was requested. Poll that URL with
`Accept: application/cose` until `200` returns the receipt. A `404` means
there is no receipt, including when registration failed. Receipt resolution
uses the primary so a lagging replica cannot report a false `404`.
`GET /entries/{txid}/statement` remains a separate convenience endpoint.

Send `Accept: application/cbor` to `/.well-known/scitt-keys` and
`/.well-known/scitt-keys/{kid}`. With `2027-01-31`, the latter accepts either
the raw CCF key ID or unpadded base64url of its COSE `kid` bytes. Retain the
verification key for as long as the receipt is needed.

This is opt-in support in the ledger and [pyscitt](../pyscitt/README.md#api-version),
not a change to the Azure REST contract or .NET SDK. CCF 7.0.33 can still
emit JSON errors before application dispatch (for example, `401`) and adds
`Content-Length: 0` to empty HTTP/1 `204` responses. Those framework behaviors
remain limitations on full conformance.
