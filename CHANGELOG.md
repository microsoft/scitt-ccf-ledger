# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Upgrade notes
- Request logs now contain exactly one `::END:: Stage=MAIN` record per request,
  written at final completion with the final HTTP status. Locally committed
  requests carry `TxId` on that record; the separate `Stage=POSTCOMMIT` END
  record is no longer emitted. Queries that read `TxId` from POSTCOMMIT records
  or count both stages should use the MAIN record.
- Requests that end before a SCITT handler runs now also get an
  `::END:: Stage=MAIN` record, but no `::START::`: JWT authentication failures
  (401), follower redirects to the primary (307), unknown routes (404),
  unsupported verbs (405) and OPTIONS (204). START and END therefore no longer
  pair one-to-one. Monitors that pair them should join on `RequestId` or count
  only END records that have a matching START. For 404, 405 and OPTIONS, the END
  replaces the `DispatchFailedEvent: <path> <status>` line, which remains only
  for requests CCF rejects before routing, such as before the service opens or
  under backpressure.
- For `waitForCommit=true` registrations, END is written after the transaction
  commits, so `TimeMs` now includes the commit wait. Requests internally
  forwarded from a backup are not held for commit, so their `TimeMs` is
  unchanged.
- CCF 7.0.31 requires `client_connection_timeout` to be at least `1ms`, even
  with legacy node-to-node channels. The repository's node configurations omit
  it and retain the `2s` default; node-to-node TLS remains opt-in.
- Fluentd drop reports now use structured `key=value` fields and are limited
  to one per `drop_report_interval` (default `1min`) per collector. Update
  log-based alerts that expect the old `Dropped N trace events` message.

### Changes
- Update CCF to 7.0.31, including fencing local writes, signatures and snapshot
  evidence against primary step-down, snapshot receipt rollback fixes, and
  graceful handling of repeated shutdown signals.
- Expand request logging to authentication, routing and final framework
  failures, keeping the existing START/END field format.

## [0.22.0]
### Upgrade notes
- CCF 7.0.29 validates `accepted_endpoints` regular expressions at startup,
  including with `--check`; invalid patterns now prevent nodes from starting.
- Deployments using CCF's experimental Fluentd exporter must rename
  `observability.fluentd[].queue_capacity` to `max_queued_records`; the old key
  is ignored. Collectors must read envelope fields `pid` and `m_ts` instead of
  `process_id` and `h_ts`. The log message's nested `h_ts` is unchanged.

### Changes
- Update CCF to 7.0.30, including QuickJS stack, execution-time and direct-eval
  fixes, faster committed ledger chunk lookups, and availability of chunks
  committed during recovery as soon as the recovered service opens.
- Update CCF to 7.0.29, including stricter SNP certificate extension checks,
  startup validation of endpoint filters, and bounded Fluentd export queues.
- pyscitt 0.17.0 verifies receipts with `ccf.receipt.verify_cose` (CCF 7.0.24
  or later), rejecting malformed inclusion proofs and inconsistent roots.
- `scitt validate statement.cose --receipt receipt.cose` verifies a raw
  receipt against the exact bytes of the original signed statement with an
  empty unprotected header, without re-encoding it.
- Update CCF to 7.0.28, including QuickJS runtime fixes, application readiness
  checks in CCF's sandbox tools, and hardened key unwrapping and snapshot recovery.
- Update CCF to 7.0.27, adopting TAV 2.0's bounded CBOR parsing and unified
  exception API, and CCF's clarified service-isolation requirements for
  automatic recovery traffic.
- Remove the 64 KiB size cap for registrations admitted without HTTP
  authentication. `maxSignedStatementBytes` (default 1 MiB) limits all
  registrations.
- Remove the `GET /entries/txIds` endpoint and the entry and operations
  indexing strategies. Registrations no longer write to
  `public:scitt.operations`; entries already in the ledger are unaffected.
- `GET /operations/{txid}` is now answered from the transaction's commit
  status: the operation is running until the transaction commits, and then
  succeeded with an entry of the same ID. It no longer returns `404` for
  transaction IDs that aren't registrations or for operations older than
  1 hour.
- pyscitt 0.16.0: remove `Client.enumerate_statements`,
  `Client.wait_for_operation`, the `operation` argument of `get_receipt` and
  `get_transparent_statement`, and the `scitt retrieve` command. Submissions
  without `waitForCommit` only accept the `303 See Other` response, which the
  service returns for the client's default `api-version=2026-03-26`.
- Parse the certificates of a did:x509 signed statement's `x5chain` once while
  registering it, reusing them for the signing key, with CCF 7.0.25's
  `cose_key_from_x509`, and for did:x509 resolution.
- Remove the endpoints CCF installs on every application: `GET /api`,
  `/commit`, `/tx`, `/receipt` and `/receipt/cose`. Use `/node/commit` and
  `/node/tx` for the commit state, and SCITT's own endpoints for entries and
  receipts.
- Fix fresh pyscitt installations rejecting valid transparent statements in
  `scitt validate` and `scitt pretty-receipt` by decoding COSE_Sign1 arrays
  in a form compatible with `pycose` on `cbor2` 6.

[0.22.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.22.0

## [0.21.0]
### Upgrade notes
- Ledger signatures now use `CoseOnly`. Nodes using CCF's default `Dual`
  mode (0.19.0 and earlier) can no longer join. To upgrade an existing service
  from 0.19.0 or earlier, first upgrade it to 0.20.0 or 0.20.1.
- Existing services must update their SCITT constitution before enabling JWT
  schema policies. The new constitution restricts the supported schema
  profile at proposal time.

### Changes
- Pin OneBranch PR image builds to the exact merge commit verified by GitHub
  Actions, avoiding missing comparison records when the merge ref is regenerated.
- Add a daily CCF version updater that proposes upgrades within the current
  CCF major version as draft pull requests. Upgrades still require review
  and merging; publishing a SCITT release does not run the updater.
- Allow JWT claims to be validated with a constrained JSON Schema draft-07
  profile, supporting alternative managed-identity and issuer claim sets
  while preserving existing `requiredClaims` configurations.
- JSON adapter input and content-negotiation errors retain their intended HTTP
  status and JSON/OData response, and are logged as expected errors rather than
  unhandled server failures. JSON failures inside handlers remain server errors.
- Remove the QCBOR build dependency; SCITT now uses CCF's TAV CBOR API.
- Registrations admitted without HTTP authentication are capped at 64 KiB
  before decoding, or `maxSignedStatementBytes` if lower. JWT-authenticated
  registrations retain their configured size limit.
- COSE_Sign1 headers are decoded with the TAV CBOR API that CCF installs
  rather than QCBOR, so decoding now enforces the CBOR rules that CCF's
  signature verification already applied: the COSE_Sign1 tag must be the
  outermost tag, the protected header, payload and signature must be byte
  strings, and indefinite-length items, floating-point values, integers
  outside the signed 64-bit range and duplicate map labels are rejected
  anywhere in the message. Such statements were never accepted; they are now
  rejected with a decode error. Envelopes with other than four elements are
  now rejected, and a zero-length protected header is decoded as an empty map.
- A `crit` header parameter that lists a label absent from the protected
  header is now rejected when decoding, as required by
  [RFC 9052 Section 3.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-3.1).
  The verifier already rejected such statements for every label it accepts in
  `crit`, so no previously accepted statement is affected.
- Signed statements with an EdDSA (Ed25519) `x5chain` are now accepted, as
  CCF's COSE verifier supports them since 7.0.19.
- x509-signed statements are verified with CCF's COSE key API, and `did:x509`
  keys are matched by COSE key thumbprint.
- CBOR error responses, operation statuses and COSE_Key sets are encoded with
  the TAV CBOR API that CCF installs, rather than QCBOR. Error messages that
  are not valid UTF-8 (for example, quoting bytes from the request) are no
  longer echoed back, so that error responses are always valid CBOR.
- Update the `Azure.Security.CodeTransparency` .NET SDK used by the end-to-end
  tests to the stable 1.0.0 release (no longer a prerelease package).
- Update CCF to 7.0.23, retaining its exported Valijson headers for JWT claims
  schema validation and gaining fixes for service certificate renewal,
  recovery and snapshots larger than 2 GiB.
- `attestedsvc` COSE keys are parsed and validated with CCF's COSE key API when
  decoding, and their signatures are verified with CCF's COSE verifier. Only
  EC2 and RSA keys are accepted, as before, but validation is stricter: the
  key's `alg`, `key_ops` and `kid` are checked, EC2 points must be on the
  curve, RSA keys must be canonical and 2048 to 16384 bits long.
- The COSE_Keys served by `/.well-known/scitt-keys` and
  `/.well-known/scitt-keys/{kid}` now include `alg`.
- Cached historical states (used to serve receipts and transparent statements)
  now expire after 1 minute without a request, instead of CCF's default of
  30 minutes.

## [0.20.1]
### Changes
- Update CCF to 7.0.17 and align the Python CCF minimum version.
- Align the bundled `set_member` constitution action with CCF's explicit state
  digest update flow, fixing member creation on COSE-only ledgers and clearing
  stale acknowledgements when resetting a member.
- pyscitt 0.15.0: `scitt validate` and `scitt pretty-receipt` report what was verified
  as a structured document including the receipt and transparent statement URLs, and
  `scitt validate` downloads missing verification keys from authorized issuers
  (breaking: JSON output by default, see `--output text` and `--offline`).

## [0.20.0]
### Changes
- Update CCF to 7.0.16 and align the Python CCF minimum version.
- Use C++23, remove the retired `evercbor` link dependency, and use CCF's owning
  SNP attestation report API while preserving the verified policy details.

## [0.19.0]
### Changes
- 9b81478 Read Endpoints JWT policy enforcement configurable with allowUnauthenticatedReads flag (#420)
- 44a1ec3 use ccf dep (min 7.0.6) with expanded range of allowed crypto library versions (#431)
- 0ffd897 Bump azurelinux/base/core from 3.0.20260711 to 3.0.20260722 in /docker (#430)
- 6820111 Verify CCF RPM checksum before install (AB#38023378) (#429)
- 8268ffb Adds dotnet sdk based load test (#428)

## [0.18.2]
### Changes
- f797484 Bump azurelinux/base/core from 3.0.20260706 to 3.0.20260711 in /docker (#422)
- c114a66 Fix Azure Linux CI bootstrap package installation (#423)
- 668d188 Change Dependabot update interval from weekly to daily (#421)
- 377f58b Update CCF to 7.0.10 (#419)
- 0c00ba9 Update Azure.Security.CodeTransparency SDK to 1.0.0-beta.10 (#417)
- ec8d4f5 Bump azurelinux/base/core from 3.0.20260616 to 3.0.20260706 in /docker (#416)
- 8ae99bb Update CCF version to 7.0.9 (#415)

## [0.18.1]
### Changes
- b6ebc05 Bump azurelinux/base/core from 3.0.20260602 to 3.0.20260616 in /docker (#412)
- 055bb73 Convert kids to bstr and update to CCF 7.0.6 (#411)
- f0fef49 Simplify did:x509 resolution to use resolve_jwk() (#409)
- c83e83d Update README submit example to SCRAPI v09 redirect flow (#410)
- b5a4b5c Sync CCF version to 7.0.5, update constitution, and clean up constants (#408)
- 97f0b25 Suppressed CodeQL-SM04458 bug that is flagged in [SFI-PS3.1] (#406)
- f283198 Bump azurelinux/base/core from 3.0.20260519 to 3.0.20260602 in /docker (#405)
- 3425abe Bump azurelinux/base/core from 3.0.20260517 to 3.0.20260519 in /docker (#403)
- 30352ca Bump azurelinux/base/core from 3.0.20260510 to 3.0.20260517 in /docker (#402)
- 5eae0c0 Bump azurelinux/base/core from 3.0.20260506 to 3.0.20260510 in /docker (#401)
- bb0ff02 Bump azurelinux/base/core from 3.0.20260401 to 3.0.20260506 in /docker (#400)
- 5b75e08 Restrict permissions of token provided to bencher job (#399)

## [0.18.0]
### Changes
- 09b5c99 Update CCF to v7 and align API with SCRAPI v09 (#390)
- ccd92d2 add dotnet sdk evaluation regression test (#398)
- 7654281 Bump azurelinux/base/core from 3.0.20260304 to 3.0.20260401 in /docker (#391)

## [0.17.1]
### Changes
- b7c45ce Update CCF version from 6.0.26 to 6.0.27 (#389)
- 326610f Fix Python warnings from `test_load` (#388)

## [0.17.0]
### Changes
- 2926513 revert early cache cleanup and update local load test scripts to measure e2e latency (#387)
- 408a10f Drop hardcoded HISTORICAL_CACHE_SOFT_LIMIT, document CCF node config option (#385)
- cb20df1 Evict entries from cache after they were used to prevent cache from growing and depending on LRU eviction (#381)
- e177832 Update sample CSS policy to handle multiple products and allow higher TCB values (#380)
- 40f2ad7 Change operations removal from indexing strategy log from INFO to DEBUG (#386)
- 4c6b4d6 Update CCF version from 6.0.23 to 6.0.26 (#384)
- e696551 Remove retry-after header which slows down some clients who wait for a sec to retry (#383)
- 9983dd9 Bump azurelinux/base/core from 3.0.20260204 to 3.0.20260304 in /docker (#379)
- 5890213 Bump black from 26.1.0 to 26.3.1 in /test in the pip group across 1 directory (#378)
- 15b6c26 Add PPE CSS testcase (#376)
- 92c1733 Update detached/empty payload error message in COSE decoder (#371)
- 5860db8 Print issuer for each verified receipt in scitt validate (#369)
- 46862d5 Migrate CCF governance API calls to versioned API 2024-07-01 (#368)
- f1e3010 improve error in the case of an empty or nil payload within the cose (#370)
- 70e7055 Add configurable maxSignedStatementBytes to SCITT configuration (#364)
- 40b1ff6 Replace custom LRU cache with CCF's set_soft_cache_limit() (#365)
- 89ee97c Update load test include docker cpu and mem (#357)
- 40f7e5c Update cryptography package version to 46.* in tests (#366)
- 797c6cd Add support for Rego registration policies (rego-cpp 1.2.0) (#338)

## [0.16.5]
### Changes
- 56132cd Bump azurelinux/base/core from 3.0.20260107 to 3.0.20260204 in /docker (#362)
- d466c16 Update cryptography version to 46.* in setup.py (#361)
- eb2f430 Update CCF version from 6.0.21 to 6.0.23 (#360)
- e29be23 Remove failing pypi release step (#358)

## [0.16.4]
### Changes
- c4493a7 add a simple throughput benchmark calculation (#356)
- 659e5bc Update CCF version from 6.0.19 to 6.0.21 (#355)
- 57bc6b3 steps to sign with cosesigntool (#353)

## [0.16.3]
### Changes
- 02a6680 Update CCF version from 6.0.17 to 6.0.19 (#351)
- 165c443 Set redirection strategy for all endpoints and follow redirects in pyscitt CLI   (#350)
- 538676e Docs describing how to run on azure confidential containers (#349)
- 41e1dcb Bump azurelinux/base/core from 3.0.20251206 to 3.0.20260107 in /docker (#348)
- 0400bb2 Update cbor2 version requirement in setup.py (#346)
- 51602d7 Update CCF_VERSION to 6.0.17 (#347)

## [0.16.2]
### Changes
- 7d26f4d Update CCF version from 6.0.15 to 6.0.17 (#344)
- 09a998a Bump azurelinux/base/core from 3.0.20251106 to 3.0.20251206 in /docker (#343)
- d561159 Allow untagged iat(6) values (#341)
- 693dc69 Bump azurelinux/base/core from 3.0.20251030 to 3.0.20251106 in /docker (#342)
- c8349d5 Readme improvements (#340)
- 70d4b92 Bump azurelinux/base/core from 3.0.20250910 to 3.0.20251030 in /docker (#339)

## [0.16.1]
### Changes
- 874f312 Refactor Dockerfile to enable Dependabot detection of Azure Linux base image (#336)
- 949b296 Configure Dependabot for Docker updates (#337)
- 9ff6ad6 Update CCF version from 6.0.14 to 6.0.15 (#335)
- c0558e5 Update to Readme and addition of signed statement schemas (#333)
- f622d93 Fix Python type-checking error (#334)
- d447157 update changelog for 0.16.0 (#332)

## [0.16.0]
### Changes
- fa3f2d7 crit verification for x509 path (#331)
- f0c1a7e Update to attestedsvc map (#326)
- 9ac6e4c Update CCF version from 6.0.12 to 6.0.14 across all configuration files and code (#328)

## [0.15.2]
### Changes
- 935ff03 Update CCF version from 6.0.10 to 6.0.12 across all configuration files and code (#324)
- 66c9741 Drop unused profiles.h file (#323)
- ab6f66d Remove now-unnecessary test proxy (#320)
- 8af10e7 Use KS4 network in ADO PR builds (#322)
- 891b978 Use release builds for benchmarks (#318)
- ea20022 Add performance test for Attested Service signed statements (#319)

## [0.15.1]
### Changes
- 6493384 Expose reported TCB to policy (#316)
- df1a28d Remove default constructed attestation details (#315)
- 40ead73 Remove now-unused ifdefs present for OpenSSL 1.1.1 (pre-3) support (#314)
- a1cfc58 Expose host_data to registration policy (#313)

## [0.15.0]
### Changes
- adds changelog checks
- updates CCF to 6.0.10
- 4c57779 Adds latest attested signature to functional tests (#310)
- 29bdb67 Use private pip feed when building in ADO (#308)
- 2098d69 did:attestedsvc:msft-css-dev signature issuer verification with attestation verification and detail exposure to policy (#305)

## [0.14.3]
### Changes
- f7cc892 Update CCF version from 6.0.5 to 6.0.9 across all configuration files and code (#306)

## [0.14.2]
### Changes
- 06ddcc0 [CLI] Verify transparent statement using issuer endpoint in the receipt (#302)

## [0.14.1]
### Changes
- 3c95b0b Update CCF version from 6.0.3 to 6.0.5 across all configuration files and code (#303)
- cdcc431 Update CCF version from 6.0.1 to 6.0.3 across all configuration files (#301)
- 284b286 adds simple cose unit test to check if headers get parsed (#300)

## [0.14.0]
### Changes
- 535cf94 Fix release action after upgrade to Azure Linux 3 (#299)
- c84db70 Update to CCF 6.0.1 and use Azure Linux 3.0 (#298)

## [0.13.2]
### Changes
- e4e7473 Add option to redirect cchost logs to local port in SNP images (#296)
- 2617335 Removed apt.llvm.org from Docker Images (#295)

## [0.13.1]
### Changes
- 19b086d Add option to redirect cchost logs to file in SNP images (#294)
- 3992622 Removed Python dependencies step and launchpad repositories (#289)

## [0.13.0]
### Changes
- 6573a5c update demo readme and scripts and minor changes in pyscitt client and test infra module (#288)
- 9a5bf53 Document standard alignment of the implementation (#252)
- ea64668 Consolidate on IETF SCITT profile/policyScript (#278)
- 0da0b47 Update CCF to 6.0.0-rc0 (#284)
- 39470bf Add new test payload (#287)
- 19d20f4 Update runners to ubuntu-latest (#286)
- d8be7d0 Fix pretty receipt for COSE receipts (#271)
- 2c63a86 Align with scrapi feb4 (#274)
- 7fe83ed Support both python3.8 and 3.10 in docker (#281)
- ccd1537 Upgraded to Python3.10  (#280)
- 986fbb5 Removed launchpad.net repository (#279)

## [0.12.2]
### Changes
- d3c851a Update change log 0.12.1 (#276)
- a3ca4e5 update ccf to 6-dev20 (#275)
- f94a47d Delete dpkg list files containing ppa.lauchpad.net from docker images (#273)
- 8b87934 Move bencher from PoC to main readme (#269)
- 7a921ed Dead code removal pass (#270)
- 2e31535 Remove python from images, change version string, update reproducibility doc for amd sev snp (#265)
- fbf7ca4 Remove support for Notary signatures (#261)

## [0.12.1]

### Changes
* Upgrade to CCF 6.0.0-dev20 (#275)

## [0.12.0]
## [0.12.0-pre]
### Changes
- 1647ebe Update to CCF 6.0.0-dev16 (#259)
- de20351 Remove unnecessary submodule init from build script (#257)
- 7759208 Clean up SGX references (#258)
- 46b7720 Add /.well-known/transparency-configuration and /jwks endpoints (#253)
- 4ea33ee Use consistent camelCase in http api (#256)
- ce11795 Remove unused code (#255)
- 6877a7e Fix CTS demo scripts following the recent pyscitt CLI updates (#254)

## [0.11.0]
### Changes
- bfd6592 Adds fuzzing to POST entries endpoint (#251)
- 69b9f53 Upgrade to 6.0.0-dev8 and de-duplicate wrappers (#250)
- 52c2f40 Drop did:web sample (#249)
- 3328eeb Remove CCF_UNSAFE (#248)
- 1cc543b Implement COSE receipts in scitt-ccf-ledger (#245)
- 97799de Adds ASAN build to GH actions (#239)
- 12bf0b0 Set up CODEOWNERS (#242)
- 312bb89 Remove deprecated governance signing type (#235)

## [0.10.3]
### Changes
- 474d31c Relax CCF version in Python dependencies in Pyscitt library (#234)

## [0.10.2]

### Changes
* Upgrade to CCF 5.0.10 (#233)

## [0.10.1]

### Changes
* Upgrade to CCF 5.0.7 (#228)

## [0.10.0]

### Changes
* Upgrade to CCF 5.0.6 (#223)
* Add AMD SEV-SNP platform support (#224)
* Add CI pipeline stages for the SNP platform (#225)

## [0.9.1]
### Changes
- 2cd8fc9 CLI: extract payload from COSE envelopes (#222)
- 5dbfa2d remove remaining prefix tree mentions
- fd0a463 Azure DevOps to use private feeds for Python deps in PR builds (#221)
- df76d5a Bump the pip cryptography to 43 and ccf to 5.0.4 (#220)
- 64ba84f Remove unused prefix-tree support (#216)
- 35f72ea Fixes pretty-receipt command for COSE envelopes with embedded receipts (#219)
- c81408c Use PEM parsing provided in pycose library (#218)

## [0.9.0]

### Changes
- Updating URL from ccf.dev (#204)
- Add configurable policy via sandboxed JS execution (#203)
- did:x509 issuer support in IETF profile (#206)
- Allow svn parameter in the protected header (#209)
- example policy script and how to configure the application in dev (#210)
- Adds SGX build using custom 1ES GitHub SGX pool (#213)
- New cli argument allowing to specify receipt type to get after submission (#212)
- Accept CWT_Claims in envelopes, and expose them to policy (#211)
- Resolve Codeql complaints by @ivarprudnikov in (#215)
- Update build status badges on readme [ci skip] (#214)

## [0.8.0]

### Changes
- Improve reproducibility steps (#194)
- Fix CBOR encoder buffer overflow for large claims (#196)
- Update the CCF version to 5.0.0 (#200)
- Fix the path to runtime version (#201)
- Update OneBranch pipeline (#202)

## [0.7.2]

### Changes
- Update to CCF 4.0.17 (#192)

## [0.7.1]

### Changes
- Update to CCF 4.0.16 (#188)
- Update readme with issues encountered and workaround (#186)

## [0.7.0]

### Added
- Adds mrenclave measurement to the receipt protected header (#176)

### Changes
- Update pyscitt CLI and demo scripts for claims verification scenarios (#183)
- Update to CCF 4.0.15 (#184)
- Simplifies CTS demo scripts, adds AKV example (#182)
- Fix demo links (#180)

## [0.6.1]

### Changes
- Show how to configure accepted DID issuers (#175)
- Add more debug logs in the main SCITT controllers (#177)
- Update to CCF 4.0.14 (#178)

## [0.6.0]

### Added
- Add sample scripts for signing SCITT claims with certificates in Azure Key Vault (#172)

### Changes
- Update CCF to 4.0.12 and add support for OpenSSL 3.x (#173)
- Update CCF constitution to be compatible with the new ccf.crypto package (#171)
- Update README with new pyscitt package (#170)

## [0.5.3]

### Added
- Add GitHub action to publish pyscitt CLI to PyPi (#169)

## [0.5.2]

### Changes
- Refactor and modify CTS demo scripts (#167)
- Allow self-signed end-entity certs (#168)

## [0.5.1]
### Added
- Add CA cert support to CLI for TLS verification (#166)

### Fixed
- Temporarily disable flaky ASAN build job (#165)

## [0.5.0]
### Added
- Adds tag based workflow to build and release CLI (#161)
- Add support for COSE signing in python clients and tests (#154)
- Add utility scripts for demos and testing (#158)
- Doc with steps to reproduce mrenclave (#153)
- Adds new GitHub action to run unit tests (#146)
- Add documentation to build and push docker images (#145)

### Changes
- Upgrade to CCF 4.0.7 (#156)
- Defaults to did resolver if service params not passed when validating (#160)
- Print MRENCLAVE after the docker build (#151)
- Updated Azure Pipelines pool (#150)
- Wait for cchost config to be available (#144)
- Refactor perf tests (#143)
- Switch the operations callback to use an indexing strategy. (#140)
- Enhance devcontainer config (#139)
- Don't store operation contexts in the KV. (#137)

### Fixed
- Fix security vulnerabilities related to cryptography package (#159)
- Fix SCITT demo script (#142)
- Fix load test (#138)

## [0.4.0]
### Added
- Auth errors are now logged (#130).
- Output from the did:web resolution subprocess is now logged (#136).
- The service DID document is now also available at the well-known endpoint (#128).

### Changes
- Update to CCF 3.0.9 (#136).

## [0.3.0]
### Added
- Add [documentation](https://github.com/microsoft/scitt-ccf-ledger/blob/main/docs/configuration.md) on configuration (#103).
- did:web resolution failures are now logged and returned to clients through the updated REST API (#125).

### Changes
- Update to CCF 3.0.6 (#118).
- REST API has been updated to reflect changes in the IETF specificiation (#108). Note that this is a breaking change.
- Tighten certificate validation for X.509-based claim profiles (#104). Note that self-signed end-entity certificates are not supported anymore as trust anchors.

### Fixed
- Fix a memory leak when generating receipts (#102).
- Fix a crash when decoding malformed X.509 certificates (#97).
- Fix decoding of non-string content type COSE header parameter (#97).
- Fix a use-after-free bug in the historic query LRU cache (#109).

## [0.2.1]
### Changed
- Include all past service identities in the DID endpoint (#85).

### Fixed
- Don't hardcode localhost in did:web resolver callback address (#92).

## [0.2.0]
### Added
- Add support for Notary COSE profile (#73). Note that this is currently experimental and not supported by the IETF specifications that are being developed.
- Add support for `x-ms-request-id`/`x-ms-client-request-id` correlation headers (#79). All log messages originating from the app include the request id and, if available, the client request id. Note that support for W3C Trace Context headers may be added in the future.
- Emit log messages for each request (#79).
- Add `GET /scitt/did.json` endpoint that returns a DID document of the service in support of resolvable service identifiers in receipts (#68). Note that this is still experimental and will likely change. For now, only the current service identity key is included in the DID document, which means that receipts issued with old identities cannot be validated yet.
- Add option in `pyscitt` to sign governance proposals using Azure Key Vault (#54).

### Changed
- Change test clients to not use `/app` prefix when making API calls during testing (#64). Note that CCF started exposing app endpoints both at the root as well as the old `/app` prefix. It is recommended that clients remove the `/app` prefix.
- Change `kid` to be a relative DID URL by prefixing with `#` (#67). This is a breaking change in claims that use DIDs as issuers.
- Enable authentication for read-only app endpoints (#78). Previously, only `POST /entries` used authentication.
- Reduce `retry-after` response header value from 3 to 1 second for historical queries (#76).

### Removed
- Remove the `/constitution` endpoint in favour of CCF's built-in `/gov/kv/constitution` endpoint (#65). This endpoint is currently used in `pyscitt` to patch an existing constitution.

### Fixed
- Change the signature in receipts from ASN1/DER to IEEE encoding (#61). Note that this is a breaking change.

## [0.1.0]
### Added
- Add a `update_scitt_constitution` governance command to pyscitt (#3). This allows to update just the SCITT part of an existing constitution, leaving the rest intact.
- Add `/app/constitution` endpoint to retrieve the current constitution (#3).
- Add `/app/version` endpoint to retrieve release version (#42). This is equivalent to the git tag of the repository.
- Extend configuration to restrict issuers (#13). By default, all issuers are allowed.
- Add experimental `iss` and `kid` fields to receipts (#35). To enable this, the `service_identifier` field has to be set in the SCITT-specific configuration. Note that the existing `service_id` field in receipts is still kept for now.

### Changed
- Update to CCF 3.0.2 from 2.0.8 (#45). The QCBOR and t_cose libraries are now consumed from CCF itself.
- Update to pycose 1.0 (#34).
- Return a nice error instead of 500 when no prefix tree has been committed yet (#26).

## [0.1.0-dev.1]
### Added
- Initial release.

[Unreleased]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.21.0...HEAD
[0.21.0]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.20.1...0.21.0
[0.20.1]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.20.0...0.20.1
[0.20.0]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.19.0...0.20.0
[0.4.0]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.3.0...0.4.0
[0.3.0]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.2.1...0.3.0
[0.2.1]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.2.0...0.2.1
[0.2.0]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/microsoft/scitt-ccf-ledger/compare/0.1.0-dev.1...0.1.0
[0.1.0-dev.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.1.0-dev.1
[0.7.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.7.1
[0.10.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.10.0
[0.7.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.7.0
[0.10.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.10.2
[0.6.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.6.1
[0.10.3]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.10.3
[0.10.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.10.1
[0.5.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.5.0
[0.14.3]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.14.3
[0.9.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.9.1
[0.5.3]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.5.3
[0.14.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.14.0
[0.14.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.14.2
[0.13.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.13.1
[0.7.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.7.2
[0.12.0-pre]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.12.0-pre
[0.14.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.14.1
[0.13.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.13.0
[0.12.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.12.0
[0.8.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.8.0
[0.11.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.11.0
[0.12.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.12.1
[0.13.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.13.2
[0.6.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.6.0
[0.12.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.12.2
[0.5.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.5.1
[0.9.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.9.0
[0.5.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.5.2
[0.15.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.15.0
[0.15.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.15.1
[0.15.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.15.2
[0.16.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.16.0
[0.16.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.16.1
[0.16.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.16.2
[0.16.3]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.16.3
[0.16.4]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.16.4
[0.16.5]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.16.5
[0.17.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.17.0
[0.17.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.17.1
[0.18.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.18.0
[0.19.0]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.19.0
[0.18.1]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.18.1
[0.18.2]: https://github.com/microsoft/scitt-ccf-ledger/releases/tag/0.18.2
