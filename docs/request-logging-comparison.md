# Main versus PR #517 request logging

Measured on 2026-12-08 after repairing PR #517. All log payloads below are captured output, not illustrative examples.

## Versions and method

- Main: `cba68ae587b31df01f22d39383908efa263a7cf2`.
- Repaired PR code: `481af9579894cf6f03f21ae14c63b2ade0ae1a54` (`feat/tpal-request-logging`), including the merge-safety follow-up that retains the existing authentication audit line and contains completion-telemetry failures. All PR evidence below was recaptured from this exact build.
- Both executables were built from these exact commits with CCF 7.0.30, Clang 18.1.8, Ninja and Debug configuration, using the same dependency source cache and Azure Linux runtime.
- Official CCF RPM SHA-256: `3d66b2d63fef33a49559c15b77f311f8fa5675c3e320cad6260256b0360eeebb`.
- Each side ran a fresh single-node ledger and fresh three-node forwarding and redirect networks. The three-node runs used four worker threads and identical constitutions, policy and authentication settings.
- Per version: 182 recorded request cases (70 single-node, 56 forwarding, 56 redirect), including 144 concurrent registrations. Four redirect responses were additionally captured and then followed, making 186 HTTP requests represented per version. Governance/setup traffic is excluded.
- Separately, an identical native driver exercised 15 injected lifecycle cases against each version's actual tracing/registry code; three more scope-fault cases ran only on PR. These model CCF final events/callbacks with mock RPC contexts, not live HTTP failures.
- SCITT's message schema, field order and MAIN/POSTCOMMIT stages are preserved. Values are now escaped/capped, and END status/duration describe final completion.

## Summary

All 182 matched live cases returned the same HTTP status on main and PR. The change fixes observability rather than these response semantics:

| Issue | Main | Repaired PR |
| --- | --- | --- |
| Authentication failures (5 variants) | INFO audit with Reason; no structured END/server ID | Same INFO audit line, plus correlated `MAIN 401 Code=InvalidAuthenticationInfo` and echoed IDs |
| Unknown route, wrong verb, OPTIONS, removed route | Dispatch diagnostic only | END-only `404`, `405`, `204`, `404`, echoed IDs |
| Registrations | MAIN reports provisional `200` | MAIN reports final `202`/`303`/`201` |
| Direct/followed waitForCommit | POSTCOMMIT reports `202`/`303` although HTTP is `201` | Both stages report `201` after callback |
| Follower redirects | No structured follower END or response IDs | Follower END `307`; followed primary is independently correlated |
| Internal forwarding | No follower END; primary MAIN is provisional | Still no misleading follower END; primary MAIN is final |
| Client/query metadata | Whitespace can appear as extra fields; unbounded values | Percent-escaped, capped values; original header still echoed |
| Exceptional/retry cases (native injection) | Missing/wrong/duplicate completions, lost IDs | Final status, one START/ID, restored headers, reset attempt state |

Across the live recordings, **164 incorrect MAIN statuses** and **8 incorrect POSTCOMMIT statuses** were corrected. The PR adds **13 structured MAIN records** (nine early routing/authentication responses and four follower redirects). This is a count of structured ENDs, not total log-volume growth: some replace existing client-ID-only or uncorrelated diagnostics.

| Run | START main / PR | MAIN END main / PR | POSTCOMMIT END main / PR |
| --- | --- | --- | --- |
| single | 60 / 60 | 60 / 69 | 53 / 53 |
| forwarding | 56 / 56 | 56 / 56 | 56 / 56 |
| redirect | 56 / 56 | 56 / 60 | 56 / 56 |

All 144 concurrent registrations per version returned 202. Every request had one START in these live runs; no actual retry/exhaustion occurred. Retry behavior is demonstrated only by the explicitly injected native cases below, not inferred from concurrency.

## Live single-node cases

| Case | HTTP (both) | Main logging | PR logging | Issue fixed or preserved behavior |
| --- | --- | --- | --- | --- |
| readiness | 404 | Dispatch diagnostic only; no END/ID | Dispatch diagnostic only; no END/ID | Intentional pre-lookup boundary; no invented correlation |
| success | 200 | MAIN 200 | MAIN 200 | Unchanged schema and successful response |
| configuration | 200 | MAIN 200; POSTCOMMIT 200 | MAIN 200; POSTCOMMIT 200 | Preserves MAIN/POSTCOMMIT for locally committed reads |
| unknown-route | 404 | Dispatch diagnostic only; no END/ID | MAIN 404 | Adds correlated final 404 and echoed response IDs |
| wrong-verb | 405 | Dispatch diagnostic only; no END/ID | MAIN 405 | Adds correlated final 405 and echoed response IDs |
| options | 204 | Dispatch diagnostic only; no END/ID | MAIN 204 | Adds correlated final 204 and echoed response IDs |
| removed-builtin | 404 | Dispatch diagnostic only; no END/ID | MAIN 404 | Adds correlated 404; does not reintroduce removed CCF endpoint |
| negotiation | 406 | MAIN 406 `UnsupportedContentType` | MAIN 406 `UnsupportedContentType` | Preserves correct 406 and UnsupportedContentType |
| malformed-statement | 400 | MAIN 400 `InvalidInput` | MAIN 400 `InvalidInput` | Preserves correct 400 and InvalidInput |
| whitespace-client-id | 200 | MAIN 200 | MAIN 200 | Escapes field-separating whitespace; response header stays original |
| long-metadata | 200 | MAIN 200 | MAIN 200 | Bounds logged query, URL and client ID; response header stays original |
| missing-jwt | 401 | Client-ID-only INFO denial; no END/server ID | MAIN 401 `InvalidAuthenticationInfo` | Keeps the identical INFO audit; adds correlated END 401/Code and response IDs |
| malformed-jwt | 401 | Client-ID-only INFO denial; no END/server ID | MAIN 401 `InvalidAuthenticationInfo` | Keeps the identical INFO audit; adds correlated END 401/Code and response IDs |
| untrusted-jwt | 401 | Client-ID-only INFO denial; no END/server ID | MAIN 401 `InvalidAuthenticationInfo` | Keeps the identical INFO audit; adds correlated END 401/Code and response IDs |
| wrong-claims | 401 | Client-ID-only INFO denial; no END/server ID | MAIN 401 `InvalidAuthenticationInfo` | Keeps the identical INFO audit; adds correlated END 401/Code and response IDs |
| expired-jwt | 401 | Client-ID-only INFO denial; no END/server ID | MAIN 401 `InvalidAuthenticationInfo` | Keeps the identical INFO audit; adds correlated END 401/Code and response IDs |
| registration-legacy-async | 202 | MAIN 200; POSTCOMMIT 202 | MAIN 202; POSTCOMMIT 202 | Fixes MAIN 200 -> final 202 |
| registration-legacy-wait | 201 | MAIN 200; POSTCOMMIT 202 | MAIN 201; POSTCOMMIT 201 | Fixes MAIN 200 and POSTCOMMIT 202 -> final 201 |
| registration-scrapi-async | 303 | MAIN 200; POSTCOMMIT 303 | MAIN 303; POSTCOMMIT 303 | Fixes MAIN 200 -> final 303 |
| registration-scrapi-wait | 201 | MAIN 200; POSTCOMMIT 303 | MAIN 201; POSTCOMMIT 201 | Fixes MAIN 200 and POSTCOMMIT 303 -> final 201 |
| policy-rejection | 400 | MAIN 400 `PolicyError` | MAIN 400 `PolicyError` | Preserves correct 400/PolicyError |
| policy-exception | 400 | MAIN 400 `PolicyError` | MAIN 400 `PolicyError` | Preserves 400/PolicyError, not an unhandled framework 500 |

## Live three-node follower cases

Direct primary cases reproduced the same four registration results in the single-node table. Below, P means primary and F means follower. Forwarded waitForCommit remains 202/303: CCF does not run the consensus HTTP callback on an internally forwarded response. This existing HTTP behavior was not changed.

| Mode / case | HTTP (both) | Main logging | PR logging | Issue fixed |
| --- | --- | --- | --- | --- |
| forwarding / backup-async-legacy | 202 | P: MAIN 200; POSTCOMMIT 202; F: no END/ID | P: MAIN 202; POSTCOMMIT 202; F: no END (correct) | Final primary status; preserves forwarding suppression |
| forwarding / backup-async-scrapi | 303 | P: MAIN 200; POSTCOMMIT 303; F: no END/ID | P: MAIN 303; POSTCOMMIT 303; F: no END (correct) | Final primary status; preserves forwarding suppression |
| forwarding / backup-wait-legacy | 202 | P: MAIN 200; POSTCOMMIT 202; F: no END/ID | P: MAIN 202; POSTCOMMIT 202; F: no END (correct) | Final primary status; preserves forwarding suppression |
| forwarding / backup-wait-scrapi | 303 | P: MAIN 200; POSTCOMMIT 303; F: no END/ID | P: MAIN 303; POSTCOMMIT 303; F: no END (correct) | Final primary status; preserves forwarding suppression |
| redirect / backup-async-legacy | 307 -> 202 | P: MAIN 200; POSTCOMMIT 202; F: no END/ID | P: MAIN 202; POSTCOMMIT 202; F: MAIN 307, echoed IDs | Adds follower redirect correlation; fixes final primary status |
| redirect / backup-async-scrapi | 307 -> 303 | P: MAIN 200; POSTCOMMIT 303; F: no END/ID | P: MAIN 303; POSTCOMMIT 303; F: MAIN 307, echoed IDs | Adds follower redirect correlation; fixes final primary status |
| redirect / backup-wait-legacy | 307 -> 201 | P: MAIN 200; POSTCOMMIT 202; F: no END/ID | P: MAIN 201; POSTCOMMIT 201; F: MAIN 307, echoed IDs | Adds follower redirect correlation; fixes final primary status |
| redirect / backup-wait-scrapi | 307 -> 201 | P: MAIN 200; POSTCOMMIT 303; F: no END/ID | P: MAIN 201; POSTCOMMIT 201; F: MAIN 307, echoed IDs | Adds follower redirect correlation; fixes final primary status |

## Injected native cases

**Not live HTTP measurements.** The driver invokes the real adapters/registry with mock RPC contexts and modeled CCF retry/final-event/callback sequencing. Status 0 below means the original callback threw and the driver modeled no response; it is not an HTTP status or a measured socket closure. The clock fault intentionally injects a failing telemetry API. Scope faults are PR-only because main has no safe equivalent; no baseline result is invented.

| Injected case | Modeled final status main / PR | Main logging | PR logging | Fix or evidence boundary |
| --- | --- | --- | --- | --- |
| handler-exception | 500 / 500 | START only; no final END/ID | MAIN 500 | Adds final 500 END and restores headers cleared by framework |
| framework-override | 500 / 500 | MAIN 200 | MAIN 500 | Replaces premature 200 with final 500 and restores IDs |
| retry-exhaustion | 503 / 503 | MAIN 200; MAIN 200; MAIN 200 | MAIN 503 | One START/ID/final 503; no three misleading 200 ENDs |
| retry-success-error-reset | 202 / 202 | MAIN 400 `DiscardedAttempt`; MAIN 200 `DiscardedAttempt`; POSTCOMMIT 202 `DiscardedAttempt` | MAIN 202; POSTCOMMIT 202 | One START/ID/final 202; clears discarded attempt's Code |
| local-commit-exception | 500 / 500 | MAIN 200 | MAIN 500; POSTCOMMIT 500 | Both stages report final 500; no premature 200 |
| consensus-success | 201 / 201 | MAIN 200; POSTCOMMIT 202 | MAIN 201; POSTCOMMIT 201 | Both ENDs wait for callback and report 201 |
| consensus-exception | 0 / 500 | MAIN 200; POSTCOMMIT 202 | MAIN 500 `InternalError`; POSTCOMMIT 500 `InternalError` | Callback exception becomes correlated CBOR 500 instead of escaping |
| clock-failure | 500 / 403 | nonstandard failure END | MAIN 403 | Handler still runs; preserves 403 with TimeMs=-1 instead of 500 |
| lookup-final-400 | 400 / 400 | Dispatch diagnostic only; no END/ID | MAIN 400 | Uses framework's final 400, not assumed 500; restores IDs |
| lookup-final-500 | 500 / 500 | Dispatch diagnostic only; no END/ID | MAIN 500 | Adds final 500 END and restores IDs |
| lookup-retry | 404 / 404 | Dispatch diagnostic only; no END/ID | MAIN 404 | No premature 500; retains scope/ID through lookup retry |
| allowed-verb-lookup-exception | 500 / 500 | Dispatch diagnostic only; no END/ID | MAIN 500 | Waits for final framework event, restores IDs |
| unscoped-dispatch | 503 / 503 | Dispatch diagnostic only; no END/ID | Dispatch diagnostic only; no END/ID | Escapes newline in diagnostic; no fake END/request IDs |
| unscoped-completion | 500 / 500 | No app request END/ID | Diagnostic only; no invented END/ID | Adds explicit scope-unavailable diagnostic; no fake END/IDs |
| unwrapped-endpoint | 403 / 403 | No app request END/ID | MAIN 403 | Adds END-only completion for a handler without the wrapper |
| missing-scope | not run / 201 | Not run (PR-only fault) | Diagnostic only; no invented END/ID | PR-only: handler and callback execute; diagnostics, no invented IDs |
| occupied-user-data | not run / 201 | Not run (PR-only fault) | Diagnostic only; no invented END/ID | PR-only: preserves foreign data; handler and callback execute |
| mismatched-scope | not run / 201 | Not run (PR-only fault) | Diagnostic only; no invented END/ID | PR-only: cannot borrow another request's IDs or completion |

The repair specifically removes lookup's premature catch-and-log behavior: CCF 7.0.30 performs endpoint lookup inside its retry/error boundary and later reports the actual status through a registry event. Lookup retries must not emit a 500 or destroy the request's scope. The new native regression verifies this and the revised final-event tests verify response-ID restoration.

## Representative captured log payloads

The `msg` payload is reproduced verbatim, apart from insignificant trailing spaces. CCF envelope timestamps, source paths/line numbers and thread IDs are omitted. For three-node text logs, only the payload after `|` is shown. No payload fields, IDs, durations or long metadata values are replaced with placeholders. Where no request log was emitted, that absence is stated rather than fabricating an example.

### Live: readiness

**Main**

```text
DispatchFailedEvent: /version 404
```

**PR**

```text
DispatchFailedEvent: /version 404
```


### Live: success

**Main**

```text
::END:: Stage=MAIN Verb=GET Path=/version Query= URL=/version Status=200 TimeMs=0 ClientRequestId=ab-success RequestId=c75233e154e0d660
```

**PR**

```text
::END:: Stage=MAIN Verb=GET Path=/version Query= URL=/version Status=200 TimeMs=0 ClientRequestId=ab-success RequestId=8e8bbd28c0841031
```


### Live: configuration

**Main**

```text
::END:: Stage=MAIN Verb=GET Path=/configuration Query= URL=/configuration Status=200 TimeMs=0 ClientRequestId=ab-configuration RequestId=425b32d4824f3f4a
::END:: Stage=POSTCOMMIT Verb=GET Path=/configuration Query= URL=/configuration Status=200 TxId=2.12 TimeMs=0 ClientRequestId=ab-configuration RequestId=425b32d4824f3f4a
```

**PR**

```text
::END:: Stage=MAIN Verb=GET Path=/configuration Query= URL=/configuration Status=200 TimeMs=0 ClientRequestId=ab-configuration RequestId=5532c63b43642397
::END:: Stage=POSTCOMMIT Verb=GET Path=/configuration Query= URL=/configuration Status=200 TxId=2.13 TimeMs=0 ClientRequestId=ab-configuration RequestId=5532c63b43642397
```


### Live: unknown-route

**Main**

```text
DispatchFailedEvent: /missing-route 404
```

**PR**

```text
::END:: Stage=MAIN Verb=GET Path=/missing-route Query= URL=/missing-route Status=404 TimeMs=0 ClientRequestId=ab-unknown-route RequestId=a7fe0a1ede7e565d
```


### Live: wrong-verb

**Main**

```text
DispatchFailedEvent: /version 405
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/version Query= URL=/version Status=405 TimeMs=0 ClientRequestId=ab-wrong-verb RequestId=dc388a735022259
```


### Live: options

**Main**

```text
DispatchFailedEvent: /version 204
```

**PR**

```text
::END:: Stage=MAIN Verb=OPTIONS Path=/version Query= URL=/version Status=204 TimeMs=0 ClientRequestId=ab-options RequestId=6a9da49abc7c8282
```


### Live: removed-builtin

**Main**

```text
DispatchFailedEvent: /tx 404
```

**PR**

```text
::END:: Stage=MAIN Verb=GET Path=/app/tx Query= URL=/app/tx Status=404 TimeMs=0 ClientRequestId=ab-removed-builtin RequestId=8ec0cd69ea27ac2f
```


### Live: negotiation

**Main**

```text
::END:: Stage=MAIN Verb=GET Path=/version Query= URL=/version Status=406 Code=UnsupportedContentType TimeMs=0 ClientRequestId=ab-negotiation RequestId=36374a79b43c1dd1
```

**PR**

```text
::END:: Stage=MAIN Verb=GET Path=/version Query= URL=/version Status=406 Code=UnsupportedContentType TimeMs=0 ClientRequestId=ab-negotiation RequestId=2df72a4fa8a68d0e
```


### Live: malformed-statement

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=400 Code=InvalidInput TimeMs=0 ClientRequestId=ab-malformed-statement RequestId=98956ac4b26234cf
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=400 Code=InvalidInput TimeMs=0 ClientRequestId=ab-malformed-statement RequestId=524b230c4f59ab88
```


### Live: whitespace-client-id

**Main**

```text
::END:: Stage=MAIN Verb=GET Path=/version Query= URL=/version Status=200 TimeMs=0 ClientRequestId=ab-whitespace-client-id forged=value RequestId=209cad3a7484e5b
```

**PR**

```text
::END:: Stage=MAIN Verb=GET Path=/version Query= URL=/version Status=200 TimeMs=0 ClientRequestId=ab-whitespace-client-id%20forged=value RequestId=2a5ae0cde5c06a48
```


### Live: long-metadata

**Main**

```text
::END:: Stage=MAIN Verb=GET Path=/version Query=q=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa URL=/version?q=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa Status=200 TimeMs=0 ClientRequestId=ab-long-metadataxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx RequestId=470d16a499664077
```

**PR**

```text
::END:: Stage=MAIN Verb=GET Path=/version Query=q=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...[truncated] URL=/version?q=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa Status=200 TimeMs=0 ClientRequestId=ab-long-metadataxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx...[truncated] RequestId=e41633816365cfce
```


### Live: missing-jwt

**Main**

```text
ClientRequestId=ab-missing-jwt Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=Missing authorization header
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=401 Code=InvalidAuthenticationInfo TimeMs=0 ClientRequestId=ab-missing-jwt RequestId=2c49f90a054ae1fd
ClientRequestId=ab-missing-jwt Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=Missing authorization header
```


### Live: malformed-jwt

**Main**

```text
ClientRequestId=ab-malformed-jwt Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=Malformed JWT: must contain exactly 3 parts
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=401 Code=InvalidAuthenticationInfo TimeMs=0 ClientRequestId=ab-malformed-jwt RequestId=ebc588bfab1a0948
ClientRequestId=ab-malformed-jwt Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=Malformed JWT: must contain exactly 3 parts
```


### Live: untrusted-jwt

**Main**

```text
ClientRequestId=ab-untrusted-jwt Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=JWT signing key not found for kid 0ecc2a40b422ae5c6761f6e26b03a91a2b71a9e4d26e877dab28c563226a8de9
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=401 Code=InvalidAuthenticationInfo TimeMs=0 ClientRequestId=ab-untrusted-jwt RequestId=bd213a21402ec941
ClientRequestId=ab-untrusted-jwt Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=JWT signing key not found for kid 5a6444b80415a083cae50a84b6ae69afba964782d6486e53ce9c63c970dc22ce
```


### Live: wrong-claims

**Main**

```text
ClientRequestId=ab-wrong-claims Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=Missing claim aud
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=401 Code=InvalidAuthenticationInfo TimeMs=0 ClientRequestId=ab-wrong-claims RequestId=7b1b9ac124c3ee71
ClientRequestId=ab-wrong-claims Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=Missing claim aud
```


### Live: expired-jwt

**Main**

```text
ClientRequestId=ab-expired-jwt Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=Current time 1796743896 is after token's Expiration Time (exp) claim 1
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=401 Code=InvalidAuthenticationInfo TimeMs=0 ClientRequestId=ab-expired-jwt RequestId=fe0d1c64f80556e6
ClientRequestId=ab-expired-jwt Verb=POST URL=/entries Status=401 Code=InvalidAuthenticationInfo Reason=Current time 1796754568 is after token's Expiration Time (exp) claim 1
```


### Live: registration-legacy-async

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=api-version=&waitForCommit=false URL=/entries?api-version=&waitForCommit=false Status=200 TimeMs=1 ClientRequestId=ab-registration-legacy-async RequestId=975f2b3bae6307fa
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=api-version=&waitForCommit=false URL=/entries?api-version=&waitForCommit=false Status=202 TxId=2.21 TimeMs=2 ClientRequestId=ab-registration-legacy-async RequestId=975f2b3bae6307fa
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=api-version=&waitForCommit=false URL=/entries?api-version=&waitForCommit=false Status=202 TimeMs=1 ClientRequestId=ab-registration-legacy-async RequestId=36ed5cfe8afb3111
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=api-version=&waitForCommit=false URL=/entries?api-version=&waitForCommit=false Status=202 TxId=2.22 TimeMs=1 ClientRequestId=ab-registration-legacy-async RequestId=36ed5cfe8afb3111
```


### Live: registration-legacy-wait

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=api-version=&waitForCommit=true URL=/entries?api-version=&waitForCommit=true Status=200 TimeMs=0 ClientRequestId=ab-registration-legacy-wait RequestId=3b726c7f9f791e79
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=api-version=&waitForCommit=true URL=/entries?api-version=&waitForCommit=true Status=202 TxId=2.23 TimeMs=0 ClientRequestId=ab-registration-legacy-wait RequestId=3b726c7f9f791e79
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=api-version=&waitForCommit=true URL=/entries?api-version=&waitForCommit=true Status=201 TimeMs=30 ClientRequestId=ab-registration-legacy-wait RequestId=be22e154f64e6840
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=api-version=&waitForCommit=true URL=/entries?api-version=&waitForCommit=true Status=201 TxId=2.24 TimeMs=30 ClientRequestId=ab-registration-legacy-wait RequestId=be22e154f64e6840
```


### Live: registration-scrapi-async

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=api-version=2026-03-26&waitForCommit=false URL=/entries?api-version=2026-03-26&waitForCommit=false Status=200 TimeMs=0 ClientRequestId=ab-registration-scrapi-async RequestId=54a073cd46215385
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=api-version=2026-03-26&waitForCommit=false URL=/entries?api-version=2026-03-26&waitForCommit=false Status=303 TxId=2.25 TimeMs=1 ClientRequestId=ab-registration-scrapi-async RequestId=54a073cd46215385
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=api-version=2026-03-26&waitForCommit=false URL=/entries?api-version=2026-03-26&waitForCommit=false Status=303 TimeMs=1 ClientRequestId=ab-registration-scrapi-async RequestId=59a36bdb16fcff19
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=api-version=2026-03-26&waitForCommit=false URL=/entries?api-version=2026-03-26&waitForCommit=false Status=303 TxId=2.26 TimeMs=1 ClientRequestId=ab-registration-scrapi-async RequestId=59a36bdb16fcff19
```


### Live: registration-scrapi-wait

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=api-version=2026-03-26&waitForCommit=true URL=/entries?api-version=2026-03-26&waitForCommit=true Status=200 TimeMs=1 ClientRequestId=ab-registration-scrapi-wait RequestId=1cccd884d9da1252
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=api-version=2026-03-26&waitForCommit=true URL=/entries?api-version=2026-03-26&waitForCommit=true Status=303 TxId=2.27 TimeMs=1 ClientRequestId=ab-registration-scrapi-wait RequestId=1cccd884d9da1252
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=api-version=2026-03-26&waitForCommit=true URL=/entries?api-version=2026-03-26&waitForCommit=true Status=201 TimeMs=89 ClientRequestId=ab-registration-scrapi-wait RequestId=3e9b94632f3b4e30
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=api-version=2026-03-26&waitForCommit=true URL=/entries?api-version=2026-03-26&waitForCommit=true Status=201 TxId=2.28 TimeMs=89 ClientRequestId=ab-registration-scrapi-wait RequestId=3e9b94632f3b4e30
```


### Live: policy-rejection

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=400 Code=PolicyError TimeMs=0 ClientRequestId=ab-policy-rejection RequestId=16ee38c7c8066116
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=400 Code=PolicyError TimeMs=1 ClientRequestId=ab-policy-rejection RequestId=ac8ed6dc6e6a665c
```


### Live: policy-exception

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=400 Code=PolicyError TimeMs=1 ClientRequestId=ab-policy-exception RequestId=ed2f6b0ec03c11fd
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=400 Code=PolicyError TimeMs=1 ClientRequestId=ab-policy-exception RequestId=86a8eb4833c042a2
```


### Live: forwarding / backup-async-legacy / primary

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=200 TimeMs=0 ClientRequestId=ab-backup-async-legacy RequestId=a78ec17ff12b0ec4
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=202 TxId=2.27 TimeMs=1 ClientRequestId=ab-backup-async-legacy RequestId=a78ec17ff12b0ec4
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=202 TimeMs=1 ClientRequestId=ab-backup-async-legacy RequestId=bb980ef2a17873fe
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=202 TxId=2.28 TimeMs=1 ClientRequestId=ab-backup-async-legacy RequestId=bb980ef2a17873fe
```


### Live: forwarding / backup-async-legacy / follower

**Main**

No application request log emitted for this case.

**PR**

No application request log emitted for this case.


### Live: forwarding / backup-async-scrapi / primary

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=200 TimeMs=1 ClientRequestId=ab-backup-async-scrapi RequestId=17e8e90bb03ebafc
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=303 TxId=2.29 TimeMs=1 ClientRequestId=ab-backup-async-scrapi RequestId=17e8e90bb03ebafc
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=303 TimeMs=1 ClientRequestId=ab-backup-async-scrapi RequestId=e236dec1a899be76
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=303 TxId=2.30 TimeMs=1 ClientRequestId=ab-backup-async-scrapi RequestId=e236dec1a899be76
```


### Live: forwarding / backup-async-scrapi / follower

**Main**

No application request log emitted for this case.

**PR**

No application request log emitted for this case.


### Live: forwarding / backup-wait-legacy / primary

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=200 TimeMs=0 ClientRequestId=ab-backup-wait-legacy RequestId=89cff49c5a8b4189
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=202 TxId=2.31 TimeMs=1 ClientRequestId=ab-backup-wait-legacy RequestId=89cff49c5a8b4189
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=202 TimeMs=1 ClientRequestId=ab-backup-wait-legacy RequestId=34e47f72b5417898
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=202 TxId=2.32 TimeMs=1 ClientRequestId=ab-backup-wait-legacy RequestId=34e47f72b5417898
```


### Live: forwarding / backup-wait-legacy / follower

**Main**

No application request log emitted for this case.

**PR**

No application request log emitted for this case.


### Live: forwarding / backup-wait-scrapi / primary

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=200 TimeMs=0 ClientRequestId=ab-backup-wait-scrapi RequestId=d963def2542f3af5
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=303 TxId=2.35 TimeMs=1 ClientRequestId=ab-backup-wait-scrapi RequestId=d963def2542f3af5
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=303 TimeMs=1 ClientRequestId=ab-backup-wait-scrapi RequestId=1a74623a360eddd9
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=303 TxId=2.35 TimeMs=1 ClientRequestId=ab-backup-wait-scrapi RequestId=1a74623a360eddd9
```


### Live: forwarding / backup-wait-scrapi / follower

**Main**

No application request log emitted for this case.

**PR**

No application request log emitted for this case.


### Live: forwarding / representative concurrent registration

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=13b3b2c7dc982d2d
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.37 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=13b3b2c7dc982d2d
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=202 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=413f69f3e7c02f1a
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.37 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=413f69f3e7c02f1a
```


### Live: redirect / backup-async-legacy / primary

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=200 TimeMs=0 ClientRequestId=ab-backup-async-legacy RequestId=cad08bbed280eac3
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=202 TxId=2.27 TimeMs=1 ClientRequestId=ab-backup-async-legacy RequestId=cad08bbed280eac3
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=202 TimeMs=1 ClientRequestId=ab-backup-async-legacy RequestId=fa741cb1379baa99
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=202 TxId=2.28 TimeMs=1 ClientRequestId=ab-backup-async-legacy RequestId=fa741cb1379baa99
```


### Live: redirect / backup-async-legacy / follower

**Main**

No application request log emitted for this case.

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version= URL=/entries?waitForCommit=false&api-version= Status=307 TimeMs=0 ClientRequestId=ab-backup-async-legacy RequestId=e855c72951f09e9f
```


### Live: redirect / backup-async-scrapi / primary

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=200 TimeMs=1 ClientRequestId=ab-backup-async-scrapi RequestId=f129a84c28c37aef
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=303 TxId=2.29 TimeMs=1 ClientRequestId=ab-backup-async-scrapi RequestId=f129a84c28c37aef
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=303 TimeMs=1 ClientRequestId=ab-backup-async-scrapi RequestId=85dcfda348e274aa
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=303 TxId=2.30 TimeMs=1 ClientRequestId=ab-backup-async-scrapi RequestId=85dcfda348e274aa
```


### Live: redirect / backup-async-scrapi / follower

**Main**

No application request log emitted for this case.

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=false&api-version=2026-03-26 URL=/entries?waitForCommit=false&api-version=2026-03-26 Status=307 TimeMs=0 ClientRequestId=ab-backup-async-scrapi RequestId=b19938cae046ad7
```


### Live: redirect / backup-wait-legacy / primary

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=200 TimeMs=1 ClientRequestId=ab-backup-wait-legacy RequestId=23600b3e260bca32
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=202 TxId=2.31 TimeMs=1 ClientRequestId=ab-backup-wait-legacy RequestId=23600b3e260bca32
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=201 TimeMs=177 ClientRequestId=ab-backup-wait-legacy RequestId=4cfcfe6404347f8
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=201 TxId=2.32 TimeMs=177 ClientRequestId=ab-backup-wait-legacy RequestId=4cfcfe6404347f8
```


### Live: redirect / backup-wait-legacy / follower

**Main**

No application request log emitted for this case.

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version= URL=/entries?waitForCommit=true&api-version= Status=307 TimeMs=1 ClientRequestId=ab-backup-wait-legacy RequestId=f7bfddd092f13e77
```


### Live: redirect / backup-wait-scrapi / primary

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=200 TimeMs=1 ClientRequestId=ab-backup-wait-scrapi RequestId=756b881e08c5a17e
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=303 TxId=2.35 TimeMs=1 ClientRequestId=ab-backup-wait-scrapi RequestId=756b881e08c5a17e
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=201 TimeMs=194 ClientRequestId=ab-backup-wait-scrapi RequestId=f37103dbc448da83
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=201 TxId=2.36 TimeMs=194 ClientRequestId=ab-backup-wait-scrapi RequestId=f37103dbc448da83
```


### Live: redirect / backup-wait-scrapi / follower

**Main**

No application request log emitted for this case.

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query=waitForCommit=true&api-version=2026-03-26 URL=/entries?waitForCommit=true&api-version=2026-03-26 Status=307 TimeMs=1 ClientRequestId=ab-backup-wait-scrapi RequestId=cb474cf20757cd7
```


### Live: redirect / representative concurrent registration

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=0 ClientRequestId=ab-concurrent-0 RequestId=65df232db487cdb4
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.37 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=65df232db487cdb4
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=202 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=445206a273a7f240
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.38 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=445206a273a7f240
```


### Live: single-node / representative concurrent registration

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=c95caf1a1b35908f
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.38 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=c95caf1a1b35908f
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=202 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=2084d7a3b352e0fe
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.40 TimeMs=1 ClientRequestId=ab-concurrent-0 RequestId=2084d7a3b352e0fe
```


### Native injection: handler-exception

**Main**

```text
::START:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries ClientRequestId=ab-handler-exception RequestId=5327a9ddfad0153
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=500 TimeMs=1 ClientRequestId=ab-handler-exception RequestId=b37ca7645096159d
```


### Native injection: framework-override

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-framework-override RequestId=ffe66eef1e48d43a
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=500 TimeMs=1 ClientRequestId=ab-framework-override RequestId=2ab397d8e4186aae
```


### Native injection: retry-exhaustion

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-retry-exhaustion RequestId=b95cb4d92592ae8
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-retry-exhaustion RequestId=ba18ef6d30a3e866
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-retry-exhaustion RequestId=c385c39e5317e3d7
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=503 TimeMs=1 ClientRequestId=ab-retry-exhaustion RequestId=c268f777d919c2ac
```


### Native injection: retry-success-error-reset

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=400 Code=DiscardedAttempt TimeMs=1 ClientRequestId=ab-retry-success-error-reset RequestId=2a39884f1a20a887
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 Code=DiscardedAttempt TimeMs=1 ClientRequestId=ab-retry-success-error-reset RequestId=c1c6c12b4807e0ad
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 Code=DiscardedAttempt TxId=2.3 TimeMs=2 ClientRequestId=ab-retry-success-error-reset RequestId=c1c6c12b4807e0ad
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=202 TimeMs=1 ClientRequestId=ab-retry-success-error-reset RequestId=ff421899496afe89
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.3 TimeMs=1 ClientRequestId=ab-retry-success-error-reset RequestId=ff421899496afe89
```


### Native injection: local-commit-exception

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-local-commit-exception RequestId=4689160175336eb6
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=500 TimeMs=1 ClientRequestId=ab-local-commit-exception RequestId=bc7b6d70a1589fdc
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=500 TxId=2.3 TimeMs=1 ClientRequestId=ab-local-commit-exception RequestId=bc7b6d70a1589fdc
```


### Native injection: consensus-success

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-consensus-success RequestId=bc945f8f26883574
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.3 TimeMs=2 ClientRequestId=ab-consensus-success RequestId=bc945f8f26883574
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=201 TimeMs=1 ClientRequestId=ab-consensus-success RequestId=cdca8978dfba5836
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=201 TxId=2.3 TimeMs=1 ClientRequestId=ab-consensus-success RequestId=cdca8978dfba5836
```


### Native injection: consensus-exception

**Main**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=200 TimeMs=1 ClientRequestId=ab-consensus-exception RequestId=fd2ea487e65b596
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=202 TxId=2.3 TimeMs=2 ClientRequestId=ab-consensus-exception RequestId=fd2ea487e65b596
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=500 Code=InternalError TimeMs=1 ClientRequestId=ab-consensus-exception RequestId=5d89827b6c392601
::END:: Stage=POSTCOMMIT Verb=POST Path=/entries Query= URL=/entries Status=500 Code=InternalError TxId=2.3 TimeMs=1 ClientRequestId=ab-consensus-exception RequestId=5d89827b6c392601
Consensus callback failed: injected consensus failure ClientRequestId=ab-consensus-exception RequestId=5d89827b6c392601
```


### Native injection: clock-failure

**Main**

```text
::END:: Stage=MAIN Code=InternalError get_time failed while recording start time: InternalError ClientRequestId=ab-clock-failure RequestId=c39695569b3087c5
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=403 TimeMs=-1 ClientRequestId=ab-clock-failure RequestId=182d7653a3c383d3
Request duration unavailable: get_time=InternalError ClientRequestId=ab-clock-failure RequestId=182d7653a3c383d3
```


### Native injection: lookup-final-400

**Main**

```text
DispatchFailedEvent: /entries 400
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=400 TimeMs=0 ClientRequestId=ab-lookup-final-400 RequestId=1eb2166635289a37
```


### Native injection: lookup-final-500

**Main**

```text
DispatchFailedEvent: /entries 500
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=500 TimeMs=0 ClientRequestId=ab-lookup-final-500 RequestId=46796e142a1608f0
```


### Native injection: lookup-retry

**Main**

```text
DispatchFailedEvent: /entries 404
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=404 TimeMs=0 ClientRequestId=ab-lookup-retry RequestId=926d9fe1bf85fd31
```


### Native injection: allowed-verb-lookup-exception

**Main**

```text
DispatchFailedEvent: /entries 500
```

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/entries Query= URL=/entries Status=500 TimeMs=1 ClientRequestId=ab-allowed-verb-lookup-exception RequestId=1df365074191b779
```


### Native injection: unscoped-dispatch

**Main**

```text
DispatchFailedEvent: /bad
path 503
```

**PR**

```text
DispatchFailedEvent: /bad%0Apath 503
```


### Native injection: unscoped-completion

**Main**

No application request log emitted for this case.

**PR**

```text
RequestCompletedEvent: status=500, scope=unavailable
```


### Native injection: unwrapped-endpoint

**Main**

No application request log emitted for this case.

**PR**

```text
::END:: Stage=MAIN Verb=POST Path=/unwrapped Query= URL=/unwrapped Status=403 TimeMs=1 ClientRequestId=ab-unwrapped-endpoint RequestId=77e2d9774eb67bfc
```


### Native injection: missing-scope

**Main**

Not run: PR-only scope fault.

**PR**

```text
No request log scope for SCITT endpoint; skipping request tracing
No request log scope for consensus callback; skipping request tracing
```


### Native injection: occupied-user-data

**Main**

Not run: PR-only scope fault.

**PR**

```text
RPC user_data is already in use; skipping request tracing
No request log scope for SCITT endpoint; skipping request tracing
No request log scope for consensus callback; skipping request tracing
```


### Native injection: mismatched-scope

**Main**

Not run: PR-only scope fault.

**PR**

```text
No request log scope for SCITT endpoint; skipping request tracing
No request log scope for consensus callback; skipping request tracing
```


## Validation and remaining boundaries

- Main: 36 native tests passed. PR: 56 native tests passed with CI's Clang 18 tidy policy; 47 live logging/authentication tests passed on the final build, and 58 logging/authentication/historical/SCRAPI tests on the earlier code commit.
- Clang 18 formatting, all 61 Python files' typing/Black/isort checks, version pins, copyright notices, changelog validation and diff hygiene passed locally.
- The original CI failure was Clang 18 rejecting two GMock rvalue-reference spacings. The repair also updates tests for removed built-in application endpoints, records release 0.22.0 in the changelog and aligns lookup failure handling with current CCF.
- The full CI build exposed clang-tidy warnings in the new native tests; they were fixed with named HTTP statuses, explicit optional guards, a moved callback and narrowly scoped annotations for intentionally exposed test state.
- Merge-safety review: request-completion hooks run after CCF's per-request error boundary, so a telemetry exception there could have replaced a committed response with a 500 and closed the session. Completion now catches and logs such failures. The existing INFO authentication audit record (retained deliberately by #436) is restored unchanged alongside the new END.
- The PR was already mergeable with main incorporated by its existing merge commit; no conflicting files required another merge. Repairs were pushed without force or history rewriting.
- Native consensus-exception handling (CBOR 500) and clock-failure handling (preserving the handler result) intentionally change exceptional response behavior; the matched live probes did not trigger those faults.
- Transport/parser/size rejection before application lookup and asynchronous forwarding timeout remain CCF-only diagnostics, with no invented application END/request ID. Node/governance registries remain outside SCITT's application registry.

### Executable provenance

| Executable | SHA-256 |
| --- | --- |
| main cchost | `3dadc2e1a4be22b27c03807dbf8fde67702d81d8921e0c678f61c138a91678a0` |
| pr cchost | `7aed9b5ef24d28998e0275b730e8ae07f2ab5c56e76d88915bf1171daae88e46` |

Raw per-case JSON, complete retained node logs and the three replay drivers (`compare.py`, `network_compare.py`, `native_probe.py`) are retained in the task's local `files/pr517-comparison/` evidence directory. Only synthetic request metadata/log payloads are reproduced here; generated runtime keys are not published.
