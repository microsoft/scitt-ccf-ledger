# Request logging

SCITT retains its existing `::START::` / `::END::` messages and space-separated
`Stage`, `Verb`, `Path`, `Query`, `URL`, `Status`, optional `Code`/`TxId`,
`TimeMs`, and request-ID fields. Matched SCITT handlers retain their route
template in `Path`; `URL` retains the requested URL. A wrapped request emits
one `START Stage=MAIN` and one final `END Stage=MAIN`, even if CCF retries it.
Every request produces exactly one END record, so END records can be counted as
requests. If the transaction was committed locally, that END carries its `TxId`;
the separate `END Stage=POSTCOMMIT` record is no longer emitted. END is written
at final completion and reports the final response status and the duration from
the initial request attempt, rather than a provisional handler status.

Request completion is logged as follows:

| Case | SCITT completion |
| --- | --- |
| Wrapped success or application error | START and one final MAIN END, with `TxId` if locally committed |
| Missing, invalid, untrusted, or claim-rejected JWT | Existing INFO audit (`ClientRequestId`, `Verb`, `URL`, `Status=401`, `Code`, `Reason`) is retained; MAIN END adds the correlated 401 and existing `Code=InvalidAuthenticationInfo` |
| Unknown route, unsupported verb, OPTIONS | MAIN END only, with 404, 405, or 204 |
| Unwrapped CCF endpoint in the application registry | MAIN END without START, with `TxId` if its local-commit hook runs |
| Handler/framework exception or framework status override | END uses CCF's final status; request-ID headers are restored if CCF cleared them |
| Transaction conflicts or exhausted retries | One ID and START across attempts, then one final END; attempt-local error/commit state is reset |
| Redirect to primary | Follower MAIN END with 307; followed primary execution logs separately |
| Internal forwarding | No false successful follower END; primary logs local execution |
| Direct/redirected `waitForCommit` | END waits for the consensus callback's final status |
| `waitForCommit` rolled back, or committed but no receipt could be built | END carries `Code=InternalError` with the final 503 or 500; a receipt failure also logs a correlated FAIL diagnostic with the TxId and CCF's reason |
| Internally forwarded `waitForCommit` | Synchronous END; CCF does not invoke that callback on forwarded responses |
| Endpoint/allowed-verb lookup exception | CCF handles the exception and emits MAIN END with the final status; retryable lookup conflicts retain the same scope and ID |
| Unscoped readiness/backpressure rejection | Existing INFO `DispatchFailedEvent: <path> <status>`, escaped and capped, no invented END |
| Unscoped completion | INFO `RequestCompletedEvent: status=<status>, scope=unavailable`, no invented IDs |
| Missing/mismatched scope or occupied RPC user data | Error diagnostic; handlers, authentication and consensus callbacks still execute; foreign data is not overwritten |
| Consensus callback throws `std::exception` | Error diagnostic and final 500 CBOR `InternalError`, rather than closing the session without a response |

The last row intentionally changes the response, not only the logging. SCITT
retains its existing CBOR error format. Timing failures are
diagnosed without replacing the application's response; unavailable durations
use `TimeMs=-1`. Completion runs after CCF's request error boundary, so any
failure to restore response IDs or emit END is logged as a FAIL diagnostic and
cannot replace a final, possibly committed, response or close the session.

Request state belongs to the RPC, not the worker thread. A weak thread-local
bridge associates CCF's synchronous registry events with that RPC; asynchronous
consensus callbacks capture the owned state and restore any intervening log
correlation when finished. Response headers echo the original client ID.
Logged path/query values are capped at 1,024 bytes each, URL at 2,048 bytes and
client ID at 128 bytes, including `...[truncated]`. Whitespace, control and
non-ASCII bytes are percent-escaped so values cannot inject SCITT fields or
lines. Existing URL escapes and ordinary colons are preserved. Limits apply
after escaping and do not split generated escapes or change the request.

HTTP parsing, transport and request-size rejections before application lookup
remain CCF diagnostics. Asynchronous internal-forwarding timeouts still cannot
produce an application END/504 or restored response IDs. CCF 7.0.30 handles
lookup exceptions within its retry boundary; final events restore response IDs.
The node and governance registries are outside SCITT's application registry.

Regression coverage is in `app/unit-tests/tracing_test.cpp` and
`test/test_tracing.py`; both are included in the existing native/functional test
suites. Internally forwarded and redirected requests need several nodes, so
`test/request_logging_network.py` checks them on three-node networks: every
request has exactly one END across all nodes, with no END on a forwarding
backup. `test_request_logging_on_three_node_network` in `test/test_tracing.py`
runs it as part of `./run_functional_tests.sh`, using the same `cchost` build
and CCF's test infrastructure from `/opt/ccf` (or `CCF_DIR`).
