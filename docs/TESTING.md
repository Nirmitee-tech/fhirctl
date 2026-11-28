# Testing

## How the tests stay fast

1. Every test calls `t.Parallel()`, so Go runs them at the same time across all CPU cores. The only exception is the memory test, because Go refuses to count allocations in a parallel test.
2. Unit tests call functions directly. CLI tests call `run()` in-process, and they do not start a process.
3. Integration tests build the real binary once in `TestMain`. Then they run it like a user, in parallel.
4. No test needs a network or a cloud account. Server tests use an in-memory fake server. Real-server tests (from M2) use containers and run in a separate, tagged suite.
5. CI runs the suite on Linux, macOS and Windows at the same time, with the race detector.

## Measured on 28 Nov 2026 (MacBook, Apple silicon, 12 cores)

| Measure | Result | Target |
|---|---|---|
| Full suite, without cache | about 10 s wall clock, 19 packages | under 15 s |
| Full suite with the race detector | all pass | all pass |
| Import tests repeated 30 times with the race detector | all pass | no flaky failures |
| Total coverage, including the binary tests (`make cover`) | 89.8% | 85% |
| cmd/fhirctl | 85.3% | 85% |
| fhir client | 91.5% | 85% |
| transfer (export, import, copy) | 90.4% | 85% |
| diff | 90.3% | 85% |
| validate | 90.2% | 85% |
| mask, ndjson | 100% | 85% |
| policy | 97.3% | 85% |
| audit | 93.9% | 85% |
| checkpoint | 79.3% | 85%. Below target. The uncovered lines handle a failed write, sync or close of the temp file. A normal test cannot cause these failures. A fault-injection file system is planned. |

## The fake FHIR server

`internal/fhirtest` is an in-memory FHIR server. Each test starts its own server, so tests never share state and can run in parallel. The server pages search results two at a time, so every test exercises paging. It can also inject any status code (429, 503, 401, 422) on chosen requests. It counts requests and writes, so a test can check exactly-once writing. It also records every request with its headers, tracks versions, and supports POST, PATCH, `If-Match`, `_history`, per-agent logins and a closed TLS mode. See [features/fake-server.md](features/fake-server.md).

## Fast-suite time

`make time-fast` times `go test -count=1 ./...` and prints each run and the median (`make time-fast RUNS=5 FLAGS=-race` for five runs with the race detector).

| Measured | Machine | Result |
|---|---|---|
| 28 Nov 2026, 3 runs, no race detector | MacBook, Apple M4 Pro, 12 cores, macOS, load average about 22 during the runs | 10.98 s, 9.77 s, 8.18 s wall; median 9.8 s |

This is one laptop under heavy load on one day, so it is a rough guide and fails nothing. The baseline that will set a budget is the CI Linux runner, five runs with the race detector; it has not been measured yet.

Real-server tests run HAPI FHIR in Docker as a separate tagged suite (`make test-integration`). See [features/integration-tests.md](features/integration-tests.md).

## What each security test catches

- The audit tests catch edited, removed, reordered or garbage records, and the wrong key. They do not catch records deleted from the end. Keep the last hash elsewhere for that.
- The mask tests catch the standard identifier fields. They do not catch names typed into free text.
- The import tests catch duplicate writes after a stop. They allow a bound: at most one re-sent write per worker, which PUT makes harmless.
- The policy tests catch unlisted types, unlisted fields, over-limit calls, bulk export and writes without an approval. The approval check is only as strong as the Approver you plug in.

## Run

```
make test
make test-race
make bench
```

## Gateway checks with real, separate OS users (measured 28 Nov 2026)

The `multiuser` CI job runs on GitHub's Ubuntu runner. It creates real agent, gateway and binder users. These 8 checks pass there:

- The socket server identifies the real calling user from the operating system, and refuses its own user and unmapped users.
- The sudo launcher identity check trusts only a verified sudo caller.
- The gateway tools see the real OS caller.
- An agent user in an admin group is caught.
- Configs the agent can write, and secrets it can read, are caught.
- A sudo rule the agent holds is reported when the socket launcher is used.
- The agent cannot open the inbox. On Linux, one binder cannot hard-link another binder's file (blocked by the kernel's default protection).
- The agent cannot write the gateway log, even with the socket opened to everyone. The log writer refuses it by user ID.

What has not been tested yet:
- RHEL, and macOS with separate users.
- The gateway running under systemd or launchd.
- Real desktop MCP clients.
- A full session through the sudo launcher.
