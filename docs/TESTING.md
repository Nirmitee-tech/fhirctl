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

## Gateway checks with real, separate OS users (measured 28 Nov 2026, macOS 29 Nov 2026)

The `multiuser` CI job runs on GitHub's Ubuntu runner. It creates real agent, gateway and binder users. These 8 checks pass there:

- The socket server identifies the real calling user from the operating system, and refuses its own user and unmapped users.
- The sudo launcher identity check trusts only a verified sudo caller.
- The gateway tools see the real OS caller.
- An agent user in an admin group is caught.
- Configs the agent can write, and secrets it can read, are caught.
- A sudo rule the agent holds is reported when the socket launcher is used.
- The agent cannot open the inbox. On Linux, one binder cannot hard-link another binder's file (blocked by the kernel's default protection).
- The agent cannot write the gateway log, even with the socket opened to everyone. The log writer refuses it by user ID.

## Full install on a clean Linux machine (measured 29 Nov 2026)

The `linux-trial` CI job runs `test/linuxtrial/trial.sh` as root on two throwaway systems. The first is the GitHub runner itself: Ubuntu 26.04.1 with systemd and sudo-rs 0.2.13. The second is AlmaLinux 9.9, a RHEL-family system, with classic sudo 1.9.17. It runs in a container booted with systemd on the same runner, so its kernel is the runner's. The script installs the gateway as an admin does, with real separate users. The upstream is the test FHIR server on the same machine, with TLS and a token. The first 16 steps passed on both systems:

- `gateway install` passes as root, for the socket launcher and for the sudo launcher.
- systemd runs the inbox service and the gateway from the units in `deploy/systemd`.
- As the agent user, an unbound call is refused, and a bound read returns only the allowed field.
- A user who is not the agent is refused by the running gateway, with the message "This OS user is not an agent of this gateway."
- A revoke refuses the next call, and the admin's lift restores it.
- When the inbox service stops, the next call is refused within 2 seconds. It took 16 ms.
- A failed startup check exits with code 78, and systemd does not restart it.
- A session through the sudo launcher reads data. sudo refuses an extra argument, a passed environment variable, and a user who is not the agent.
- `gateway verify-log` passes, and the log holds no plain patient ID.

Added on 29 Nov 2026 (Ubuntu 26 of 26 steps, AlmaLinux 23 of 23):

- The agent user cannot signal the inbox service. With the inbox service frozen by SIGSTOP, a call is refused in about 1.2 seconds with no data, and a revoke exits 3. After SIGCONT, the revoke is applied. The first run of this step took 6 seconds, which this step caught and which is fixed.
- Under the sudo launcher, the agent cannot stop its gateway session process. TSTP, TTIN and TTOU sent to its own sudo do not stop the session from serving.
- With Docker running (Ubuntu only; the AlmaLinux container has no Docker): `doctor` passes while the agent cannot use the Docker socket. It fails when the agent joins the docker group, and when a loopback port answers as the Docker API.

The first runs found these problems. The host checks caught the first four:

- On the runner, `/usr/local/bin` and `/opt` are writable by everyone. A binary there fails the check. The trial installs to `/usr/libexec/fhirctl`.
- Ubuntu ships `/etc/sudoers.d` with mode 0750, so the gateway user cannot list it. The admin must run `chmod 0755 /etc/sudoers.d`.
- The admin user must be in both inbox groups.
- An upstream on the same host must be pinned by its key (`spki_sha256`), and its key file must be listed.
- sudo-rs refuses the `!requiretty` line that the host check required. The check now accepts sudo-rs without it.
- `gateway bind` keeps a copy in the signer's home folder. A signer with no home folder must pass `--keep`.
- A lift written by root is refused, because root is not in the revokers group. The admin signs lifts as the admin user.

- A caller who is not the agent saw a broken connection and no reason. The gateway now sends one JSON-RPC error line before it closes.

What this does not show:

- The upstream ran on the same machine. A real upstream on another host was not tested.
- AlmaLinux ran in a container. Red Hat Enterprise Linux itself and a full RHEL virtual machine were not tested.

On 29 Nov 2026 the same 8 checks also passed on GitHub's macOS runner, with users made by `dscl`. That job is new and does not block the build yet.

What has not been tested yet:
- The gateway running under launchd on macOS.
- Real desktop MCP clients.

## The HAPI kill-and-resume test (fixed 29 Nov 2026)

This test failed once in CI on 28 Nov and again on 29 Nov. The error file showed the cause. HAPI was still processing the killed run's last write when the resumed run wrote the same record. HAPI answered 409 (HAPI-0825, two writes of one client-assigned ID). fhirctl now retries a 409 on PUT, because its PUT carries no If-Match and is safe to repeat.

## Gateway limits, paging and log checks (added 29 Nov 2026)

These run in the normal test suite unless marked otherwise.

- Limits held in the inbox service: two session processes for one agent share one per-minute and per-day count, and a count call uses it too. When the inbox service cannot be reached, every call is refused. At most 4 sessions per agent run at once; a fifth is refused until one ends.
- Session records: a new connection for the same agent and binding continues the same record. The record ends after 15 minutes idle, after 8 hours, or when the binding expires.
- Paging: a search returns a random cursor for the next page. A crafted upstream URL, a used cursor, or a cursor from another search is refused. Records withheld by the policy never move into a later page.
- A revoke during a long search stops it. In the test it stopped after about 0.3 seconds.
- Response caps: a read or search over 4 MiB from the upstream is refused, and so is a fifth call running at once in one session.
- The gateway refuses to start when the policy check refuses the policy, or when the policy lists more than one agent on the deployment's one upstream login.
- The syslog copy: a plain udp:// or tcp:// target off the machine stops startup. A down target never slows a call.
- Below the log volume's free-space floor (1 GiB by default), a new session is refused. `doctor` prints the free space.
- The binary end-to-end test runs these filtering cases through the real bridge, gateway and inbox service: attack text in a note, a display naming another patient, another patient's read, search and count, a raw argument, and paging with a real and a crafted cursor. This test found one bug that the unit tests missed. The log writer refused the paging fields, so a paged search returned "could not record" in a real gateway. The unit tests now apply the writer's field rules.
- Slow suite (`go test -tags slow`, nightly in CI): 1,000 revoke trials. Each trial binds, reads, revokes and checks the next call. On a MacBook (Apple M4 Pro) on 29 Nov 2026, all 1,000 calls after a revoke were refused. The slowest revoke-to-refusal session took 0.30 s, and the whole run took 2 min 31 s.

What these do not show yet: the shared counts are kept in memory, so restarting the inbox service resets them. The limits were tested with session processes on one machine through a real socket. The sudo launcher with four real processes making 200 calls at once has not run.
