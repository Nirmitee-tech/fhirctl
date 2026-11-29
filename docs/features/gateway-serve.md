# Agent gateway: the tool server (preview)

**This is a preview. Do not use it with protected health information (PHI).** It is for synthetic data, or data de-identified under the HIPAA standard. Data that fhirctl has only masked or scrubbed does not count, because scrubbing is not de-identification.

`fhirctl gateway serve` lets an agent program read a narrow, masked view of one patient's FHIR record through the Model Context Protocol (MCP).

## What runs today

The gateway now runs outside `--dev` on Linux and macOS, as a preview. It is still never for PHI, and macOS stays a preview on top of that. Three ways to run it:

- `fhirctl gateway serve --socket`. systemd or launchd runs it as the gateway's own OS user. It listens on the gateway socket, and the agent's MCP client reaches it through `fhirctl gateway bridge`. Each connection is identified by the operating system (the socket's peer credentials), never by anything the client sends. Only the agent user named in the host settings is served.
- `fhirctl gateway serve --stdio`. Run only through the sudo launcher rule, as the gateway user, with no other argument. The caller is the user sudo names in `SUDO_UID`, trusted only when the signed host-check record names the sudo launcher.
- `fhirctl gateway serve --stdio --dev`. The one-user test mode, unchanged (below).

Outside `--dev` the gateway reads `/etc/fhirctl/gateway.json` and `/etc/fhirctl/host.json`. `--socket` also takes `--config` and `--host`; `--stdio` takes nothing, so the agent cannot point it elsewhere. Before it serves anything it checks, and refuses to start if any check fails:

- every host check that `fhirctl gateway doctor` runs: the signed host-check record, the users and the agent's groups, the protected files and the secrets (the upstream token, the audit key and the HMAC key among them), the same-host rule on macOS, container runtime access, and the probe that the upstream refuses a caller without credentials;
- the policy's signature by the admin key;
- the data attestation, which must name the upstream exactly;
- that `inboxd` is running (its heartbeat is under 10 seconds old).

A refused start prints the failed checks in plain words. As a service it exits with code 78 on Linux and 0 on macOS, which the shipped service units do not restart in a loop.

Each session then reads, and never writes:

- the binding folder, for the newest valid binding for this agent and this OS user;
- the revoke store and its seen set, before every call;
- the inboxd heartbeat, before every call.

It writes nothing itself. Every log record goes to the one log writer that `inboxd` hosts, over a socket only the gateway user can open. The upstream is reached over https with the pinned CA or key from the host settings, or over the Unix socket for `reach: socket`, with the token from `upstream.tls.credential_file`. Redirects are not followed, so the token stays with the pinned server.

The gateway fails closed: with no binding, a revoked binding, a heartbeat older than 10 seconds, or a log writer that does not answer within 2 seconds, the call returns a fixed refusal and no data. `initialize` and `tools/list` are still answered, so the client keeps the server and shows the refusal.

In `--dev`:

- The policy file is read but its signature is not checked. Signatures prove nothing in this mode, and every log record says so.
- The patient set comes from `--patient`, not from a signed binding.
- Nothing is ever revoked, and the heartbeat is always fresh.
- The log is a plain JSON lines file (mode 0600) with no hash chain.
- The policy must name a `dev_marker` and list the upstream URL under `dev_servers`. A resource without the marker tag never reaches the agent.
- The first line on stderr is a warning that the mode is `--dev`.

```
fhirctl gateway serve --stdio --dev --policy policy.json --agent agent-1 \
  --upstream http://localhost:8080/fhir --patient 123 --log gateway.log
```

## Tools

The tool names, descriptions and schemas are fixed in the program and do not change with the policy. Every description says the gateway must not be used with PHI.

- `fhir_search` searches one type for the bound patient. The query must name the bound patient through a parameter the policy marks as a patient parameter (for `Patient`, through `_id`). Any other search is refused. A search naming a patient outside the set returns no records.
- `fhir_read` reads one resource. A resource outside the set and a missing resource get the same message.
- `fhir_count` counts what the agent would receive after every rule. The gateway adds the patient itself. Counts below the policy's `min_count` (default 11) are reported as "fewer than". A count that would read more than 1,000 records or 8 MiB is refused.
- `fhir_explain_policy` lists what the agent may read and search, and its limits. It never shows the policy's description or the reasons given for allowed labels.

## What each call goes through

1. The inbox heartbeat must be under 10 seconds old.
2. The agent must have an active binding that is not revoked. An unreadable revoke store counts as revoked.
3. The call must fit the per-minute and per-day limits. These limits are counted in this process only; the shared counter store is not built yet.
4. The policy must allow the type and every search parameter.
5. Each resource from the server is checked against the bound patients. It is withheld if any reference to a Patient, RelatedPerson or Person points outside the set, uses `urn:uuid:`, sits on another server, or is an identifier with no reference. A contained Patient, RelatedPerson or Person withholds it too. A type with no reference to the patient is withheld unless the policy lists it under `non_patient_types`.
6. The policy then withholds sensitive labels, unknown labels and denied categories, and keeps only the listed fields.
7. The rest is masked and scrubbed.
8. The call is logged. Parameter values and Patient ids are stored as keyed hashes. If the log write fails, the call returns nothing.

Errors the agent sees come from a fixed list. Timing is not equalised, so a slow answer can still hint that withheld records exist. Short pages and refused counts can hint at this too.

## Protocol revisions

Clients that open with `initialize` get 2025-11-25 or 2025-06-18; any other requested revision gets 2025-11-25. Clients that send the revision in `params._meta` must ask for 2026-07-28, or get error -32022 with the supported list. A connection that used `initialize` cannot switch to the newer form, and the reverse, except that `server/discover` may come first. The 2026-07-28 result shapes follow the written plan. They have not been checked against the published 2026-07-28 schema, because that schema file is not yet in this repository.

## How it was tested

On Linux with real separate OS users, on 29 Nov 2026. The `linux-trial` CI job installs the gateway as an admin does on two clean systems, Ubuntu 26.04 and AlmaLinux 9, under systemd. It runs bound reads over the socket and through the sudo launcher, revoke and lift, an inbox service stop, signals and `verify-log`. Ubuntu passed 26 of 26 steps and AlmaLinux 23 of 23. The steps are listed in docs/TESTING.md. The upstream in that job is a test FHIR server on the same machine. No MCP client program and no real cloud FHIR server were used.

Before that, on 28 Nov 2026, it was run on one macOS machine with one OS user, as described below. A macOS run with real separate users has not been done yet.

- The full path outside `--dev` was run end to end as real processes: `inboxd` with the real log writer, `serve --socket`, the bridge, a signed binding and a full read from a TLS test FHIR server that requires a token; then a revoke, after which the next call was refused; a lift; and `inboxd` stopped, after which the next call was refused within 2 seconds. `verify-log` then checked the log against the second store. This run used a test-only build (tag `gatewayfake`) whose fake operating-system views stand in for the separate users: the test user appears as the agent user on the socket, as a member of both inbox groups, and as a different writer of inbox files, and the host checks read a made-up Linux host. The test checks with `go version -m` that a normal build carries no such tag. So this run proves the wiring between the parts, not that real separate users get the same answers from the operating system.
- On macOS, `serve --stdio` was run only as far as its refusals: no running inboxd, an `FHIRCTL_` variable, and `SUDO_UID` under the socket launcher. A full session through a real sudo rule ran later, in the Linux trial.
- The parts were tested with fakes as before: a fake operating system, a fake FHIR server, and stand-in stores.
- The multi-user tests of each part are in the `multiuser` CI job. The Linux job fails the build when any of them fails or is skipped. The macOS job does not block the build yet. Both passed on 29 Nov 2026.
- The Windows refusal was tested with a fake operating system; the Windows build was checked with `go vet` only.

## For whoever builds this

- Package `internal/gwrun` wires the parts: `Load` (config, host settings, signed policy, attestation), `Gate`, `Open` (host checks, HMAC key, upstream, stores, heartbeat), `Serve`, `ServeSocket`, `SudoIdentity`, and `OpenLogService`, which `gateway inboxd` uses to host the writer. `Seams` holds every operating-system view.
- New host settings fields: `state_dir`, `policy_file` (its signature is `policy_file.sig`), `attestation_file`, `log.file`, `log.second_store`, `log.audit_key`, `log.hmac_key`, `log.log_id`, and `upstream.tls.credential_file`. The token, audit key and HMAC key are checked as secrets.
- The fixed folder is `gwrun.ConfigDir`, `/etc/fhirctl` by default, set at build time with `-ldflags -X`.
- Session log records use the log's own field names and HMAC format (`base_url`, `param_names`, `param_values_hmac`, `id_hmac`, `patient_ids_hmac`, `resource_ids`, `returned`, `withheld`). Before this change the session's field names were refused by the real writer; only the `--dev` file log had been used.
- Test-only build: `go build -tags gatewayfake` with `FHIRCTL_GATEWAYFAKE` naming a folder that holds `gateway.json`, `host.json` and `fake.json`. See `cmd/fhirctl/gateway_seams_fake.go`. Never ship it.
