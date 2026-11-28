# Agent gateway: tool server over stdio (preview)

**This is a preview. Do not use it with protected health information (PHI).** It is for synthetic data, or data de-identified under the HIPAA standard. Data that fhirctl has only masked or scrubbed does not count, because scrubbing is not de-identification.

`fhirctl gateway serve --stdio --dev` lets an AI agent program read a narrow, masked view of one patient's FHIR record through the Model Context Protocol (MCP), over standard input and output.

## What runs today

Only `--dev` runs. The parts that make the gateway safe for a real deployment are not built yet: the signed binding store, the revoke store, the inbox heartbeat, the single log writer with its hash chain and second store, and the startup checks on users, groups and file modes. Without `--dev` the command refuses and says so.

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

Tested on macOS only, with fake parts: a fake operating system, a fake FHIR server, and stand-in binding, revoke, heartbeat and log parts. The binary tests run the real `fhirctl` against the test FHIR server. Nothing here was tested on Linux, with real separate users, or with any MCP client program. The Windows refusal was tested with a fake operating system; the Windows build was checked with `go vet` only.
