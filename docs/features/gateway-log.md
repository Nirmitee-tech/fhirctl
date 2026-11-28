# Gateway log (preview)

The agent gateway is a preview. Do not use it with PHI (protected health
information) or any real patient data. Use it only with test data.

## What it does

Every call through the gateway is written to one log. Each record is linked to
the one before it by a hash and signed with the audit key. The hash of every
record is also written to a second store, which should be a file owned by a
different OS user and marked append-only by the OS.

Only one process writes the log: the inbox service (`inboxd`), when it runs
as the service (`fhirctl gateway inboxd` with no arguments, or with
`--host host.json`). The log file, second store, audit key and log ID come
from the `log` section of `host.json`. Every gateway
session sends its record to `inboxd` over a Unix socket at
`<state>/log/writer.sock` and waits for the answer before it returns any
result. If `inboxd` does not answer within 2 seconds, the call fails with a
fixed message and returns nothing. `inboxd` checks the user ID of every
connection and refuses anyone but the gateway user. In `--dev` mode the single
gateway process writes the log itself and holds a lock, so a second `--dev`
process on the same log stops at start.

The log stores patient ids, patient references and parameter values only as
keyed HMAC values. The writer refuses a record with any field that is not on a
short list of plain fields, so a mistake fails loudly. This check cannot tell
whether a plain field was filled with the right thing. The log still holds
identifiers and times that could be linked to a person, so if PHI ever reaches
it, handle the log as PHI.

## Commands

- `fhirctl gateway verify-log` checks the chain, every signature, every prune
  checkpoint and the second store. It finds edits, inserted or reordered
  records, and records cut from the end, provided the second store is intact
  and out of the agent user's reach. It cannot find a rewrite by someone who
  holds the audit key and can also rewrite the second store, such as root.
- `fhirctl gateway report --patient ID` lists every logged access to one
  patient, under every upstream address and HMAC key used in the range, and
  names the addresses and keys it searched. `--session ID` lists what one
  session touched (as HMAC values). `--refusals` lists refused access. Each run
  is itself logged, so the report refuses to run when it cannot log. This
  report is not an accounting of disclosures. Anyone with root, or with the
  admin's sudo rights, can still read the HMAC key.
- `fhirctl gateway export` copies the log with every chain field kept.
- Prune removes old records in three steps, so the admin key never leaves the
  admin's account: `gateway prune prepare` (as the gateway user, needs an
  export covering the range), `gateway checkpoint sign` (the admin, in their
  own account, sees the draft in plain words and signs it), and
  `gateway prune commit -` with the signed file on standard input. `inboxd`
  checks both signatures, refuses if any record was added after prepare, writes
  the checkpoint to the log and only then removes the range. Retention is your
  decision; nothing is ever removed without these steps.

## What was tested, and how

Since the gateway runs outside `--dev` (28 Nov 2026), the real writer has
also run inside `inboxd` in the one-user end-to-end test, taking the records
of real gateway sessions; `verify-log` then passed on that log and second
store. That test found that the session's record fields did not match the
writer's list of plain fields, so every call outside `--dev` would have failed
with "could not record". The session now uses the writer's field names, and
three count and reason fields (`returned`, `withheld`, `withheld_reason`)
joined the plain list. List fields (`resource_ids`, `version_ids`,
`param_names`) may be up to 48 KiB, since a search can return many ids.

Tested on macOS with one OS user, using a fake OS view for user IDs and
folder checks, and the real Unix socket peer check where the test user stands
in for the gateway user: concurrent writers sharing one chain, tamper and cut
detection, second-store failure and recovery, the full prune flow, and the
access report. These checks were tested only with fakes: refusing a
connection from a different user, the log folder owner and mode check, and the
second store's owner and append-only check. A test with a real separate agent
user is written but has not been run. Nothing was tested on Linux. The HTTPS
second store is not built yet.

## For whoever builds this

- Package `internal/gwlog`. `Writer` is the one writer (`inboxd` hosts it with
  `Server` and `Listen`); `Client` implements `gwcore.LogWriter` for sessions;
  `OpenDev` is the `--dev` writer with `flock` on `<log dir>/.writer.lock`.
- Wire protocol: one JSON line per request, `{"op":"append","record":{...}}`
  or `{"op":"prune_commit","checkpoint":<base64>}`; answer
  `{"ok":true,"hash":...}` or `{"ok":false,"error":...}`. Requests over 64 KiB
  and connections beyond 256 are refused with a plain reason.
- The writer goroutine serves agents round-robin. It shares no lock with any
  revoke loop.
- Log line fields: `seq`, `time`, `kind` (`call` or `checkpoint`), identities,
  `tool`, `decision`, `reason`, `fields`, `prev`, `hash`, `sig`. The hash is
  SHA-256 over a fixed prefix and the record without `hash` and `sig`.
- Second store line: `log_id`, `seq`, `hash`, `time`, `sig`. Verify ignores
  unsigned and out-of-sequence lines and fails with no valid line.
- Checkpoint: a `fhirctl.checkpoint.v1` draft signed with the audit key, then
  the whole draft signed again by the admin key as a `fhirctl.checkpoint.v1`
  envelope. The audit key may never be an admin key.
- Audit key files use the `fhirctl audit keygen` format. HMAC keys are `*.key`
  files of hex in one folder; the key ID is derived from the key.
- Fast tests: `go test ./internal/gwlog ./cmd/fhirctl`. Real-user test:
  `FHIRCTL_MU_AGENT=<agent> go test -tags multiuser ./internal/gwlog`.
