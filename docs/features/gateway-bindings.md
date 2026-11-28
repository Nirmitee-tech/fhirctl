# Gateway bindings, attestation, revokes and the inbox service

**The agent gateway is a preview.** It is for synthetic and de-identified test data only. It must not be used with protected health information. The admin signing `no-phi` is stating that the data meets this definition. fhirctl does not decide what is PHI: it cannot tell real data from synthetic data. The attestation is a signed statement by you, recorded so it can be checked later. It is not a technical control on the data.

The gateway itself (the program the agent talks to) is not finished. This page covers the parts that decide who an agent acts for and how to switch it off. They work today, and the gateway will use them unchanged.

## What each command does

- `fhirctl gateway attest` signs the data attestation with the admin key: the upstream server addresses it covers, the basis (`synthetic`, `safe-harbor` or `expert-determination`, the last with a reference to your determination document), and an end date of at most 365 days. The gateway refuses to start without a valid attestation that names its upstream address exactly, so changing the address needs a new attestation.
- `fhirctl gateway bind` signs a binding: which agent, which OS user it runs as, which person it acts for, which patients it may reach, and for how long (at most 8 hours). A binder can bind only themselves. Only the admin key can bind someone else, and that binding is marked "on behalf". The signer keeps a copy in their own folder (`~/.fhirctl/bindings` by default), and `bind --renew ID` makes a fresh one from it.
- `fhirctl gateway revoke AGENT` (or `--all`) signs a revoke with a revoker's key. Only the admin key can lift a revoke, with `revoke --lift HASH`, where the hash names the revoke entry exactly. Deleting a revoke entry does not lift it.
- `fhirctl gateway reload` (admin key) tells every gateway process to load the policy again.
- `fhirctl gateway inboxd` is the inbox service. It runs as the gateway user, checks each file dropped in the inboxes, and copies valid ones into folders only the gateway user can write.

## How a file reaches the gateway

Signers never write to the gateway's own folders. `bind`, `revoke` and `reload` drop the signed file into an inbox folder that only members of `fhirctl-binders` or `fhirctl-revokers` can write. The file is written under a temporary name, set to mode 0640 explicitly (on macOS a writer with umask 077 otherwise leaves 0600, which the gateway cannot read; measured on 28 Nov 2026), and renamed into place.

The inbox service then:

- handles the revoke inbox first on every poll, at most 100 files per inbox per poll, with a cap of 1,000 waiting files per writer, so one writer cannot hold up another's revoke;
- opens each file read-only without following links and without blocking, and refuses anything that is not a plain file, a file owned by the gateway user, a file whose owner is not in the inbox group, a file over 64 KiB, and anything that does not verify;
- refuses a binding, lift or reload that has a second hard link. A revoke with a second hard link is still applied when it verifies, because a revoke only removes access. This matters on macOS, where one group member can hard-link another member's pending file (measured on 28 Nov 2026);
- copies a valid file under the SHA-256 of its bytes, so a file dropped twice is a duplicate and has no second effect;
- moves refused files to a `rejected` folder, never deletes them silently, and logs only a hash of the file name and a reason code, never the name or any content;
- writes an outcome for each file, which the writing command waits for up to 2 seconds;
- writes a heartbeat file after each poll. Gateway sessions refuse new calls when it is more than 10 seconds old.

The writing command prints one of:

| Message | Exit code |
|---|---|
| `Binding delivered.` / `Revoke delivered.` | 0 |
| `... written, not yet picked up.` | 3 |
| `... written, but the inbox service is not running. Tell the admin to check fhirctl gateway inboxd.` | 3 |
| `... refused: REASON. Write it again, and tell the admin.` | 4 |

## One user for trying it out

`fhirctl gateway inboxd --dev` runs with one OS user. It skips the separate-user, group and folder-mode checks, and prints that signatures prove nothing. Use it only with marked test data.

## What was tested, and how

- The signing rules (who may sign a binding, a revoke, a lift, a reload or an attestation; expiry; serials; payload types and deployment IDs) have unit tests and a fuzz target.
- The inbox rules were tested with a fake operating system in memory: other owners, non-members, hard links, FIFOs, symlinks, folders a member planted, floods from one writer, folder modes and groups, and a second service starting while the first runs. **These checks have been tested only with fakes**, not with separate real users.
- The real file handling (no-follow open, non-blocking FIFO open, link counts, mode 0640 under umask 077, the lock) and the commands themselves were tested on macOS as a single user, including through the built `fhirctl` binary in `--dev`.
- Tests that need real separate users and root are written (build tag `multiuser`) but have not been run. Nothing here has been tested on Linux, RHEL or Ubuntu, or with real separate users.
- Windows: these commands refuse with exit code 2. The gateway runs on Linux and macOS only.

## What this does not do

- It does not create the users, groups or folders. The setup guide does that; `fhirctl gateway install` and `doctor` check them.
- On macOS one member of an inbox group can make another member's pending binding, lift or reload be refused by hard-linking it, again and again. The refused writer sees the refusal; the remedy is to remove that member from the group. A revoke cannot be blocked this way.
- If the inbox service stops, revokes dropped in the inbox wait until it restarts. Sessions refuse calls once the heartbeat is 10 seconds old.
- A person with root, full sudo or the admin key can change anything.

## For whoever builds this

- Packages: `internal/gwbind` (payloads, sign and verify, pure logic) and `internal/inboxd` (service, stores, OS seam). Commands: `cmd/fhirctl/gateway_bind.go`.
- Signed payload types: `fhirctl.binding.v1`, `fhirctl.attestation.v1`, `fhirctl.revoke.v1` with `kind` = `revoke`, `lift` or `reload`. Every envelope carries the deployment ID; the verifier refuses another type or deployment.
- State layout under `--state DIR`: `inbox/bindings` and `inbox/revoke` (3770, groups `fhirctl-binders` and `fhirctl-revokers`), `inbox/rejected` (0700), `inbox/outcome-bindings` and `inbox/outcome-revoke` (0750), `inbox/.lock`, `bindings/` and `revoke-store/` (0700), `revoke-seen`, `inboxd.heartbeat`. `<state>` and `<state>/inbox` are 0711.
- `inboxd.RevokeStore`, `inboxd.BindingStore` and `inboxd.HeartbeatFile` implement `gwcore.RevokeChecker`, `gwcore.BindingStore` and `gwcore.Heartbeat`. `RevokeStore` fails closed on any read error and keeps a seen set so a deleted entry stays in force.
- Gateway sessions use these stores read-only: `RevokeStore.ReadOnly` stops a session from writing the seen set, and `BindingStore.CurrentFor(agent, osUser)` returns only bindings for the caller's OS user. `inboxd` is the only writer of the seen set: with `Options.Seen` set it reads the store after every poll.
- inboxd hosts the log writer through its own `LogService` interface and logs through `LogSink`; it does not import the log package. `cmd/fhirctl` passes it the real writer (`gwrun.OpenLogService`) when `gateway inboxd` runs as the service, with no arguments or with `--host`. The older form with `--policy` and `--state` handles the inboxes without the writer.
- The highest binding serial seen across processes belongs in the shared counters store, which is not part of this work. `BindingStore` keeps it per process. A reload naming a binding key is exposed through `gwbind.ClearRequest` for the counters store to act on.
