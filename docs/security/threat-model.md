# Threat model

This is a STRIDE threat model of the fhirctl command line tool. It covers the tool only, as it is in the code on 28 Nov 2026. It does not cover the FHIR servers, the machine it runs on, or any organisation.

STRIDE is a checklist of six kinds of threat: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service and Elevation of privilege.

Do not use fhirctl on real patient data before release 1.0. Release 1.0 follows an outside penetration test, which has not happened yet.

## Assets

1. Patient data in transit between fhirctl and a FHIR server.
2. Patient data at rest in the files fhirctl writes (exports, errors files, protect output).
3. Login secrets: bearer tokens, OAuth client secrets, cloud keys, the access tokens fhirctl gets for them.
4. The audit signing key (`NAME.key`).
5. The integrity of the audit log.
6. The integrity of the data written to the target server (no duplicates, no silent loss).

## Trust boundaries

1. **Your machine and the network.** Everything fhirctl sends crosses this line.
2. **fhirctl and the FHIR server.** fhirctl trusts the server's replies for content and for `next` page links.
3. **fhirctl and the login servers.**
4. **fhirctl and the file system.** Other users on the machine, and other programs running as you, sit on the far side.
5. **fhirctl and the person who receives a `protect` or `mask` output.**

## Threats and current controls

File references are to the code as of 28 Nov 2026.

### Spoofing

| Threat | Current control | Where |
|---|---|---|
| A fake server pretends to be your FHIR server. | TLS certificate check against the system list, or your CA bundle. TLS 1.2 is the floor; 1.3 can be required. | `internal/netcfg/netcfg.go` |
| Someone turns off certificate checks by mistake. | `FHIRCTL_INSECURE=1` prints a warning on every use. `FHIRCTL_FORBID_INSECURE=1` makes it an error. | `internal/netcfg/netcfg.go`, `cmd/fhirctl/server_cmds.go:45-55` |
| A server only accepts known clients. | Mutual TLS with `FHIRCTL_CLIENT_CERT` and `FHIRCTL_CLIENT_KEY`. | `internal/netcfg/netcfg.go` |
| Someone signs a fake audit record. | Each record is signed with Ed25519. Verification needs the public key. | `internal/audit/audit.go` |

### Tampering

| Threat | Current control | Where |
|---|---|---|
| An audit record is edited, removed, reordered or inserted. | Each record carries the hash of the one before it and a signature. `audit verify` fails on any of these. | `internal/audit/audit.go:75-98` |
| A new run appends to an old log and confuses the chain. | The log is opened with "create new only". An existing file is refused. | `cmd/fhirctl/server_cmds.go:128` |
| A stopped import leaves duplicates or gaps. | Each write is `PUT Type/id`, so a repeat is harmless. Progress is saved atomically (temp file, sync, rename). | `internal/transfer/transfer.go`, `internal/checkpoint/checkpoint.go:52-74` |
| A move silently loses records. | `diff` compares two exports by type and id and exits 1 on any difference. | `internal/diff/diff.go` |

### Repudiation

| Threat | Current control | Where |
|---|---|---|
| Nobody can show what a run did. | With `--audit-log` and `--audit-key`, export, import and copy write a signed record with the server URLs and counts. | `internal/transfer/transfer.go:63,190,458` |

### Information disclosure

| Threat | Current control | Where |
|---|---|---|
| Secrets visible in shell history or the process list. | Secrets are read from environment variables only. No flag takes a secret. | `cmd/fhirctl/server_cmds.go:38-108` |
| Other users read exported files. | Files are created 0600 and folders 0700. | `internal/transfer/transfer.go:30-36`, `cmd/fhirctl/protect.go:75,95,116` |
| Copy leaves data on disk. | Copy streams from source to target in memory. | `internal/transfer/transfer.go:398` |
| Sensitive records shared by mistake. | `protect` withholds records with sensitivity labels unless allowed, and withholds unknown or broken labels too. | `internal/labels/labels.go` |
| Identifiers typed into notes are shared. | `protect` removes each patient's own names, phones, addresses and IDs, plus common patterns, from free-text fields. | `internal/scrub/` |
| Direct identifier fields are shared. | `mask` blanks `name`, `telecom`, `address`, `birthDate`, `identifier`, `photo`, `contact` and narrative text. | `internal/mask/mask.go` |
| The protect report leaks patient data. | It holds counts only. | `cmd/fhirctl/protect.go:19-29` |
| Data sent to a vendor. | There is no telemetry code and no vendor address in the source. | whole tree |

### Denial of service

| Threat | Current control | Where |
|---|---|---|
| A busy server refuses requests. | Up to 5 retries on 429 and 5xx, with growing waits, and `Retry-After` is obeyed. | `internal/fhir/client.go:123-179` |
| A server never stops paging. | Paging stops after one million pages. | `internal/fhir/client.go:217-266` |
| A huge NDJSON file uses all memory. | Export, import, copy and the NDJSON reader stream one line at a time. A test checks reader memory stays flat. | `internal/ndjson/reader.go` |

### Elevation of privilege

| Threat | Current control | Where |
|---|---|---|
| A path in a tenant setting escapes its folder. | The tenant package refuses `..`, absolute paths, drive letters and links that leave the folder. Not used by any command yet. | `internal/tenant/tenant.go` |
| An agent writes without approval. | The policy package refuses writes without an approval. Not used by any command yet. | `internal/policy/policy.go` |

## Residual risks

These are open today. Each one is a real gap, not a theory.

1. **Page links can send your token to another host.** fhirctl follows the `next` link in each search reply as given, and adds the same login header. It does not check that the link stays on the server you named. A hostile or misconfigured server could send the token, and the search, to another address. Found by reading `internal/fhir/client.go:258-263`; there is no test for it yet.
2. **Plain `http://` URLs are accepted.** fhirctl does not refuse an `http://` server URL. With one, the token and the data travel unencrypted.
3. **The audit key is a plain file.** `audit keygen` writes the private key as hex in `NAME.key` with mode 0600 (`cmd/fhirctl/main.go:122`). Anyone who can read it as you can sign records. The keychain package exists but no command uses it yet.
4. **Deleting the newest audit records is not detected.** Verification cannot tell that records were cut from the end, or that a whole log was replaced by another valid log signed with the same key. `audit verify` prints the last hash; keep it somewhere else.
5. **The audit log does not say who ran the command.** The actor is always `cli`. Audit logging is off unless both flags are given.
6. **Free-text scrubbing is not HIPAA Safe Harbor.** It misses nicknames, misspellings, relatives not on the Patient record, a name that is also a common word ("Hope said"), and identifiers in attachments other than plain text. See [features/scrub.md](../features/scrub.md).
7. **`protect` keeps structured identifier fields.** It scrubs free text and withholds labelled records, but copies `Patient.name`, `telecom`, `address`, `birthDate` and `identifier` unchanged. Use `mask` as well.
8. **Labels only protect what someone labelled.** A sensitive record with no label is released.
9. **Files at rest are not encrypted.** Exports and errors files hold full patient data in plain form. The encrypted temp store exists but no command uses it yet.
10. **File modes have limits.** On Windows, 0600 and 0700 do nothing. An existing file or folder keeps its old mode when fhirctl writes into it. `mask` writes to standard output, so your shell sets the file mode.
11. **Server error text is shown and saved.** The server's error message is printed and written to `Type.errors.ndjson`. Some servers repeat field values, including patient data, in these messages.
12. **Diff memory grows with data size.** It keeps one hash per resource of the first folder. About 1 GB for 10 million resources (an estimate, not measured).
13. **A hostile server can send a very large reply.** Each reply is read fully into memory with no size cap (`internal/fhir/client.go:158`).
14. **Google and Azure logins ignore fhirctl's network settings.** Their token requests use Go's default client, so `FHIRCTL_PROXY`, `FHIRCTL_CA_FILE` and mutual TLS do not apply to them.
15. **The symlink race in tenant paths.** When the tenant package is used, its check looks at the disk at one moment. A program that swaps a folder for a link between the check and the open can escape. This needs write access inside the tenant folder. The package is not used by any command yet.
16. **Anything running as you can read everything fhirctl can.** Environment variables, key files and export files are all open to your own account and to an administrator.
17. **Releases are not signed yet.** There are no published binaries, no SBOM and no signature to check. `fhirctl version` prints `0.0.0-dev`.
18. **No FIPS 140 build.** See [features/network.md](../features/network.md).
19. **No outside security test yet.**

## How to report a problem

See [SECURITY.md](../../SECURITY.md).
