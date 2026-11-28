# Threat model

This is a STRIDE threat model of the fhirctl command line tool. It covers the tool only, as it is in the code on 28 Nov 2026. It does not cover the FHIR servers, the machine it runs on, or any organisation.

STRIDE is a checklist of six kinds of threat: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service and Elevation of privilege.

Do not use fhirctl on real patient data before release 1.0. Release 1.0 follows an outside penetration test, which has not happened yet.

## Assets

1. Patient data in transit between fhirctl and a FHIR server.
2. Patient data at rest in the files fhirctl writes (exports, errors files, protect output, flatten CSV files).
3. Login secrets: bearer tokens, OAuth client secrets, cloud keys, the access tokens fhirctl gets for them.
4. The audit signing key (`NAME.key`, or an entry in the OS keystore).
5. The integrity of the audit log.
6. The integrity of the data written to the target server (no duplicates, no silent loss).

## Trust boundaries

1. **Your machine and the network.** Everything fhirctl sends crosses this line.
2. **fhirctl and the FHIR server.** fhirctl trusts the server's replies for content. It follows `next` page links only on the same scheme and host.
3. **fhirctl and the login servers.**
4. **fhirctl and the file system.** Other users on the machine, other programs running as you, and other tenants' folders sit on the far side.
5. **fhirctl and the person who receives a `protect` or `mask` output.**

## Threats and current controls

File references are to the code as of 28 Nov 2026.

### Spoofing

| Threat | Current control | Where |
|---|---|---|
| A fake server pretends to be your FHIR server. | TLS certificate check against the system list, or your CA bundle. TLS 1.2 is the floor; 1.3 can be required. | `internal/netcfg/netcfg.go` |
| Someone turns off certificate checks by mistake. | `FHIRCTL_INSECURE=1` prints a warning on every use. `FHIRCTL_FORBID_INSECURE=1` makes it an error. | `internal/netcfg/netcfg.go` |
| A server only accepts known clients. | Mutual TLS with `FHIRCTL_CLIENT_CERT` and `FHIRCTL_CLIENT_KEY`. | `internal/netcfg/netcfg.go` |
| Someone signs a fake audit record. | Each record is signed with Ed25519. Verification needs the public key. The private key can live in the OS keystore instead of a file. | `internal/audit/audit.go`, `cmd/fhirctl/scope.go:132-206` |
| A server's page link sends your login to another host. | A `next` link with a different scheme or host is refused, and the error hides its query. | `internal/fhir/client.go:84-97,316-318` |

### Tampering

| Threat | Current control | Where |
|---|---|---|
| An audit record is edited, removed, reordered or inserted. | Each record carries the hash of the one before it and a signature. `audit verify` fails on any of these. | `internal/audit/audit.go:75-98` |
| A new run appends to an old log and confuses the chain. | The log is opened with "create new only". An existing file is refused. | `cmd/fhirctl/server_cmds.go:149` |
| A stopped import leaves duplicates or gaps. | Each write is `PUT Type/id`, so a repeat is harmless. Progress is saved atomically (temp file, sync, rename). | `internal/transfer/transfer.go`, `internal/checkpoint/checkpoint.go:52-74` |
| A move silently loses records. | `diff` compares two exports by type and id and exits 1 on any difference. | `internal/diff/diff.go` |
| Files in an export or protect folder are changed after the run. | `run-summary.json` lists each file's size and SHA-256 and can be signed with `--audit-key`. `verify-summary` names changed, missing and extra files. | `internal/runsummary/runsummary.go` |

### Repudiation

| Threat | Current control | Where |
|---|---|---|
| Nobody can show what a run did. | With `--audit-log` and `--audit-key`, export, import and copy write a signed record with the server URLs and counts. | `internal/transfer/transfer.go:86,218,486` |

### Information disclosure

| Threat | Current control | Where |
|---|---|---|
| Secrets visible in shell history or the process list. | Secrets are read from environment variables only. No flag takes a secret. | `cmd/fhirctl/server_cmds.go:55-130` |
| Other users read exported files. | Files are created 0600 and folders 0700. | `internal/transfer/transfer.go:49,55`, `cmd/fhirctl/protect.go:88,108,129` |
| Login secrets cross the network unencrypted. | With any login, an `http://` URL to a host that is not this machine is refused unless `FHIRCTL_ALLOW_HTTP=1`. | `cmd/fhirctl/server_cmds.go:39-51,126-128` |
| One tenant's files reach another tenant's folder. | With `FHIRCTL_TENANT` set, relative paths go into the tenant folder and paths that leave it are refused. | `cmd/fhirctl/scope.go:30-96`, `internal/tenant/tenant.go` |
| Copy leaves data on disk. | Copy streams from source to target in memory. | `internal/transfer/transfer.go:426` |
| Sensitive records shared by mistake. | `protect` withholds records with sensitivity labels unless allowed, and withholds unknown or broken labels too. | `internal/labels/labels.go` |
| Identifiers typed into notes are shared. | `protect` removes each patient's own names, phones, addresses and IDs, plus common patterns, from free-text fields. | `internal/scrub/` |
| Direct identifier fields are shared. | `protect` (by default) and `mask` blank `name`, `telecom`, `address`, `birthDate`, `identifier`, `photo`, `contact` and narrative text. | `internal/mask/mask.go`, `cmd/fhirctl/protect.go:142-148` |
| The protect report leaks patient data. | It holds counts only. | `cmd/fhirctl/protect.go:22-33` |
| Data sent to a vendor. | There is no telemetry code and no vendor address in the source. | whole tree |

### Denial of service

| Threat | Current control | Where |
|---|---|---|
| A busy server refuses requests. | Up to 5 retries on 429 and 5xx, with growing waits, and `Retry-After` is obeyed. | `internal/fhir/client.go:149-212` |
| A server never stops paging. | Paging stops after one million pages. | `internal/fhir/client.go:271-273` |
| A server sends a huge reply to use all memory. | Each reply is capped at 256 MiB (`DefaultMaxResponse`). A larger one fails the request. | `internal/fhir/client.go:81-82,184-191` |
| A huge NDJSON file uses all memory. | Export, import, copy and the NDJSON reader stream one line at a time. A test checks reader memory stays flat. | `internal/ndjson/reader.go` |

### Elevation of privilege

| Threat | Current control | Where |
|---|---|---|
| A path in a tenant setting escapes its folder. | The tenant package refuses `..`, absolute paths, drive letters and links that leave the folder. Export, import, protect, audit logs and key files use it when `FHIRCTL_TENANT` is set. | `internal/tenant/tenant.go`, `cmd/fhirctl/scope.go:60-96` |
| An agent writes without approval. | The policy package refuses writes without an approval. Not used by any command yet. | `internal/policy/policy.go` |

## Residual risks

These are open today. Each one is a real gap, not a theory.

1. **Plain `http://` URLs are accepted when there is no login.** The login refusal (`cmd/fhirctl/server_cmds.go:126-128`) only applies when a login is set. With no login, the data travels unencrypted. `FHIRCTL_ALLOW_HTTP=1` also turns the refusal off. A host name that points to this machine but is not `localhost` or a loopback address is treated as remote.
2. **Deleting the newest audit records is not detected.** Verification cannot tell that records were cut from the end, or that a whole log was replaced by another valid log signed with the same key. `audit verify` prints the last hash; keep it somewhere else.
3. **The audit log does not say who ran the command.** The actor is always `cli` (`internal/transfer/transfer.go:86,218,486`). Audit logging is off unless both flags are given.
4. **The audit key can still be a plain file.** `audit keygen NAME` writes the private key as hex in `NAME.key` with mode 0600 (`cmd/fhirctl/main.go:166`). Anyone who can read it as you can sign records. Use `audit keygen --keystore NAME` to avoid this. A keystore entry is still open to programs running as you.
5. **Free-text scrubbing is not HIPAA Safe Harbor.** It misses nicknames, misspellings, relatives not on the Patient record, a name that is also a common word ("Hope said"), and identifiers in attachments other than plain text. See [features/scrub.md](../features/scrub.md). Structured masking in `protect` does not shift dates other than `birthDate`, and `--keep-structured` turns it off.
6. **Labels only protect what someone labelled.** A sensitive record with no label is released.
7. **Files at rest are not encrypted.** Exports, errors files and flatten CSV files hold full patient data in plain form. The encrypted temp store (`internal/securetmp`) exists but no command uses it yet. `seed --to` writes synthetic data to a plain temp folder.
8. **File modes have limits.** On Windows, 0600 and 0700 do nothing. An existing file or folder keeps its old mode when fhirctl writes into it. `mask` writes to standard output, so your shell sets the file mode.
9. **Server error text is shown and saved.** The server's error message is printed and written to `Type.errors.ndjson`. Some servers repeat field values, including patient data, in these messages.
10. **Diff memory grows with data size.** It keeps one hash per resource of the first folder. About 1 GB for 10 million resources (an estimate, not measured).
11. **The symlink race in tenant paths is now reachable.** Commands use the tenant check when `FHIRCTL_TENANT` is set. The check looks at the disk at one moment (`internal/tenant/tenant.go:10-11`). A program that swaps a folder for a link between the check and the open can escape the tenant folder. This needs write access inside the tenant folder.
12. **Not every command uses the tenant.** `diff`, `validate`, `audit verify`, `flatten` and `seed` read and write paths as given.
13. **Anything running as you can read everything fhirctl can.** Environment variables, key files, keystore entries and export files are all open to your own account and to an administrator.
14. **The response cap is fixed.** One reply can still use up to 256 MiB of memory, and there is no command-line setting to lower it.
15. **Releases are not published yet.** Signing with cosign and an SBOM are configured in `.goreleaser.yaml` and `.github/workflows/release.yml`, but no release exists, so there is nothing to verify. `fhirctl version` prints `0.0.0-dev` for a source build.
16. **No FIPS 140 build.** See [features/network.md](../features/network.md).
17. **No outside security test yet.**

## Fixed on 28 Nov 2026

- Page links to another host are refused, so the token is not sent there (`internal/fhir/client.go:316-318`, `TestSearchRefusesNextLinkToOtherHost`).
- A login over `http://` to a remote host is refused (`TestBinaryRefusesLoginOverPlainHTTP`).
- A very large reply is capped at 256 MiB (`TestResponseSizeLimit`).
- Google and Azure logins use fhirctl's proxy, CA and mutual TLS settings.
- `protect` masks structured identifier fields by default (`TestBinaryProtectMasksStructuredFields`).
- The audit key can live in the OS keystore (`audit keygen --keystore NAME`).

## How to report a problem

See [SECURITY.md](../../SECURITY.md).
