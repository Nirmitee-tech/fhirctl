# fhirctl feature guide

This guide covers every feature that works today (milestones M1 and M2). Planned features are in [ROADMAP.md](ROADMAP.md). If a feature is not in this guide, it does not exist yet.

Do not use fhirctl on real patient data before release 1.0. Release 1.0 comes after an outside security test.

## Contents

1. [Install](#install)
2. [Connect to a server](#connect-to-a-server)
3. [Export](#export)
4. [Import](#import)
5. [Copy](#copy)
6. [Diff](#diff)
7. [Validate](#validate)
8. [Protect](#protect)
9. [Flatten](#flatten)
10. [Mask](#mask)
11. [Seed](#seed)
12. [Audit log](#audit-log)
13. [Audit keys in the OS keystore](#audit-keys-in-the-os-keystore)
14. [Tenants](#tenants)
15. [Run summary](#run-summary)
16. [Exit codes](#exit-codes)
17. [Limits you must know](#limits-you-must-know)

## Install

To build from source, you need Go 1.26 or later.

```
git clone https://github.com/Nirmitee-tech/fhirctl && cd fhirctl
make build          # writes bin/fhirctl, a single file with no dependencies
```

You can copy the file to any Linux, macOS or Windows machine, including one with no internet access.

## Connect to a server

Every command that talks to a server takes the server's base URL, for example `--from https://fhir.example.org/fhir`. A command reads login details from environment variables only. A secret given on the command line shows up in shell history and in process lists, and the environment keeps it out of both.

| Login type | Variables (use `FROM_` for the source and `TO_` for the target) |
|---|---|
| No login | none |
| Bearer token | `FHIRCTL_FROM_TOKEN` |
| OAuth client credentials | `FHIRCTL_FROM_CLIENT_ID`, `FHIRCTL_FROM_CLIENT_SECRET`, `FHIRCTL_FROM_TOKEN_URL`, optional `FHIRCTL_FROM_SCOPE` |

For cloud services, choose the login with `FHIRCTL_FROM_AUTH` or `FHIRCTL_TO_AUTH`:

| Value | Service | What it reads | Details |
|---|---|---|---|
| `aws` | AWS HealthLake | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`, `AWS_REGION`, or a profile in `~/.aws/credentials` | [features/aws.md](features/aws.md) |
| `gcp` | Google Cloud Healthcare API | `GOOGLE_APPLICATION_CREDENTIALS` (service-account key file) | [features/gcp.md](features/gcp.md) |
| `gcp-metadata` | Google Cloud, from inside GCP | the metadata server | [features/gcp.md](features/gcp.md) |
| `azure` | Azure Health Data Services | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | [features/azure.md](features/azure.md) |
| `azure-mi` | Azure, from inside Azure | managed identity | [features/azure.md](features/azure.md) |

On DigitalOcean or on-premise, run a self-hosted FHIR server such as HAPI or Medplum, and use `token` or `oauth`.

None of the cloud logins has been tested against a live cloud account yet. The tests check each request against the documented format and, for AWS, against the official signature test cases.

With any login, a server URL that starts with `http://` and is not on this machine (`localhost`, `127.0.0.1` or `::1`) is refused, because the login would travel unencrypted. Set `FHIRCTL_ALLOW_HTTP=1` to allow it in a test lab. With no login, `http://` is allowed, and the data travels unencrypted.

Network settings apply to every command that talks to a server, including all cloud login requests: `FHIRCTL_PROXY`, `FHIRCTL_CA_FILE`, `FHIRCTL_CA_REPLACE=1`, `FHIRCTL_CLIENT_CERT` and `FHIRCTL_CLIENT_KEY` for mutual TLS, and `FHIRCTL_MIN_TLS=1.3`. `FHIRCTL_INSECURE=1` turns off certificate checks for test labs only. It prints a warning, and an admin can block it with `FHIRCTL_FORBID_INSECURE=1`. See [features/network.md](features/network.md).

The client takes these actions without help from you:

- It follows the server's page links until the search ends. A page link with a different scheme or host than the server you named stops the run with an error, so your login is never sent to another host. The error hides the link's query string.
- It refuses any single reply larger than 256 MiB. Use a smaller page size if a server sends very large pages.
- If the server answers 429 (too many requests) or a 5xx error, the client tries again up to 5 times. It waits longer each time, and it waits exactly as long as the server's `Retry-After` header asks.
- If the server answers 401, the client gets a new token once and tries again. A second 401 stops the run with the server's message.
- If the server answers any other 4xx error, the client does not try again. The error shows the text from the server's OperationOutcome, so you see the reason.

## Export

The export command saves resources from a server into one NDJSON file per type. NDJSON means one resource per line.

```
fhirctl export --from https://src/fhir --types Patient,Observation --out ./data
```

Output:

```
Patient                9
Observation            9
Exported to ./data in 412ms.
```

- The command creates `./data/Patient.ndjson` and `./data/Observation.ndjson`. Only you can read the files (permission 0600).
- Each resource is written as one compact line, even when the server sends indented JSON.
- The export uses a type search with `_count=200`. It does not use the bulk `$export` operation yet. Bulk export comes in M4.
- The export leaves out search results that are only included (`search.mode = include`).

### Incremental export

Add `--since` to save only the records that changed after a time.

```
fhirctl export --from https://src/fhir --types Patient,Observation --out ./data --since 2026-11-01T08:00:00Z
fhirctl export --from https://src/fhir --types Patient,Observation --out ./data --since last
```

- `--since` takes an RFC 3339 time with a zone, a date such as `2026-11-01`, or `last`. The command adds `_lastUpdated=ge<time>` to each search.
- Every export writes `.fhirctl-export-state.json` in the `--out` folder. It holds, for each server and type, the server's time when that type's export started, minus 5 minutes. `--since last` starts from there.
- The time comes from the server (the Bundle's `meta.lastUpdated`, or the `Date` header), never from the local clock alone.
- A type is recorded only after its file was fully written.
- The 5-minute overlap means a few records can arrive twice. That is harmless, because import writes by id.
- Each run's files hold only that run's records. Deleted records are not reported.

Details: [features/incremental.md](features/incremental.md).

## Import

The import command loads every `*.ndjson` file in a folder into a server.

```
fhirctl import --to https://dst/fhir --workers 8 ./data
```

Output:

```
Written 18, skipped 0 (done earlier), rejected 0, bad lines 0, in 1.2s.
```

- **The write method makes a re-run safe.** Each resource is written with `PUT [type]/[id]`. Writing the same resource twice gives the same result, so the command never creates duplicates.
- **Parallel writers.** `--workers` sets how many writes run at the same time. The default is 8.
- **Resume.** The command records progress in `./data/.fhirctl-checkpoint.json`. If a run stops, for example with Ctrl-C, a network loss or a server outage, run the same command again. It skips every line that finished. Lines that were in flight at the moment of the stop can be sent once more, at most one per worker. Because of the PUT write method, this does no harm.
- **Rejected records do not stop the run.** Some lines cannot be written: the server rejects them (any 4xx), they are not valid JSON, or they have no id. For each such line, the command writes the line and the reason to `<type>.errors.ndjson`, and then continues. A server outage (5xx after all retries) stops the run. You can resume it later.
- To keep progress in a different file, give `--checkpoint path`.
- **Load order.** Import loads referenced types first: Organization, Location, Practitioner, PractitionerRole, Patient, RelatedPerson, Group, Device, Medication, Coverage, Encounter and EpisodeOfCare, then the rest, with Provenance and AuditEvent last. Servers that check references on write then accept the later files. Records inside one file are written in parallel. A record that points to another record in the same file can still be refused.
- **Rejected records.** If any record is rejected, the command ends with exit code 1. After you fix the cause, run `fhirctl import --retry-rejected --to URL DIR` to send only the refused lines again.

## Copy

The copy command moves resources from one server to another.

```
fhirctl copy --from https://src/fhir --to https://dst/fhir --types Patient,Observation
```

- The command streams each resource from the source search straight to the target. It writes no patient data to disk.
- Types load in dependency order, Patient before Observation for example, and each type finishes before the next one starts.
- The command lists up to 10 rejected records with the server's reason, and then exits with code 1.
- A stopped copy starts again from the beginning. The PUT write method makes the repeat safe. To resume a large move, run export and then import.

## Diff

The diff command compares two export folders.

```
fhirctl diff ./before ./after
```

Output:

```
Same: 17
Missing from B: 1
  Patient/p4
Extra in B: 0
Changed: 0
```

- The command matches resources by type and id.
- For two resources with the same JSON, the result is "same". Key order does not matter, and neither do `meta.lastUpdated` and `meta.versionId`, because servers set those fields on every write.
- The command lists up to 20 items per group and gives a count for the rest.
- For any difference, the exit code is 1. Scripts and CI can use this code.

## Validate

The validate command runs a structural check on every resource in a folder.

```
fhirctl validate ./data
```

What it checks:

- The resourceType is present and starts with a capital letter.
- The id is present, is a string, and has 1 to 64 characters from A-Z, a-z, 0-9, `-` and `.`.
- The required top-level fields are present for 16 common types, for example `status` and `code` on Observation.
- Every `reference` is in the form `Type/id`, `#local`, `urn:uuid:`, `urn:oid:` or a URL.
- `birthDate` is a valid FHIR date.

What it does not check: US Core and other profiles, code systems and value sets, nested cardinality, and FHIR invariants. A resource that passes this check can still be rejected by a server. Profile validation comes in M4.

## Protect

The protect command makes a safer copy of an export folder before you share it.

```
fhirctl protect ./export ./shareable --allow-labels PSY
```

1. **Labels.** A resource that carries a sensitivity label, such as R, V, 42CFRPart2, HIV or PSY, is withheld unless `--allow-labels` lists that label. Unknown or malformed labels are also withheld. See [features/labels.md](features/labels.md).
2. **Free text.** In notes, narrative and comments, the command removes each patient's own names, phone numbers, emails, addresses and IDs, which it learns from `Patient.ndjson`. It also removes common patterns: phone numbers, emails, SSNs, MRN labels, dates, URLs and IP addresses. Dates become `[DATE]`, or with `--dates shift --shift-days N` they move by N days. See [features/scrub.md](features/scrub.md).
3. **Structured fields.** By default the command replaces `name`, `telecom`, `address`, `birthDate`, `identifier`, `photo`, `contact` and the narrative `text` with `***` at any depth, as `mask` does. Add `--keep-structured` to keep them unchanged.
4. **Report.** The command writes `protect-report.json` with counts only, and no patient data.

Known misses: nicknames, misspellings and relatives that are not on the Patient resource, a stop-word name that stands alone (for example "Hope said"), and dates other than `birthDate` in structured fields. This is not HIPAA Safe Harbor de-identification. A person must review the output before it is shared.

## Flatten

The flatten command turns NDJSON files into one CSV file per type, with fixed columns, for spreadsheets and analytics tools.

```
fhirctl flatten ./data ./csv --format csv
```

**The CSV files hold patient data unless you ran `protect` on the input first.** Keep them as safe as the NDJSON.

| File | Columns |
|---|---|
| Patient.csv | id, gender, birthDate, family, given, postalCode |
| Observation.csv | id, status, patient, encounter, effective, code_system, code, code_display, value, unit, components |
| Condition.csv | id, patient, clinicalStatus, code_system, code, code_display, onset |
| Encounter.csv | id, status, class, patient, start, end |
| MedicationRequest.csv | id, status, intent, patient, rxnorm, display, authoredOn |

- The columns are stable. New ones may be added at the end only.
- Other types are skipped and listed in the output. Missing fields give empty cells.
- Commas, quotes and line breaks are quoted by the standard CSV rules.
- One record is handled at a time, so memory stays flat.

Details, including where each column comes from: [features/flatten.md](features/flatten.md).

## Mask

The mask command removes direct identifiers from resources.

```
fhirctl mask < data/Patient.ndjson > masked.ndjson
```

The command replaces these fields with `***` at any depth: `name`, `telecom`, `address`, `birthDate`, `identifier`, `photo` and `contact`. It also replaces the narrative `text` of a resource. It keeps the `text` label inside a code, because that label holds a code name, not identity data.

Masking is not de-identification. It does not catch a name typed into a free-text note, and it does not shift dates. Do not use masked output as de-identified data under HIPAA. Safe Harbor de-identification comes in M4.

## Seed

The seed command makes synthetic FHIR R4 test data. The data is synthetic and is not clinically realistic.

```
fhirctl seed --out ./synthetic --patients 100 --seed 1
fhirctl seed --to http://localhost:8080/fhir --patients 20
```

It makes Patients with obviously fake names, phone numbers in the fictional 555-01xx range and `example.com` emails, plus Encounters, Observations (heart rate, blood pressure with components, and labs, coded in LOINC), Conditions (SNOMED CT), MedicationRequests (RxNorm) and AllergyIntolerances. References are valid. Some records carry the PSY sensitivity label. The same `--seed` gives byte-identical files. `--to` loads the data into a server through a temporary folder and then deletes it. `--notes` adds notes that contain each patient's own name and phone number, for testing protect. See [features/seed.md](features/seed.md).

## Audit log

The audit log is a signed record of what each run did.

```
fhirctl audit keygen team                       # team.key (secret) and team.pub
fhirctl import --to https://dst/fhir ./data --audit-log run-2026-11-28.log --audit-key team.key
fhirctl audit verify run-2026-11-28.log team.pub
```

- Each record holds the time, the actor, the action and the counts. Each record also links to the hash of the record before it, and the key signs it.
- These changes make verification fail: an edited, removed, reordered or inserted record, and a record signed with another key.
- Verification cannot detect records deleted from the end of the file. The `verify` command prints the last hash. Store that hash somewhere else, for example in a ticket, to close this gap.
- Each run needs a new log file. The tool refuses to append to an old log.

## Audit keys in the OS keystore

The private key that signs audit logs can live in the operating system's password store instead of a file.

```
fhirctl audit keygen --keystore team             # private key in the keystore, team.pub on disk
fhirctl export --from https://src/fhir --types Patient --out ./data \
  --audit-log run.log --audit-key keystore:team
fhirctl audit verify run.log team.pub
```

- fhirctl picks the store by operating system: the login keychain on macOS, GNOME Keyring or KWallet on Linux, and a file encrypted by Windows for your user on Windows. See [keystore](features/keystore.md) for the details.
- On a server with no keyring, set `FHIRCTL_KEYSTORE=file` and `FHIRCTL_KEYSTORE_PASSPHRASE`. The key then goes into one encrypted file, `keystore.enc`, in `FHIRCTL_HOME` (default `~/.fhirctl`), or in the tenant's `keys` folder when a tenant is set.
- Only `team.pub` is written to disk. No `.key` file is made.
- `keygen --keystore` refuses to replace a key that already has that name, so an old log stays verifiable with its old public key.
- Under a tenant, the name is stored as `<tenant>.<name>`, so two tenants on one machine never share a key, even with the same name.
- Anyone who can log in as you can use the key. The keystore protects it from other users and from a stolen disk, not from programs you run.

## Tenants

When fhirctl works for more than one organisation on the same machine, set a tenant so each organisation's files stay in its own folder.

```
export FHIRCTL_TENANT=acme                       # lowercase letters, digits and dashes
export FHIRCTL_HOME=/srv/fhirctl                 # optional, default ~/.fhirctl
fhirctl export --from https://src/fhir --types Patient --out run1
# writes /srv/fhirctl/tenants/acme/data/run1/Patient.ndjson
```

- With a tenant set, relative paths are placed inside the tenant folder:
  - in `data`: export `--out`, the import folder and its `--checkpoint`, and the protect input and output folders;
  - in `audit`: `--audit-log`;
  - in `keys`: files made by `audit keygen`, and a key file given to `--audit-key`.
- A path that leaves the tenant folder is refused before anything is read or written. That includes `..`, an absolute path outside the folder, and a link that points outside it. The error names the tenant folder to use instead.
- The tenant folder is made on first use, with permission 0700.
- With no tenant set, every path works exactly as before.
- The tenant is chosen with environment variables, not a flag, so every command gets it without each command needing a new flag. A wrapper script or CI job can set it once for a whole session, and a command added later cannot forget to accept it.
- `diff` and `validate` only read, and do not use the tenant. `audit verify` also reads paths as given.
- See [tenant isolation](features/tenants.md) for what the check catches and what it does not.

## Run summary

Export and protect write `run-summary.json` into their output folder. Import writes `import-summary.json` into its input folder. Copy writes none, because it writes nothing to disk.

```
fhirctl export --from https://src/fhir --types Patient --out ./export --audit-log export.log --audit-key team.key
fhirctl verify-summary ./export team.pub
```

- The file holds the tool version, start and end times in UTC, the server URLs without user names, passwords or query strings, counts, and the size and SHA-256 of each file in the folder. It holds no patient data.
- With `--audit-key`, the summary is signed with the audit key. Protect takes `--audit-key` for this.
- `verify-summary` exits 0 when the signature is valid and every file matches. It exits 1 and names each file that changed, is missing, or is extra.
- It does not prove that a server stored the data, that the data is correct, or when the run happened. See [features/run-summary.md](features/run-summary.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The run failed, or diff or validate found problems |
| 2 | Wrong usage |

## Limits you must know

- The AWS, GCP and Azure logins have not been run against live cloud accounts yet.
- Epic and Cerner backend login (SMART Backend Services, with a signed JWT) comes in M4.
- The agent gateway (MCP mode) is a preview, never for PHI. It runs outside `--dev` on Linux and macOS (`gateway serve --socket` with `gateway bridge`, or `serve --stdio` under a sudo rule), after its host checks, the signed policy and the data attestation pass, with `inboxd` running. On 29 Nov 2026 it was installed and run end to end with real separate OS users on two clean Linux systems in CI (Ubuntu 26.04 and AlmaLinux 9), over the socket and through the sudo launcher. It has not yet run on a real macOS install with separate users, with any MCP client program, or against a real cloud FHIR server. See docs/features/gateway-serve.md and docs/TESTING.md.
- Plain `http://` is allowed when there is no login. Use `https://`.
- The audit log does not record which person ran a command. The actor is always `cli`.
- Signed releases are configured but none has been published. Build from source.
- Diff keeps one hash per resource of folder A in memory. 10 million resources need about 1 GB. This figure is an estimate and has not been measured.
