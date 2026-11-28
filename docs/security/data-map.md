# Data map

This page says what data fhirctl reads, writes, keeps and sends, for each command. It describes the tool only. It says nothing about any organisation that uses or builds it.

Checked against the code on 28 Nov 2026. If a statement here and the code disagree, the code is right and this page is a bug.

## The short version

- fhirctl runs on your machine. It has no server of its own, no account and no telemetry. There is no code in it that calls a fhirctl or vendor address.
- It sends data only to the FHIR servers and login servers that your settings point to. It follows the "next page" links that a FHIR server returns only when they have the same scheme and host as the server you named.
- Files it writes hold patient data in plain form. It does not encrypt them. Use disk encryption for data at rest.
- On Linux and macOS, files it creates are readable only by you (0600) and folders it creates only by you (0700). On Windows these modes have no effect.
- With `FHIRCTL_TENANT` set, relative paths for export, import, protect, audit logs and key files are placed inside that tenant's folder under `FHIRCTL_HOME` (default `~/.fhirctl`).

## Diagram

```mermaid
flowchart LR
  env["Environment variables<br/>(tokens, client secrets, cloud keys)"] --> cli
  keyfile["Audit key<br/>name.key (plain hex) or OS keystore"] --> cli
  cli["fhirctl<br/>(your machine)"]
  cli <-->|"HTTPS: search, PUT"| src["Source FHIR server<br/>(--from)"]
  cli <-->|"HTTPS: PUT"| dst["Target FHIR server<br/>(--to)"]
  cli <-->|"token requests"| idp["Login servers you configure<br/>(OAuth token URL, Google, Microsoft Entra,<br/>cloud metadata endpoints)"]
  cli --> files["Local folder<br/>Type.ndjson, Type.errors.ndjson,<br/>.fhirctl-checkpoint.json"]
  cli --> alog["Audit log<br/>(only with --audit-log)"]
  files --> prot["protect output folder<br/>+ protect-report.json"]
  files --> csv["flatten output<br/>Type.csv"]
```

## Per command

| Command | Reads | Writes on disk | Sends over the network |
|---|---|---|---|
| `export` | Login settings from the environment. With `--since last`, the state file. | One `Type.ndjson` per type in `--out`, full resources (0600). `.fhirctl-export-state.json` (server times per type, no patient data). `run-summary.json` (no patient data). Optional audit log. | Search requests to `--from`, and to `next` page links on the same scheme and host. Token requests to the login server. |
| `import` | Every `*.ndjson` in the folder. The checkpoint file. | `.fhirctl-checkpoint.json` (line numbers only, no patient data). `Type.errors.ndjson` (0600) with each refused resource in full and the server's reason. `import-summary.json` (no patient data). Optional audit log. | `PUT` of each resource to `--to`. Token requests. |
| `copy` | Login settings for both sides. | Nothing except the optional audit log. Resources pass through memory only. No run summary. | Searches to `--from` (and its same-host `next` links), `PUT` to `--to`, token requests for both. |
| `diff` | Two export folders. | Nothing. | Nothing. |
| `validate` | One export folder. | Nothing. | Nothing. |
| `protect` | `Patient.ndjson` first, then every `*.ndjson` in the input folder. | A copy of each file in the output folder (0600, folder 0700), `protect-report.json` with counts only, and `run-summary.json`. | Nothing. |
| `flatten` | Every `*.ndjson` in the input folder. | One `Type.csv` per supported type (0600, folder 0700). Full patient data unless the input was protected. | Nothing. |
| `seed` | Nothing. | Synthetic `Type.ndjson` files in `--out` (0600). With `--to`, a temporary folder in the system temp folder, deleted at the end. | With `--to`, `PUT` of the synthetic records to that server. |
| `verify-summary DIR PUB` | The summary, the files it lists and the public key. | Nothing. | Nothing. |
| `mask` | Standard input. | Nothing itself. It writes to standard output, so the file mode is set by your shell, often 0644. | Nothing. |
| `audit keygen NAME` | Nothing. | `NAME.key`, the private signing key in plain hex (0600), and `NAME.pub` (0644). | Nothing. |
| `audit keygen --keystore NAME` | Nothing. | The private key in the OS keystore (or in `keystore.enc` with `FHIRCTL_KEYSTORE=file`), and `NAME.pub` on disk. | Nothing. |
| `audit verify LOG PUB` | The log and the public key. | Nothing. | Nothing. |
| `version` | Nothing. | Nothing. | Nothing. |

## What each file holds

| File | Holds patient data? | Notes |
|---|---|---|
| `Type.ndjson` (export) | Yes, full resources. | Not encrypted. |
| `Type.errors.ndjson` (import) | Yes. Each line holds the refused resource and the server's message. | The server's message can also repeat patient values. |
| `.fhirctl-checkpoint.json` | No. Line numbers per file only. | |
| Audit log | No patient data. Each record holds the time, the action, the server URLs and counts. | The actor is always written as `cli`. It does not record which person ran the command. |
| `protect` output | Yes, reduced. Labelled records are left out, free text is scrubbed, and by default `name`, `telecom`, `address`, `birthDate`, `identifier`, `photo`, `contact` and narrative text are replaced with `***`. | With `--keep-structured` those fields are copied unchanged. Other dates and free-text misses remain. Not HIPAA Safe Harbor. |
| `Type.csv` (flatten) | Yes, unless the input was protected. | Patient.csv holds family and given names, birth date and postal code. |
| `run-summary.json`, `import-summary.json` | No. Version, times, server URLs without user names or query strings, counts, file sizes and hashes. | Signed only with `--audit-key`. |
| `.fhirctl-export-state.json` | No. Server times per server and type. | |
| `keystore.enc` | No, but it holds secrets. | Encrypted with `FHIRCTL_KEYSTORE_PASSPHRASE`. |
| `protect-report.json` | No. Counts and a notice only. | A test checks it holds no planted name or phone number. |
| `NAME.key` | No, but it is a secret. | Anyone with this file can sign audit records. |

Two limits on the file modes above. A file that already exists keeps its old mode when fhirctl overwrites it. A folder that already exists also keeps its old mode.

## What leaves the machine

Only these connections are made:

1. The FHIR server named by `--from` or `--to`.
2. The `next` page links in that server's search replies, but only when the link has the same scheme and host (with port) as the server you named. A link to any other host stops the search with an error, and the login header is not sent there (`internal/fhir/client.go:316-318`).
3. Login servers, depending on `FHIRCTL_FROM_AUTH` or `FHIRCTL_TO_AUTH`:
   - `oauth`: the URL in `FHIRCTL_FROM_TOKEN_URL` or `FHIRCTL_TO_TOKEN_URL`.
   - `gcp`: the `token_uri` written in your service-account key file.
   - `gcp-metadata`: `http://metadata.google.internal`.
   - `azure`: `https://login.microsoftonline.com`, or `AZURE_AUTHORITY_HOST` if set.
   - `azure-mi`: the Azure metadata address `169.254.169.254`, or `IDENTITY_ENDPOINT` if set.
   - `aws`: no login server. Requests are signed locally with your AWS keys.
4. A proxy, if you set one.

Requests to the FHIR server and to every login server (`oauth`, `gcp`, `gcp-metadata`, `azure`, `azure-mi`) use the same network settings (`FHIRCTL_PROXY`, `FHIRCTL_CA_FILE`, mutual TLS, `FHIRCTL_MIN_TLS`) (`cmd/fhirctl/server_cmds.go:60-70,92-122`).

A plain `http://` server URL is still accepted when there is no login, and the data then travels unencrypted. With any login, an `http://` URL to a host that is not this machine is refused unless `FHIRCTL_ALLOW_HTTP=1` is set (`cmd/fhirctl/server_cmds.go:126-128`).

No usage data, crash reports or update checks are sent. There is no code for any of them.

## What fhirctl keeps between runs

Only what you see on disk: the export files, the errors files, the checkpoint file, the export state file, run summaries, audit logs and keys, and keystore entries you made with `audit keygen --keystore`. It keeps no cache, no token store and no history of its own. Tokens live in memory for one run.

## Not used by any command yet

The source tree has an encrypted temp store (`internal/securetmp`). It is built and tested, but no command uses it today. The keystore and tenant packages are now used by the commands, as described above.
