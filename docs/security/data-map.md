# Data map

This page says what data fhirctl reads, writes, keeps and sends, for each command. It describes the tool only. It says nothing about any organisation that uses or builds it.

Checked against the code on 28 Nov 2026. If a statement here and the code disagree, the code is right and this page is a bug.

## The short version

- fhirctl runs on your machine. It has no server of its own, no account and no telemetry. There is no code in it that calls a fhirctl or vendor address.
- It sends data only to the FHIR servers and login servers that your settings point to. One exception is described below: it follows the "next page" links that a FHIR server returns, wherever they point.
- Files it writes hold patient data in plain form. It does not encrypt them. Use disk encryption for data at rest.
- On Linux and macOS, files it creates are readable only by you (0600) and folders it creates only by you (0700). On Windows these modes have no effect.

## Diagram

```mermaid
flowchart LR
  env["Environment variables<br/>(tokens, client secrets, cloud keys)"] --> cli
  keyfile["Audit key file<br/>name.key (plain hex)"] --> cli
  cli["fhirctl<br/>(your machine)"]
  cli <-->|"HTTPS: search, PUT"| src["Source FHIR server<br/>(--from)"]
  cli <-->|"HTTPS: PUT"| dst["Target FHIR server<br/>(--to)"]
  cli <-->|"token requests"| idp["Login servers you configure<br/>(OAuth token URL, Google, Microsoft Entra,<br/>cloud metadata endpoints)"]
  cli --> files["Local folder<br/>Type.ndjson, Type.errors.ndjson,<br/>.fhirctl-checkpoint.json"]
  cli --> alog["Audit log<br/>(only with --audit-log)"]
  files --> prot["protect output folder<br/>+ protect-report.json"]
```

## Per command

| Command | Reads | Writes on disk | Sends over the network |
|---|---|---|---|
| `export` | Login settings from the environment. | One `Type.ndjson` per type in `--out`, full resources (0600). Optional audit log. | Search requests to `--from`, and to every `next` page link the server returns. Token requests to the login server. |
| `import` | Every `*.ndjson` in the folder. The checkpoint file. | `.fhirctl-checkpoint.json` (line numbers only, no patient data). `Type.errors.ndjson` (0600) with each refused resource in full and the server's reason. Optional audit log. | `PUT` of each resource to `--to`. Token requests. |
| `copy` | Login settings for both sides. | Nothing except the optional audit log. Resources pass through memory only. | Searches to `--from` (and its `next` links), `PUT` to `--to`, token requests for both. |
| `diff` | Two export folders. | Nothing. | Nothing. |
| `validate` | One export folder. | Nothing. | Nothing. |
| `protect` | `Patient.ndjson` first, then every `*.ndjson` in the input folder. | A copy of each file in the output folder (0600, folder 0700), and `protect-report.json` with counts only. | Nothing. |
| `mask` | Standard input. | Nothing itself. It writes to standard output, so the file mode is set by your shell, often 0644. | Nothing. |
| `audit keygen NAME` | Nothing. | `NAME.key`, the private signing key in plain hex (0600), and `NAME.pub` (0644). | Nothing. |
| `audit verify LOG PUB` | The log and the public key. | Nothing. | Nothing. |
| `version` | Nothing. | Nothing. | Nothing. |

## What each file holds

| File | Holds patient data? | Notes |
|---|---|---|
| `Type.ndjson` (export) | Yes, full resources. | Not encrypted. |
| `Type.errors.ndjson` (import) | Yes. Each line holds the refused resource and the server's message. | The server's message can also repeat patient values. |
| `.fhirctl-checkpoint.json` | No. Line numbers per file only. | |
| Audit log | No patient data. Each record holds the time, the action, the server URLs and counts. | The actor is always written as `cli`. It does not record which person ran the command. |
| `protect` output | Yes. Labelled records are left out and free text is scrubbed, but structured fields such as `Patient.name`, `telecom`, `address` and `birthDate` are copied unchanged. | Run `mask` as well if those fields must go. |
| `protect-report.json` | No. Counts and a notice only. | A test checks it holds no planted name or phone number. |
| `NAME.key` | No, but it is a secret. | Anyone with this file can sign audit records. |

Two limits on the file modes above. A file that already exists keeps its old mode when fhirctl overwrites it. A folder that already exists also keeps its old mode.

## What leaves the machine

Only these connections are made:

1. The FHIR server named by `--from` or `--to`.
2. The `next` page links in that server's search replies. fhirctl follows them as given and sends the same login header with them. It does not check that the link points to the same server. See the [threat model](threat-model.md).
3. Login servers, depending on `FHIRCTL_FROM_AUTH` or `FHIRCTL_TO_AUTH`:
   - `oauth`: the URL in `FHIRCTL_FROM_TOKEN_URL` or `FHIRCTL_TO_TOKEN_URL`.
   - `gcp`: the `token_uri` written in your service-account key file.
   - `gcp-metadata`: `http://metadata.google.internal`.
   - `azure`: `https://login.microsoftonline.com`, or `AZURE_AUTHORITY_HOST` if set.
   - `azure-mi`: the Azure metadata address `169.254.169.254`, or `IDENTITY_ENDPOINT` if set.
   - `aws`: no login server. Requests are signed locally with your AWS keys.
4. A proxy, if you set one.

Requests to the FHIR server and to an `oauth` token URL use fhirctl's network settings (`FHIRCTL_PROXY`, `FHIRCTL_CA_FILE`, mutual TLS, `FHIRCTL_MIN_TLS`). The Google and Azure login requests do not use those settings yet. They use Go's default client, which honours the standard `HTTPS_PROXY` and `NO_PROXY` variables and the system's trusted certificates only.

No usage data, crash reports or update checks are sent. There is no code for any of them.

## What fhirctl keeps between runs

Only what you see on disk: the export files, the errors files, the checkpoint file, audit logs and keys. It keeps no cache, no token store and no history of its own. Tokens live in memory for one run.

## Not used by any command yet

The source tree has packages for an OS keychain (`internal/keystore`), per-tenant folders (`internal/tenant`) and an encrypted temp store (`internal/securetmp`). They are built and tested, but no command uses them today. They do not change anything on this page.
