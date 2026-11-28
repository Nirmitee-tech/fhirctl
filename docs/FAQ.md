# fhirctl FAQ

Answers are true of the code as of 28 November 2026. Where a feature is planned, the answer says so. If a feature is not in the [feature guide](FEATURES.md), it does not exist yet.

## 1. What is fhirctl?

A free command line tool that saves, loads, copies and compares FHIR health data. It also checks files for structural problems and makes safer copies for sharing. It is one program with no dependencies outside itself.

## 2. Can I use it on real patient data?

Not yet. Please do not use it on real patient data before release 1.0. Release 1.0 comes after an outside security test.

## 3. Which servers does it work with?

Standard FHIR R4 servers with no login, a bearer token or OAuth client credentials. It also has logins for AWS HealthLake, Google Cloud Healthcare API and Azure Health Data Services.

It is tested against HAPI FHIR in automated runs. It has not been tested against other servers, such as Medplum, or against live cloud accounts. The cloud logins are checked against each vendor's documented request format, and the AWS signing against AWS's published test cases.

## 4. Does it work with Epic, Cerner or athena?

Not yet. Logins for Epic and Cerner backend apps, and athena sandboxes, are planned for milestone M4 (see the [roadmap](ROADMAP.md)).

## 5. Does it send my data anywhere?

It has no telemetry and never calls home. It runs on your machine or in your cloud and talks to the FHIR servers and login servers your settings name.

Two details matter for a network review:

- It follows the "next page" links a FHIR server returns only when they have the same scheme and host as the server you named. A link to another host stops the run with an error, and the login is not sent there.
- All login requests, including Google and Azure, use the same network settings as the FHIR requests: `FHIRCTL_PROXY`, `FHIRCTL_CA_FILE` and mutual TLS.
- With a login, it refuses an `http://` server that is not on this machine, unless you set `FHIRCTL_ALLOW_HTTP=1`. With no login, `http://` is still allowed, and the data then travels unencrypted.

The full list is in the [data map](security/data-map.md).

## 6. Is the output de-identified?

No. The `protect` command withholds records with sensitivity labels, removes identifiers it can find in free text, and by default blanks structured identifier fields such as the patient's name, phone, address and birth date. `--keep-structured` leaves those fields unchanged. The `mask` command blanks the same fields without the other steps. Neither one meets HIPAA Safe Harbor. A person must review the output before it is shared. Safe Harbor de-identification is planned for M4.

## 7. What does `protect` miss?

- Nicknames and misspellings.
- Relatives and other people who are not on the Patient record.
- A name that is also a common word when it stands alone, such as "Hope said".
- Identifiers in attachments other than plain text, such as PDFs and images.
- Structured identifier fields, if you pass `--keep-structured`.
- Dates other than the birth date in structured fields.
- Any sensitive record without a sensitivity label. Such a record is released.

The full lists are in [features/scrub.md](features/scrub.md) and [features/labels.md](features/labels.md).

## 8. Does it handle 42 CFR Part 2 and other sensitive records?

In part. Records labelled 42CFRPart2, PSY, HIV, SUD and other common sensitivity codes are withheld unless you allow them. Unknown or broken labels are withheld too. Records with no label are released. It does not read Consent resources yet.

## 9. Can AI assistants use it?

Not yet. An agent mode over MCP is planned for the next milestone (M3). It is planned to include policy files, human approval for every write, limits, a kill switch and a signed log. The policy rules are written and tested as a library, but nothing connects them to an assistant yet.

## 10. Can I resume a large move that stopped?

Yes for `import`. Run the same command again and it skips everything that finished. `copy` starts again from the beginning. To resume a large move, run `export` and then `import`.

## 11. Can I pull only what changed since last time?

Yes. `fhirctl export --since last` exports only records changed since the last export to that folder, and `--since` also takes a date or time. It uses the server's `_lastUpdated` search, with a 5-minute overlap, so a few records can come twice. Deleted records are not reported. See the [feature guide](FEATURES.md#incremental-export).

## 12. Can I undo an import?

No. There is no rollback command. Imports write each record by its id, so running one twice does no harm.

## 13. How do I prove a move was complete?

Export both sides and run `fhirctl diff`. It lists missing, extra and changed records. If anything differs, it exits with code 1.

For a record of the run, add `--audit-log` and `--audit-key`. The log is signed, and `fhirctl audit verify` detects edited, removed, reordered or inserted records. It cannot detect records cut from the end, so keep the last hash it prints somewhere else. The log records what was done and the counts. It does not record which person ran the command.

Export and protect also write `run-summary.json`, with the size and hash of each file. With `--audit-key` it is signed, and `fhirctl verify-summary` names any file that changed afterwards.

## 14. Does it read X12, HL7v2, C-CDA or CSV?

Not yet. Plug-ins for these formats are planned for milestone M5.

## 15. How do I install it, and what does it cost?

It is free under the Apache 2.0 license. Today you build it from source with Go 1.26.5 or later (`make build`). This gives one file with no dependencies. You can build it for Linux, macOS or Windows and copy it to machines with no internet. Ready-made, signed downloads are not available yet. The signing setup exists in the release configuration, but no release has been published. You pay only for your own servers and cloud usage.

## 16. Where is the security information?

- [Data map](security/data-map.md): what the tool reads, writes and sends.
- [Threat model](security/threat-model.md): threats, controls and the risks still open.
- [Controls](security/controls.md): each control, what it catches and misses, and its test.
- [Questionnaire answers](security/questionnaire.md): common vendor security questions about the tool.

## 17. How do I report a security problem?

Use GitHub private vulnerability reporting on the repository's Security tab. Do not open a public issue, and do not include real patient data. Details are in [SECURITY.md](../SECURITY.md).
