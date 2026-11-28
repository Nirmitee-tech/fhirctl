# Security questionnaire answers

These are answers to common vendor security questions, about the open-source fhirctl tool only, as it is in the code on 28 Nov 2026. fhirctl is software you run yourself. It is not a hosted service, so many questions about a vendor's company do not apply to it.

Where a question is about an organisation, the answer is: "Not applicable to the open-source tool; ask your vendor." If someone supplies fhirctl to you as part of a service, ask that supplier.

Using fhirctl does not make anyone compliant with any standard. See [controls.md](controls.md).

## Product and hosting

1. **Is this a hosted service?** No. It is a single program you run on your own machine, server or cloud.
2. **Where is customer data stored or processed?** Only where you run fhirctl and on the FHIR servers you point it at. The tool has no server of its own.
3. **Does the tool send any data to the vendor or a third party (telemetry, analytics, crash reports, update checks)?** No. There is no code for any of these. See [data-map.md](data-map.md).
4. **Which network destinations does it contact?** The FHIR servers you name, the login servers your settings choose, any proxy you set, and the `next` page links the FHIR server returns. The full list is in [data-map.md](data-map.md#what-leaves-the-machine).
5. **Can offshore staff or the vendor access our data?** Not through the tool. It runs in your environment and has no remote access. For people at any supplier, not applicable to the open-source tool; ask your vendor.

## Encryption

6. **Is data encrypted in transit?** Yes for `https://` servers: TLS 1.2 or later, and TLS 1.3 can be required with `FHIRCTL_MIN_TLS=1.3`. fhirctl does not refuse an `http://` URL, so use `https://` only.
7. **Is data encrypted at rest?** Not by fhirctl today. Export files, errors files and protect output are plain NDJSON with mode 0600. Use full-disk or volume encryption.
8. **Which cryptography is used?** Go's standard library: TLS for transport, Ed25519 and SHA-256 for the audit log. The keychain and temp-store libraries, which no command uses yet, use AES-256-GCM and PBKDF2.
9. **Is the cryptography FIPS 140 validated?** Not yet. No FIPS build exists. See [features/network.md](../features/network.md#fips).
10. **Is mutual TLS supported?** Yes, with `FHIRCTL_CLIENT_CERT` and `FHIRCTL_CLIENT_KEY`.

## Access control and authentication

11. **How does the tool authenticate to FHIR servers?** Bearer token, OAuth client credentials, AWS request signing, Google service account or metadata server, and Azure client secret or managed identity. Epic and Cerner backend logins are planned, not built.
12. **Does the tool have its own users, roles or single sign-on?** No. It has no user accounts. Access is whatever the server grants to the login you give it, and whatever your operating system grants to your account.
13. **How are secrets handled?** Read from environment variables only, never from command-line flags, so they stay out of shell history and process lists. Access tokens live in memory for one run and are not saved.
14. **Where is the audit signing key kept?** In a plain file, `NAME.key`, with mode 0600. A keychain option is built as a library but not yet used by any command.
15. **Does it support multiple tenants on one machine?** Not yet in the commands. A tenant-folder library exists but no command uses it.

## Logging and monitoring

16. **Does the tool keep an audit log?** Yes, when you pass `--audit-log` and `--audit-key` to export, import or copy. Each record is hash-chained and signed with Ed25519. It is off by default.
17. **Is the log tamper-evident?** Edited, removed, reordered and inserted records fail `fhirctl audit verify`. Records cut from the end do not. Keep the last hash that `verify` prints somewhere else.
18. **Does the log record who did what?** It records the time, the action, the server URLs and the counts. It does not record which person ran the command.
19. **Does the log contain patient data?** No.
20. **Can logs be sent to our SIEM?** The log is a JSON-lines file. The tool has no built-in forwarder.

## Data handling and retention

21. **What data does the tool retain?** Only the files you see: exports, `*.errors.ndjson`, the checkpoint file, audit logs and keys. It keeps no cache or history of its own.
22. **How long is data retained, and how is it deleted?** Until you delete the files. The tool has no retention or deletion feature.
23. **Can it de-identify data?** No. `protect` and `mask` reduce identifiers but do not meet HIPAA Safe Harbor. `protect` leaves structured fields such as `Patient.name` unchanged. A person must review output before it is shared.
24. **Does it handle 42 CFR Part 2 records?** In part. Records labelled `42CFRPart2` and other sensitivity codes are withheld by `protect` unless you allow them. Records with no label are not caught. It does not read Consent resources.

## Software supply chain and vulnerability management

25. **Does the project publish an SBOM?** Not yet.
26. **Are releases signed?** Not yet. There are no published binaries. You build from source with `make build`.
27. **What third-party dependencies are there?** None outside the Go standard library. `go.mod` lists no requirements.
28. **How are vulnerabilities found?** CI runs `govulncheck` on each push and pull request, and `go vet` and the tests with the race detector on Linux, macOS and Windows.
29. **How do we report a vulnerability?** Through GitHub private vulnerability reporting. See [SECURITY.md](../../SECURITY.md).
30. **Has the tool had a penetration test?** Not yet. One is planned before release 1.0. Do not use fhirctl on real patient data before 1.0.
31. **Is there a threat model?** Yes: [threat-model.md](threat-model.md), with the open risks listed.

## Questions about an organisation

Not applicable to the open-source tool; ask your vendor. This covers:

- SOC 2, ISO 27001, HITRUST or other certifications
- Business associate agreements (BAAs)
- Where staff are located, background checks and training
- Insurance, incident response plans and breach notice terms
- Customers and references
- Uptime and support agreements
