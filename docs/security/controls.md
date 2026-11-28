# Controls

**Using fhirctl does not make anyone compliant with HIPAA, SOC 2 or any other standard.** Compliance belongs to an organisation: its policies, people, systems and contracts. A tool can only support some of the controls an organisation runs. The last column below names the HIPAA Security Rule sections and SOC 2 criteria that each control can support. "Supports" means the control can be one piece of evidence for that section. It never means the section is met.

This page covers the tool only, as it is in the code on 28 Nov 2026. Every test named here exists in the repository and passed on that date (`go test ./...`, 19 packages). "No test yet" means exactly that.

## In the commands today

| Control | What it catches | What it does not catch | Test (file) | Supports |
|---|---|---|---|---|
| Secrets come from environment variables only | A secret typed into a flag, which would land in shell history and the process list. A test checks a token is not printed in the copy output. | A secret read from the environment by another program you run, or saved in your shell history when you set it. | `TestBinaryCopyWithAuditAndToken` (`cmd/fhirctl/server_cmds_test.go`), `TestBinaryOAuthEnvNeedsAllParts` (same file) | HIPAA 164.312(d). SOC 2 CC6.1. |
| TLS 1.2 floor, optional 1.3 | A server that offers only old TLS. | A plain `http://` URL. fhirctl accepts it and sends data unencrypted. | `TestMinTLS` (`internal/netcfg/netcfg_test.go`) | HIPAA 164.312(e)(1), 164.312(e)(2)(ii). SOC 2 CC6.7. |
| Server certificate check, custom CA, CA replace | A server whose certificate is not signed by a trusted CA. | A trusted CA that issued a bad certificate. | `TestCustomCA`, `TestFileErrors` (`internal/netcfg/netcfg_test.go`) | HIPAA 164.312(e)(1), 164.312(d). SOC 2 CC6.7. |
| Mutual TLS | A missing client certificate, or a key that does not match. | A stolen client key. | `TestMutualTLS` (`internal/netcfg/netcfg_test.go`) | HIPAA 164.312(d). SOC 2 CC6.1, CC6.7. |
| Insecure mode warns, and can be forbidden | Certificate checks turned off by mistake when `FHIRCTL_FORBID_INSECURE=1` is set. | Someone who can change the environment and remove the variable. | `TestInsecure` (`internal/netcfg/netcfg_test.go`) | HIPAA 164.312(e)(1). SOC 2 CC6.7. |
| Proxy and `NO_PROXY` handling | Traffic that should go through the hospital proxy. | The Google and Azure token requests, which use Go's default client and ignore `FHIRCTL_PROXY`. | `TestProxy` (`internal/netcfg/netcfg_test.go`) | SOC 2 CC6.6. |
| Signed, hash-chained audit log | An edited, removed, reordered or inserted record, garbage lines, and a record signed with another key. | Records cut from the end. A whole log replaced by another valid one. Who ran the command (the actor is always `cli`). Runs without `--audit-log`. | `TestVerifyDetectsTampering`, `TestVerifyGood` (`internal/audit/audit_test.go`), `TestBinaryAuditRoundTrip` (`cmd/fhirctl/main_test.go`), `TestImportAuditRecord` (`internal/transfer/transfer_test.go`) | HIPAA 164.312(b), 164.312(c)(1), 164.308(a)(1)(ii)(D). SOC 2 CC7.2. |
| One audit log per run | A run appending to an old log. | A log file deleted and made again. | `TestBinaryCopyWithAuditAndToken` (`cmd/fhirctl/server_cmds_test.go`) | HIPAA 164.312(b). SOC 2 CC7.2. |
| Audit key file mode 0600 | Other users reading the key on Linux and macOS. | Programs running as you. Windows, where the mode does nothing. | No test yet | HIPAA 164.312(a)(1). SOC 2 CC6.1. |
| Export and protect files 0600, folders 0700 | Other users reading new files on Linux and macOS. | Files or folders that already existed (they keep their mode). Windows. `mask` output, whose mode your shell sets. | No test yet for export and protect. | HIPAA 164.312(a)(1). SOC 2 CC6.1, C1.1. |
| Import writes with `PUT Type/id` and resumes from a checkpoint | Duplicate records after a stop or a re-run. At most one re-sent write per worker, which `PUT` makes harmless. | Records changed on the target by someone else between runs. | `TestImportResumeZeroDuplicates`, `TestImportEachRecordOnce` (`internal/transfer/transfer_test.go`) | HIPAA 164.312(c)(1). SOC 2 PI1.4. |
| Refused records kept with the reason | Silent loss of records the server refuses. | The errors file itself holds full patient data. | `TestImportRejectedRecordsGoToErrorsFile`, `TestRetryRejected` (`internal/transfer/transfer_test.go`) | HIPAA 164.312(c)(1). SOC 2 PI1.4. |
| Copy keeps data in memory | A temp file named `fhirctl-*` left in the system temp folder. | Other places on disk. The check looks only at the temp folder. | `TestCopyWritesNothingToDisk` (`internal/transfer/transfer_test.go`) | HIPAA 164.310(d)(1). SOC 2 C1.1. |
| `diff` | Missing, extra and changed records between two exports. Exit code 1 on any difference. | Differences in `meta.lastUpdated` and `meta.versionId`, which it ignores on purpose. | `TestDiffFindsEverything` (`internal/diff/diff_test.go`), `TestBinaryDiffAndValidateFindProblems` (`cmd/fhirctl/server_cmds_test.go`) | HIPAA 164.312(c)(1). SOC 2 PI1.4. |
| `validate` (structural) | Missing type or id, bad ids, missing required top-level fields for 16 types, bad reference forms, bad `birthDate`. | Profiles, code systems, value sets, nested rules. | `TestCatchesProblems`, `TestValidResources` (`internal/validate/validate_test.go`) | SOC 2 PI1.2. |
| Sensitivity labels fail closed (`protect`) | Records labelled R, V, 42CFRPart2, HIV, PSY and the other listed codes. Unknown and malformed labels. Labels on contained resources. | Sensitive records with no label. Labels in `meta.tag`. Consent resources. | `TestEveryCodeWithheldByDefault`, `TestUnknownLabelsFailClosed`, `TestMalformedFailsClosed`, `TestZeroLabeledLeak` (`internal/labels/labels_test.go`), `TestBinaryProtect` (`cmd/fhirctl/m2_cmds_test.go`) | HIPAA 164.308(a)(4), 164.312(a)(1). SOC 2 C1.1. |
| Free-text scrubbing (`protect`) | Each patient's own names, phones, emails, addresses and IDs, plus common patterns, in the listed free-text fields. 61 of 61 planted values in a small hand-written set. | Nicknames, misspellings, relatives not on the Patient record, stop-word names standing alone, non-text attachments. Structured fields such as `Patient.name`. Not HIPAA Safe Harbor. | `TestSeededRemovalRate`, `TestKnownMisses`, `TestClinicalWordsStay` (`internal/scrub/scrub_test.go`), `TestBinaryProtect` (`cmd/fhirctl/m2_cmds_test.go`) | SOC 2 C1.1. No Security Rule section; de-identification is a Privacy Rule matter (164.514), which this does not meet. |
| Protect report holds counts only | A planted name or phone number in `protect-report.json`. | Anything the test did not plant. | `TestBinaryProtect` (`cmd/fhirctl/m2_cmds_test.go`) | SOC 2 C1.1. |
| `mask` | The fields `name`, `telecom`, `address`, `birthDate`, `identifier`, `photo`, `contact` at any depth, and narrative text. | Names typed into notes. Dates other than `birthDate`. Not de-identification. | `TestMaskRemovesIdentifiers`, `TestMaskKeepsClinicalCodes` (`internal/mask/mask_test.go`), `TestBinaryMaskFile` (`cmd/fhirctl/main_test.go`) | SOC 2 C1.1. |
| Retries with limits | Short outages and rate limits. | Long outages. The run stops after 5 retries. | `TestRetryOn429WithRetryAfter`, `TestGivesUpAfterMaxRetries` (`internal/fhir/client_test.go`) | SOC 2 A1.2. |
| Clear login errors | A wrong token or missing login setting, reported with the variable to set. | | `TestBinaryWrongTokenFailsClearly` (`cmd/fhirctl/server_cmds_test.go`), `TestBinaryLoginErrorsAreClear` (`cmd/fhirctl/m2_cmds_test.go`) | HIPAA 164.312(d). |
| Known-vulnerability scan of the code and the Go standard library | Published Go vulnerabilities that the code can reach. The module has no third-party dependencies. | Unpublished flaws. It runs in CI on each push, not on your machine. | `govulncheck` job in `.github/workflows/ci.yml` | HIPAA 164.308(a)(1)(ii)(B). SOC 2 CC7.1. |

## Built and tested, but not used by any command yet

These controls exist as libraries. They do nothing for a user of the command today.

| Control | What it catches | What it does not catch | Test (file) | Supports (once used) |
|---|---|---|---|---|
| OS keychain and encrypted key file | A secret visible in a process's arguments. A wrong passphrase. A changed key file. | Programs running as you. A weak passphrase. | `TestMacKeychainArgs`, `TestSecretServiceArgs`, `TestWindowsDPAPIArgs`, `TestFileWrongPassphraseAndTamper`, `TestFilePermissionAndIOErrors` (`internal/keystore/keystore_test.go`) | HIPAA 164.312(a)(2)(iv). SOC 2 CC6.1. |
| Tenant folders | Paths that escape a tenant folder with `..`, absolute paths, drive letters or links. | A race where a folder is swapped for a link between the check and the open. | `TestResolveRefusesEscapes`, `TestCreateLayoutAndPermissions` (`internal/tenant/tenant_test.go`) | HIPAA 164.312(a)(1). SOC 2 CC6.1. |
| Encrypted temp store | Readable patient data in temp files. Any change to the files. | File sizes. Data in memory. | `TestNoPlaintextOnDisk`, `TestTamperDetected`, `TestWrongKeyFails`, `TestCloseWipesKeyAndDeletesFiles` (`internal/securetmp/securetmp_test.go`) | HIPAA 164.312(a)(2)(iv), 164.312(c)(1). SOC 2 C1.1. |
| Agent policy rules | Unlisted types and fields, over-limit calls, bulk export, writes without approval. | Anything, until a command connects it to an agent. The approval check is only as strong as the approver plugged in. | `TestSearchRules`, `TestBulkAlwaysRefused`, `TestWriteNeedsApproval` (`internal/policy/policy_test.go`) | HIPAA 164.312(a)(1). SOC 2 CC6.1. |

## Read with

- [Data map](data-map.md)
- [Threat model](threat-model.md), including the open risks
- [Questionnaire answers](questionnaire.md)
