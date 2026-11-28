# Roadmap

Each milestone ships only when its tests pass and its features are documented in [FEATURES.md](FEATURES.md).

| Milestone | What you can do when it ships | Status |
|---|---|---|
| M0 Foundations | Install one binary. Signed audit logs, masking and the test setup. | Done |
| M1 Move and check | Export, import with resume and retry, copy, diff and structural checks against any FHIR R4 server. | Done |
| M2 Clouds, on-premise and trust basics | AWS HealthLake, Google Cloud and Azure logins. Proxy, custom CA and mutual TLS. Free-text identifier removal and sensitivity labels (`protect`). | Mostly done. Tenant isolation (`FHIRCTL_TENANT`) and the OS keystore for audit keys (`audit keygen --keystore`, `--audit-key keystore:NAME`) are now used by the commands. The encrypted temp store is built and tested, but no command uses it yet; it is held for M4 bulk-export staging, because copy now streams and needs no temp files. Live cloud-account tests are open. |
| M3 Agent gateway | AI assistants connect through MCP. Policy files, masking, human approval for every write, limits, a kill switch and a signed replay log. Published prompt-injection test results. | Next |
| M4 EHRs and scale | Epic, Cerner and athena sandboxes. Bulk `$export`. US Core profile validation. Safe Harbor de-identification. Kubernetes cluster mode. | Planned |
| M5 Formats and registry | HL7v2, X12, C-CDA and CSV plug-ins. A public connector registry with contract tests. | Planned |
| 1.0 | Outside penetration test, evidence pack and docs site. | Planned |

Do not use fhirctl on real patient data before 1.0.
