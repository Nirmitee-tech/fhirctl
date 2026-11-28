# fhirctl

fhirctl is a tool that moves, checks and safely shares FHIR health data. It runs on your laptop, your servers or your cloud. A gateway that lets AI agents use it only under rules that you set is planned (see the roadmap).

Status: milestones M1 and M2 (move, check, clouds, network and trust basics). Do not use it on real patient data before release 1.0.

## What works today

| Command | What it does |
|---|---|
| `fhirctl export` | Saves resources from a FHIR server (any standard R4 server, AWS HealthLake, Google Cloud or Azure) to NDJSON files, one per type. `--since` saves only changed records. |
| `fhirctl import` | Loads NDJSON files into a server with parallel writers. A re-run resumes. |
| `fhirctl copy` | Moves resources from one server to another. |
| `fhirctl diff` | Lists missing, extra and changed resources between two exports. |
| `fhirctl validate` | Structural check of resources (not full profile validation). |
| `fhirctl protect` | Withholds labeled records, removes identifiers from free text and masks structured identifier fields. Not HIPAA Safe Harbor. |
| `fhirctl flatten` | Turns NDJSON into one CSV file per type for spreadsheets. |
| `fhirctl seed` | Makes synthetic test data, to a folder or a server. |
| `fhirctl mask` | Removes direct identifiers. This is not full de-identification. |
| `fhirctl audit` | Makes signing keys, in a file or the OS keystore, and checks signed audit logs. |
| `fhirctl verify-summary` | Checks a signed run summary and the files it lists. |

Full details, examples and limits: [docs/FEATURES.md](docs/FEATURES.md).

## Build and test

You need Go 1.26 or later.

```
make test        # all tests, in parallel
make cover       # coverage, including the tests that run the real binary
make test-race   # the same tests with the race detector
make build       # one static binary in bin/
```

## Documents

- [Philosophy](docs/PHILOSOPHY.md): the rules every change follows.
- [Feature guide](docs/FEATURES.md): every command, with examples and limits.
- [Roadmap](docs/ROADMAP.md): milestones.
- [Testing](docs/TESTING.md): how the tests stay fast at scale.

## Security and FAQ

- [FAQ](docs/FAQ.md): short answers to common questions.
- [Data map](docs/security/data-map.md): what fhirctl reads, writes and sends.
- [Threat model](docs/security/threat-model.md): threats, controls and the risks still open.
- [Controls](docs/security/controls.md): each control and the test that checks it. Using fhirctl does not make anyone compliant.
- [Questionnaire answers](docs/security/questionnaire.md): common vendor security questions, about the tool only.
- To report a problem: [SECURITY.md](SECURITY.md).

License: [Apache 2.0](LICENSE). Copyright 2026 Nirmitee.io.
