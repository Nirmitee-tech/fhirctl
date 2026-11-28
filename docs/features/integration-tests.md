# Real-server tests

These tests run fhirctl against two real HAPI FHIR R4 servers in Docker. They show that export, import, copy, resume, diff and validate work against a real server, and they found two problems that the fake test server could not show. Both problems are described below. Both are fixed, and the suite now runs HAPI on its default settings.

## How to run

You need Docker and Go.

```
make test-integration
```

The normal `make test` and `go test ./...` do not run these tests. If Docker is not running, the suite skips and says why.

The suite starts two HAPI servers (image `hapiproject/hapi:v8.12.0-2`) on random local ports, builds fhirctl once, and creates its own test data: 200 made-up patients and 2,000 vital-sign observations linked to them. No real patient data is used. The servers are removed at the end, also when a test crashes or the test process is killed.

On GitHub the same suite runs on every push to main and every night (`.github/workflows/integration.yml`).

## What it checks

1. Import into server A, export from A, and compare with the source data: equal.
2. Copy from A to B, export from B, and compare: equal.
3. Run the same import again: it writes 0 records.
4. Kill the import with SIGKILL partway through, then run it again: the server ends with exactly the expected number of records, and no record appears twice.
5. Validate the export: 0 problems.
6. Send a record that HAPI refuses: it lands in the errors file with HAPI's own message (for example `HAPI-1821 ... Unknown ObservationStatus code`).

Steps 1, 2 and 6 use both the fhirctl program and the Go library.

## How long it takes and how fast it moves data

Measured on 28 Nov 2026 on a MacBook Pro (Apple M4 Pro, 12 cores, 24 GB), Docker 29.8.2, two runs. Each figure is 2,200 records (200 patients and 2,000 observations), against a HAPI server with its built-in database.

| Measure | Run 1 | Run 2 |
|---|---|---|
| Whole suite, wall clock (image already downloaded) | 39 s | 57 s |
| Both servers ready | 21 s | not recorded |
| Import, 8 parallel writers | 620 records/s | 453 records/s |
| Export with the program | 1,397 records/s | 1,314 records/s |
| Export with the library | 1,723 records/s | 1,497 records/s |
| Copy A to B | 591 records/s | 399 records/s |

The two runs differ by up to a third, with no code change between them. Treat these as rough figures for this machine, not as a benchmark. They depend mostly on HAPI and its database, and a production server will give different numbers. The first run on a new machine also downloads the image (about 1 GB).

## Problems found

The first run of this suite found two bugs. Both are fixed, and the suite now runs HAPI with its default settings, so it checks the fixes.

**1. Import failed on a server that checks references (fixed 28 Nov 2026).** Files were imported in name order, so `Observation.ndjson` went before `Patient.ndjson`, and HAPI refused each observation with `HAPI-1094: Resource Patient/... not found`. The run also ended with exit code 0, and a re-run did not retry the refused lines. The fix has three parts. Import now loads referenced types first (Organization, Location, Practitioner, Patient, Encounter, then the rest). Import exits with code 1 when any record is rejected. The new `--retry-rejected` option sends refused lines again.

**2. Export wrote broken files when the server pretty-printed JSON (fixed 28 Nov 2026).** Export wrote each resource exactly as the server sent it, so indented JSON spread over many lines. Export now compacts each resource to one line.


The tests also turn off HAPI's reuse of recent search results (`HAPI_FHIR_REUSE_CACHED_SEARCH_RESULTS_MILLIS=0`), so a count right after a write is current. This was set as a precaution. It was not shown to change any result.

## What these tests do not show

- Only HAPI is tested. Medplum and cloud servers are not.
- Step 4 kills the import once, at the first saved checkpoint (500 records in both runs). Other stop points are covered by the fake-server tests, not here.
- "No record appears twice" is checked by id. A record sent twice by PUT gets a new version on the server, which is allowed.

## Open decisions

- How to fix problem 1 (for example, import referenced types first, or retry refused records once the rest is done). Owner: the maintainer of `internal/transfer`.
- How to fix problem 2 (for example, compact each resource before writing it). Owner: the maintainer of `internal/transfer`.

## For whoever builds this

- Code: `test/integration/` (build tag `integration`). `main_test.go` starts the containers in `TestMain`, waits on `/fhir/metadata` for up to 4 minutes, and starts a watchdog shell that runs `docker rm -f` once the test process is gone. `data_test.go` makes the data with a fixed seed. `hapi_test.go` holds the ordered scenarios in `TestHAPI`.
- The scenarios share two servers and run in order: 1, 3, 5, 2, 4, 6. Step 4 imports a second data set (ids starting `k-`) into B on top of the copy, so counts are checked as copy plus new.
- Containers carry the label `fhirctl-integration=1`. To clean up by hand: `docker rm -f $(docker ps -q --filter label=fhirctl-integration=1)`.
- To reproduce problem 1 by hand: start `hapiproject/hapi:v8.12.0-2` with no settings and `PUT /fhir/Observation/o-1` with `"subject":{"reference":"Patient/p-1"}` before that patient exists. Response: 400 with `HAPI-1094`.
- To change the HAPI version, edit `hapiImage` in `main_test.go` and the `docker pull` line in the workflow.
