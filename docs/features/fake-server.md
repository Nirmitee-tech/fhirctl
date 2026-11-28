# Fake FHIR server for tests

fhirctl's tests talk to a small FHIR server that lives in memory inside the test. Each test starts its own copy, so tests never share data and can run at the same time. It is a test tool only. It ships in no release binary and no command uses it.

This change grows the fake server so that it can stand in for a real one in the tests of a planned agent gateway. **The gateway itself is not built yet.** Nothing in fhirctl uses the new features today apart from their own tests.

## What it can do now

- **Record every request.** Each request is kept with its method, path, query, every header and the body, so a test can check exactly what fhirctl sent, including headers such as `Authorization` and `If-Match`.
- **Keep versions.** Every write gives the resource a new version number, starting at 1. The number comes back in the resource's `meta.versionId` and in the `ETag` header, as `W/"2"`.
- **Create with POST.** A POST to a resource type stores a new resource, gives it an id and answers 201 with a `Location` header.
- **Change with PATCH.** A PATCH takes a FHIRPath Patch body and supports its five operations: add, insert, delete, replace and move. Paths are simple element paths such as `Patient.name[0].given`. Any path with a function or a filter is refused.
- **Refuse stale writes.** A PUT or PATCH with an `If-Match` header that does not match the current version is refused with 412 and nothing is changed.
- **Serve history.** `GET Patient/p/_history` lists every version, newest first, and `GET Patient/p/_history/1` returns one version.
- **Answer with a chosen error.** A test can pick requests and have them answered with a status and an OperationOutcome body of its choosing.
- **Bend search results.** For one resource type, a test can add a resource that belongs to another patient, set `Bundle.total`, and replace the `next` link.
- **Write references every way.** It can store one Observation per way of writing a patient reference: relative, absolute, with a `_history` suffix, on another server, `urn:uuid`, identifier only, contained, and to RelatedPerson and Person. These are inputs for a future compartment check. Which ones should pass is that check's decision, not the fake server's.
- **Log in each agent separately.** A test can register several agents. Each one logs in with its own client id and secret and gets its own token, and every recorded request names the agent whose token it carried.
- **Start closed.** It can start over HTTPS with a certificate authority made fresh for that one server and a required token, so any request without the token gets 401 and any client that does not trust that authority cannot connect. The existing tests still start it open, over plain http.
- **Require a client certificate.** On request, it refuses any TLS connection that does not present a client certificate signed by its own authority.

## What its checks catch, and what they do not

- The fake server checks the shape of what it is sent, not whether it is valid FHIR. A patch or a resource it accepts may still be refused by a real server. Tests against HAPI FHIR in Docker (`make test-integration`) cover real servers.
- `If-Match` compares version numbers as text, the way a real server compares ETags. It catches a stale version. It does not model two writes racing on a real database.
- The login is a simple form post that returns a token. It is not a full OAuth server and does not check scopes or expiry.

## Timing the fast suite

`make time-fast` runs the normal test suite and prints the wall clock time of each run and the median. `make time-fast RUNS=5 FLAGS=-race` runs it five times with the race detector. The number recorded today is in [TESTING.md](../TESTING.md).

## For whoever builds this

- Package `internal/fhirtest`. Constructors: `New()` (open, plain http, unchanged for existing tests), `NewClosed(token)` (TLS plus token), `NewWith(Options{TLS, Token, ClientCert})`.
- Request log: `Recorded() []Request` with `Method`, `Path`, `RawQuery`, `Header`, `Body`, `Agent`. Recording happens before the token check, so refused requests are logged too.
- Versions: `Version(type, id)`. `Seed` keeps the body as given; its version is `meta.versionId` when present, or the version count. PUT, POST and PATCH overwrite `meta.versionId` and `meta.lastUpdated`. PUT to a new id now answers 201 instead of 200; existing callers accept any 2xx.
- PATCH: `ApplyPatch(resource, paramsJSON)` is exported so other tests can use it directly. `FuzzApplyPatch` runs its seeds in the normal suite.
- Injection: `SetOutcome(func(*http.Request) (status int, body string))` runs after `SetFail`. `SetSearchExtras(type, SearchExtras{Extra, Total, Next})`; extra resources go on the first page only.
- References: `ReferenceForms(base, patientID)` and `SeedReferenceForms(patientID)`.
- Agents: `AddAgent(name, clientID, secret)`, then `POST /auth/token` with form fields `client_id` and `client_secret`. Once any agent exists, every request needs the shared token or an agent token.
- TLS: `CAPEM()` for pinning, `Client()` trusts only that CA, `ClientCertificate()` for the client side. Keys are ECDSA P-256 and live in memory only.
- Tests: `internal/fhirtest/features_test.go` (one test per feature) and `patch_test.go` (every patch operation and refusal). There is no binary-level test, because no fhirctl command uses these features yet.
- Fast-suite timer: `scripts/time-fast-suite.sh [runs] [go test flags]`, wired to `make time-fast`.
