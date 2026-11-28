# Google Cloud Healthcare API login

fhirctl can sign in to a Google Cloud Healthcare FHIR store in two ways: with a service-account key file, or with the identity of the Google Cloud machine it runs on. Both give a short-lived access token that fhirctl sends with every request. The token is reused until about a minute before it expires, and is fetched again if the server rejects it.

## Your FHIR store URL

A Cloud Healthcare FHIR store has a URL built from four names you chose when you created it:

```
https://healthcare.googleapis.com/v1/projects/PROJECT/locations/LOCATION/datasets/DATASET/fhirStores/STORE/fhir
```

For example, project `acme-health`, location `us-central1`, dataset `clinical` and store `main` give:

```
https://healthcare.googleapis.com/v1/projects/acme-health/locations/us-central1/datasets/clinical/fhirStores/main/fhir
```

None of the four names may contain `/`, `?` or `#`.

## Option 1: a service-account key file

Use this on a laptop, on-premise, or in another cloud.

1. In the Google Cloud console, open IAM and Admin, then Service Accounts, and create a service account.
2. Give it a Healthcare role on the dataset or store. "Healthcare FHIR Resource Reader" is enough for export; use "Healthcare FHIR Resource Editor" if you will write data.
3. Under Keys, add a key of type JSON. Store the file somewhere only you can read.
4. Point fhirctl at it:

```
export GOOGLE_APPLICATION_CREDENTIALS=$HOME/keys/fhirctl-sa.json
```

fhirctl signs a request with the key, sends it to Google's token address named in the file, and gets back an access token with the `cloud-platform` scope. The key itself never leaves your machine.

## Option 2: the machine's own identity

Use this on Compute Engine, GKE or Cloud Run. Nothing needs to be downloaded: fhirctl asks the local metadata server for a token for the service account attached to the machine. Give that service account the Healthcare role from step 2 above.

This only works on Google Cloud. Anywhere else the metadata server cannot be reached, and the error says so.

## Environment variables

| Variable | What it does |
| --- | --- |
| `GOOGLE_APPLICATION_CREDENTIALS` | Path to a service-account JSON key file. |

## Error messages and what to do

| Message contains | What to do |
| --- | --- |
| `GOOGLE_APPLICATION_CREDENTIALS is not set` | Set it to the key file path, or run on Google Cloud. |
| `read key file` | The path is wrong or the file cannot be read. |
| `type is "authorized_user"` | This is a personal gcloud login, not a service-account key. Create a service-account key. |
| `private_key is not PEM` or `cannot be parsed` | The file was edited or truncated. Download a new key. |
| `status 400 ... invalid_grant` | The key was deleted or disabled, or the computer clock is wrong. |
| `metadata token request` | You are not on Google Cloud. Use a key file instead. |

## Limits

- Only service-account JSON keys are read. Personal gcloud logins (`gcloud auth application-default login`), workload identity federation files and impersonation are not supported yet.
- The metadata login always uses the machine's default service account.
- The scope is always `cloud-platform`. Access is controlled by the IAM roles on the service account.
- Tokens are held in memory only and are never written to disk.

## For whoever builds this

- Package: `internal/cloud/gcp`. Both sources implement `fhir.TokenSource`.
- `gcp.ServiceAccountFromEnv()`, `gcp.ServiceAccountFromFile(path)` and `gcp.ServiceAccountFromJSON(b)` return a `*ServiceAccount`. The assertion is an RS256 JWT with `iss` (client_email), `scope`, `aud` (token_uri), `iat` and `exp = iat + 3600`, and `kid` set to private_key_id. It is posted to token_uri with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`. PKCS#8 and PKCS#1 RSA keys are accepted.
- `&gcp.Metadata{BaseURL: ...}` calls `GET {BaseURL}/computeMetadata/v1/instance/service-accounts/default/token` with `Metadata-Flavor: Google`. BaseURL defaults to `http://metadata.google.internal`.
- `gcp.FHIRBaseURL(project, location, dataset, store)` builds the base URL and rejects empty names or names with `/`, `?`, `#`.
- Caching: one mutex per source covers both the cache check and the fetch, so concurrent callers make one request. A token is replaced 60 seconds before expiry (half its life if it lives under two minutes). A missing `expires_in` is treated as 300 seconds.
- Tests: `go test -race ./internal/cloud/gcp/`. They generate an RSA key, verify the JWT signature and claims, and use httptest servers for the token endpoint and metadata server.
