# Azure Health Data Services login

fhirctl can sign in to an Azure Health Data Services FHIR service in two ways: as an app registration with a client secret, or as the managed identity of the Azure resource it runs on. Both give a short-lived access token that fhirctl sends with every request. The token is reused until about a minute before it expires, and is fetched again if the server rejects it.

## Your FHIR service URL

The FHIR service URL is shown on the service's Overview page in the Azure portal, for example:

```
https://myworkspace-myfhir.fhir.azurehealthcareapis.com
```

fhirctl uses the same URL to ask for a token, so it must be the service's own URL, not a proxy in front of it.

## Option 1: an app registration (client credentials)

Use this on a laptop, on-premise, or in another cloud.

1. In Microsoft Entra ID, open App registrations and create a new registration.
2. Under Certificates and secrets, add a client secret and copy its value.
3. On the FHIR service, open Access control (IAM) and give the app the "FHIR Data Reader" role, or "FHIR Data Contributor" if you will write data.
4. Set the three values from the app's Overview page:

```
export AZURE_TENANT_ID=00000000-0000-0000-0000-000000000000
export AZURE_CLIENT_ID=11111111-1111-1111-1111-111111111111
export AZURE_CLIENT_SECRET='the secret value'
```

fhirctl asks Entra ID for a token for the scope `<FHIR service URL>/.default`.

## Option 2: a managed identity

Use this on an Azure VM, AKS, Container Apps, Functions or App Service. There is no secret to store.

1. Turn on a system-assigned identity for the resource, or attach a user-assigned one.
2. Give that identity the FHIR Data role on the FHIR service, as in step 3 above.
3. For a user-assigned identity, set `AZURE_CLIENT_ID` to its client ID. For a system-assigned one, leave it unset.

On VMs and AKS, fhirctl asks the Azure Instance Metadata Service at `169.254.169.254`. On App Service and Functions, Azure sets `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` for you, and fhirctl uses them instead.

## Environment variables

| Variable | What it does |
| --- | --- |
| `AZURE_TENANT_ID` | Your Entra ID tenant (directory) ID. App registration only. |
| `AZURE_CLIENT_ID` | The app's client ID, or the client ID of a user-assigned managed identity. |
| `AZURE_CLIENT_SECRET` | The app's client secret. App registration only. |
| `AZURE_AUTHORITY_HOST` | Login host for sovereign clouds, for example `https://login.microsoftonline.us`. Defaults to `https://login.microsoftonline.com`. |
| `IDENTITY_ENDPOINT`, `IDENTITY_HEADER` | Set by App Service and Functions. Do not set them yourself. |

## Error messages and what to do

| Message contains | What to do |
| --- | --- |
| `missing AZURE_TENANT_ID ...` | Set the variables listed in the message. |
| `status 401 ... AADSTS7000215` | The client secret is wrong. Copy the secret value, not its ID. |
| `status 400 ... AADSTS7000222` | The client secret has expired. Create a new one. |
| `managed identity token request ... only reachable from inside Azure` | You are not on Azure, or no identity is attached. Use an app registration instead. |
| `Identity not found` | The identity is not turned on, or `AZURE_CLIENT_ID` names an identity that is not attached. |
| A 403 from the FHIR service after login | The identity has no FHIR Data role on the service. |

## Limits

- Client secrets only. Certificate credentials, workload identity federation (AKS workload identity) and Azure CLI logins are not supported yet.
- Tokens are held in memory only and are never written to disk.
- The App Service path is used only when both `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` are set. Otherwise the metadata service is used.

## For whoever builds this

- Package: `internal/cloud/azure`. Both sources implement `fhir.TokenSource`.
- `azure.ClientCredentialsFromEnv(fhirURL)` or `&azure.ClientCredentials{TenantID, ClientID, ClientSecret, FHIRURL, Authority}` posts `grant_type=client_credentials`, `client_id`, `client_secret` and `scope={FHIRURL without trailing slash}/.default` to `{Authority}/{tenant}/oauth2/v2.0/token`.
- `azure.ManagedIdentityFromEnv(fhirURL)` or `&azure.ManagedIdentity{...}`. IMDS: `GET {IMDSURL}?api-version=2018-02-01&resource=...[&client_id=...]` with `Metadata: true`; `IMDSURL` defaults to `http://169.254.169.254/metadata/identity/oauth2/token`. App Service: `GET {IdentityEndpoint}?api-version=2019-08-01&resource=...[&client_id=...]` with `X-IDENTITY-HEADER`.
- `expires_in` and `expires_on` are accepted as numbers or numeric strings; `expires_in` wins when both are present.
- Caching: one mutex per source covers the cache check and the fetch, so concurrent callers make one request. A token is replaced 60 seconds before expiry (half its life if it lives under two minutes). No expiry in the response is treated as 300 seconds.
- Tests: `go test -race ./internal/cloud/azure/`, with httptest servers that check every form field, query parameter and header.
