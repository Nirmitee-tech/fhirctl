# Network settings for hospital networks

This page is for the person who looks after the hospital network and has to let fhirctl reach a FHIR server. It covers proxies, trusted certificate authorities, client certificates, the insecure test mode and FIPS.

fhirctl never calls home. The only connections it makes are to the FHIR server and token server you give it, through the proxy you allow.

## What fhirctl does by default

- It refuses any connection older than TLS 1.2. You can raise the floor to TLS 1.3.
- It checks the server certificate against the operating system's trusted certificate list.
- It uses the proxy set in the standard environment variables, if there is one.
- It keeps up to 64 connections open per server, so large exports and imports run in parallel without reconnecting each time. It uses HTTP/2 when the server offers it.
- It waits up to 30 seconds to connect, 15 seconds for the TLS handshake and 120 seconds for a server to start replying. There is no limit on how long a download takes once it starts, because bulk files can be large.

## Proxies

If your network sends web traffic through a proxy, fhirctl can use it in two ways.

1. **Give it directly.** Set the proxy address in fhirctl's settings, for example `http://proxy.hospital.local:3128`. This is used for every request and the environment variables are ignored.
2. **Use the standard variables.** If no proxy is set directly, fhirctl reads:
   - `HTTPS_PROXY` for `https://` addresses,
   - `HTTP_PROXY` for `http://` addresses,
   - `NO_PROXY` for addresses that should go direct.

   Lower-case names (`https_proxy` and so on) work too. The upper-case name wins if both are set.

`NO_PROXY` is a comma-separated list. Each entry can be:

- `*` to send everything direct,
- a host name such as `ehr.hospital.local`, which also covers names under it such as `fhir.ehr.hospital.local`,
- a name starting with a dot, such as `.hospital.local`,
- a host with a port, such as `ehr.hospital.local:8443`, which only matches that port,
- an IP address such as `10.20.0.5`, or a range such as `10.0.0.0/8`.

An IP entry only matches when fhirctl is given the IP address itself. It does not look up host names to compare them with IP entries.

Proxy addresses can use `http`, `https` or `socks5`. If the proxy needs a user name and password, put them in the address (`http://user:pass@proxy:3128`). Be aware that this places the password in the environment or settings file.

## Your own certificate authority

Many hospitals sign internal server certificates with their own certificate authority (CA). fhirctl will reject those servers until you tell it to trust that CA.

Give fhirctl a CA bundle file: a text file with one or more blocks that start with `-----BEGIN CERTIFICATE-----`. These are added to the operating system's trusted list, so public servers keep working.

If you want fhirctl to trust **only** your CA and nothing else, turn on the "replace" option. Then any server not signed by your CA is refused, including public cloud services.

If the file is missing, cannot be read, or has no certificates in it, fhirctl stops and says which file and what is wrong.

## Client certificates (mutual TLS)

Some FHIR servers and gateways only accept clients that present their own certificate. For these, give fhirctl two files:

- the client certificate (PEM format),
- the matching private key (PEM format).

Both are needed. If only one is given, or the key does not match the certificate, fhirctl stops with an error before it connects. Keep the key file readable only by the account that runs fhirctl.

## The insecure flag

The insecure flag turns off the check of the server certificate. With it on, fhirctl will talk to any server that answers, including one pretending to be yours. Anyone on the network path could read or change the data, including patient records.

It exists only for test labs with self-signed certificates. For anything else, use the CA bundle option above.

fhirctl makes the flag hard to use by accident:

- Every time it is used, fhirctl writes a loud warning to its log.
- If the environment variable `FHIRCTL_FORBID_INSECURE=1` is set on a machine, fhirctl refuses to start with the insecure flag at all.

We recommend setting `FHIRCTL_FORBID_INSECURE=1` on every production server and workstation that handles real data. Be clear about what this protects against: it stops a person or script from turning the check off by mistake. It does not stop someone who can change the machine's environment, because they can also remove the variable.

## FIPS

**A FIPS 140 build of fhirctl is not done yet.** The current build uses Go's standard cryptography. It has not been built or tested in FIPS mode, and we make no FIPS claim for it today. If your organisation requires FIPS-validated cryptography, tell us, and do not deploy the current build where FIPS is mandatory.

## For whoever builds this

- Package: `internal/netcfg`. Entry points: `netcfg.NewClient(Config) (*http.Client, error)` and `netcfg.NewTransport(Config)`.
- `Config` fields: `Proxy`, `CAFile`, `CAReplace`, `ClientCert`, `ClientKey`, `MinTLS` ("1.2" default or "1.3"), `Insecure`, `Logf` (required when `Insecure`), `Getenv` (nil means `os.Getenv`; tests inject it), `DialTimeout`, `TLSHandshakeTimeout`, `ResponseHeaderTimeout`, `IdleConnTimeout`, `MaxIdleConnsPerHost` (raised to at least 64).
- Proxy environment handling is written in the package instead of using `http.ProxyFromEnvironment`, because that function reads the environment once per process and cannot be tested in parallel. Unlike the standard library, it does not skip the proxy for `localhost` automatically; add it to `NO_PROXY` if needed.
- The returned client has no overall `Timeout`. Callers set deadlines with request contexts.
- Every command that talks to a server uses these settings, through the `FHIRCTL_PROXY`, `FHIRCTL_CA_FILE`, `FHIRCTL_CA_REPLACE`, `FHIRCTL_CLIENT_CERT`, `FHIRCTL_CLIENT_KEY`, `FHIRCTL_MIN_TLS` and `FHIRCTL_INSECURE` variables.
- Tests: `go test -race ./internal/netcfg/`. They build a CA, server and client certificates in memory and cover CA trust and rejection, mTLS with and without a certificate, a TLS 1.1 server being refused, TLS 1.3 floor, insecure mode with its warning and its refusal, a fake proxy seeing the request, `NO_PROXY` matching and bad file and PEM errors.
