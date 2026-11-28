# Service unit templates for the fhirctl gateway

The gateway is a preview. Do not use it with patient data (PHI).

These files are templates. `fhirctl gateway install` is meant to fill them in
and write them; it is not built yet. Until then they show what the services
will look like and are checked by a unit test for their text only.

| File | Where install writes it | What it runs |
|---|---|---|
| `systemd/fhirctl-gateway.service` | `/etc/systemd/system/` | The gateway on its Unix socket, as the gateway user |
| `systemd/fhirctl-inboxd.service` | `/etc/systemd/system/` | The inbox service, as the gateway user |
| `launchd/io.github.nirmitee-tech.fhirctl.gateway.plist` | `/Library/LaunchDaemons/` | The gateway on its Unix socket, as the gateway user |
| `launchd/io.github.nirmitee-tech.fhirctl.inboxd.plist` | `/Library/LaunchDaemons/` | The inbox service, as the gateway user |

Placeholders:

- `@FHIRCTL@` is the absolute path of the root-owned `fhirctl` binary.
- `@GATEWAY_USER@` is the gateway's own OS user, separate from every agent user.

What each service does:

- Runs as the gateway user, from `/`, with core files turned off.
- Restarts one second after a crash.
- Does not restart after a failed start-up check: exit code 78 on Linux, and a
  clean exit (code 0) on macOS. Whether systemd and launchd behave this way on
  real machines is not yet measured.

The command the gateway service runs (`fhirctl gateway --socket`) does not
exist yet. It is added when the gateway core is wired together.

The agent side runs `fhirctl gateway bridge` by absolute path from the MCP
client config. The bridge connects to the socket path built into the binary,
`/var/run/fhirctl/gateway.sock` by default. The systemd unit makes
`/run/fhirctl` (the same folder through the `/var/run` link) with mode 0755.
On macOS, install makes `/var/run/fhirctl` itself.
