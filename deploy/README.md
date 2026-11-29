# Service unit templates for the fhirctl gateway

The gateway is a preview. Do not use it with patient data (PHI).

These files are templates. `fhirctl gateway install` is meant to fill them in
and write them; it does not do that yet. Until it does, an admin fills in the
placeholders by hand. They are checked by a unit test for their text only.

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
  clean exit (code 0) on macOS. On Ubuntu 26.04 with systemd this was measured
  on 29 Nov 2026 (exit 78, no restart). launchd is not yet measured.

The gateway service runs `fhirctl gateway serve --socket` and the inbox
service runs `fhirctl gateway inboxd`. Both take no other argument and read
`/etc/fhirctl/gateway.json` and `/etc/fhirctl/host.json`. Start `inboxd`
first: the gateway refuses to start without its heartbeat, and `inboxd`
also hosts the one log writer every gateway session writes through. The systemd units ran on Ubuntu 26.04 in the
`linux-trial` CI job on 29 Nov 2026. The launchd units have not run yet.

Install the binary in a folder only root can write, such as
`/usr/libexec/fhirctl`. On some machines `/usr/local/bin` and `/opt` are
writable by everyone, and the host check then fails.

For the sudo launcher, the sudo rule allows no arguments, so it must point at
a small root-owned script that runs `fhirctl gateway serve --stdio`:

    #!/bin/sh
    exec /usr/libexec/fhirctl/fhirctl gateway serve --stdio

Name that script in `launcher_path` in host.json. With classic sudo, also add
`Defaults!<script> !requiretty`. sudo-rs (the default on Ubuntu 26.04) has no
such setting and refuses the line, so leave it out there.

The agent side runs `fhirctl gateway bridge` by absolute path from the MCP
client config. The bridge connects to the socket path built into the binary,
`/var/run/fhirctl/gateway.sock` by default. The systemd unit makes
`/run/fhirctl` (the same folder through the `/var/run` link) with mode 0755.
On macOS, install makes `/var/run/fhirctl` itself.
