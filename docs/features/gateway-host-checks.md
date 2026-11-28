# Gateway install, doctor and host checks

**The agent gateway is a preview. Do not use it with PHI (protected health information) or any other real patient data.** These are the checks the gateway runs before it starts (see gateway-serve.md), and two commands that run them on their own.

## What the commands do

`sudo fhirctl gateway install --config gateway.json --host host.json --key admin.key`

Runs every host check, including the ones that need root, such as reading the agent user's sudo rules. When every check passes, it asks for the admin key passphrase and writes a host-check record signed with the admin key to the path named in `host.json`. The record says who the agent, gateway and admin users are, the agent user's groups, the sudo rules it found, and the size, times and fingerprint of every file sudo reads. Run it again after any change to users, groups or sudo rules. It refuses to run without root.

`fhirctl gateway doctor --config gateway.json --host host.json [--dev]`

Runs the checks the gateway runs at start, without root and without starting anything. Each line says OK, WARN or FAIL. A FAIL line says what is wrong and how to fix it. The command exits with 1 when any check fails.

`host.json` names the users, the launcher type, the protected and secret files, and how the gateway reaches the FHIR server. For the gateway to run outside `--dev` it also names the state folder, the signed policy, the data attestation, the log files and keys, and the file that holds the upstream token. The upstream token, the audit key and the HMAC key are checked as secrets owned by the gateway user. It is a separate file for now. It will move into the gateway config once the config gains these fields.

## What the checks look at

- **The agent user's own groups.** The agent user must not be in `admin`, `wheel`, `sudo`, `root`, `docker`, `podman`, `lxd`, `incus-admin`, `libvirt`, `disk`, `adm`, any group you list under `extra_forbidden_groups`, or the three `fhirctl-*` groups. Only the agent user's own membership is checked. Other people in `admin`, such as you and root, are fine. On macOS this asks the system with `dseditgroup`. On Linux it uses `id`.
- **Sudo rules (install only).** With the socket launcher, the agent user must have no sudo rules. With the sudo launcher, it must have exactly one rule of a fixed form, with `!requiretty`, no `SETENV`, `env_reset` on and only known-safe variables kept. Other users who can run commands as the gateway user are listed as warnings unless you mark them trusted. A `doas` or polkit rule naming the agent user also fails. Other routes to another user, such as setuid programs, are not checked.
- **The gateway user (install only).** It must have no login shell and no usable password, and no `authorized_keys` file that someone else could write.
- **Protected files.** The config, the policy, the host-check record, the fhirctl program and every folder above them must not be writable by the agent user, its groups or anyone else, including through ACLs.
- **Secret files.** Keys and credentials must be owned by the right user, have one name only (no hard links), sit on a path with no symlinks, and not be readable by the agent user. A secret named through an environment variable is refused.
- **The upstream FHIR server.** Outside `--dev` it must be https with a pinned CA or a pinned key (SPKI), never merged with the system's trusted list. The checks then send one request per resource type with no login. The server must refuse it (401 or 403). A server that requires a client certificate must also refuse a fresh certificate that copies the real one's names but has a different key.
- **Same machine (macOS).** The upstream must not run on the same Mac: not `localhost`, not this Mac's own names or addresses, not a container name or address, and not reached through a bridge or other virtual network interface. You can list ranges that really are other machines under `offhost_allow`, with a reason. These rules look at names, addresses and routes. They cannot see a virtual machine with its own network address or a tunnel back to this Mac.
- **Container runtimes.** The agent user must not be able to use Docker, OrbStack, colima or Podman sockets, and no local port may answer as the Docker API.
- **Socket route (Linux).** With `reach: socket`, the socket folder must be closed to the agent user and no local TCP port may answer as a FHIR server.
- **Data files.** Files and folders that hold record data must be owned by the gateway user and closed to everyone else.

`--dev` skips the user, record, permission, same-machine and container checks, allows plain http, and prints warnings. In `--dev` the agent user can read everything the gateway can.

## How this was tested

- Fast tests run every check against a made-up operating system. These prove what the checks decide for given inputs. They do not prove that a real system returns those inputs. Every sudo, group, ACL, socket and namespace case was tested only this way.
- The upstream probe was tested against real TLS servers on this machine: refused, served, redirected, pinned and unpinned, and with client certificates required, requested or absent.
- On macOS 26.5, run as an ordinary user on 28 Nov 2026, `doctor` ran against the real system with the existing `nobody` and `daemon` accounts: the group check passed for `nobody`, a plain http upstream failed, and an upstream at `localhost` failed the same-machine rule. That run showed that `dseditgroup` prints "Group not found." on standard error, and the check now reads it there.
- The gateway and `inboxd` now run these checks at start. In the one-user end-to-end test they ran against a made-up Linux host, with a host-check record that `install` signed on that made-up host.
- Not tested yet: anything on Linux, RHEL or Ubuntu; install run as root on any system; and any test with real, separate agent and gateway users. Those tests are written (build tag `multiuser`) and run in the non-blocking `multiuser` CI job; no result from that job is claimed here.

## Limits

- These checks describe file modes, owners, groups, rules and network answers at the moment they run. They do not cover root, anyone with full sudo, backups, or a secret held in another program's memory.
- Not built yet: the connect test that install runs as the agent user, the Linux namespace checks for `reach: socket`, the bridge checks that need root, the check of which disk volumes are encrypted, and the gateway's hourly rechecks. Until they exist, those parts of the plan are not enforced.
- With a pinned key and no pinned CA, a normal upstream connection must use a host name. Go sends no name for a raw IP address, so the name check would be skipped and the connection is refused instead. The probe dials the server itself and checks the address it used.
- The nginx rule (a 400 page saying no client certificate was sent counts as a refusal) uses nginx's page text from memory. It has not been checked against a real nginx.

## For whoever builds this

- Code: `internal/hostcheck` (checks, implements `gwcore.HostChecker`), `internal/hostcheck/osview` (the only OS access: `Real` and the `OS` interface), `internal/hostcheck/osview/osviewfake` (the fake, imported only by tests), `cmd/fhirctl/gateway_host.go`.
- `netcfg.Config` gained `PinnedCA`, `CASHA256` and `SPKIPins`, and `netcfg.TLSConfig`. A pinned CA is the only pool. SPKI pins are checked in `VerifyConnection` on every handshake, with no session cache.
- Record type `fhirctl.hostcheck.v1`, signed with `signed.Sign`. The gateway compares metadata only (size, times, inode), since it cannot read sudo files.
- Measured facts used: `dseditgroup -o checkmember` exits 0 (member), 67 (not a member), 64 with "Group not found." on stderr (no such group); `/etc/sudoers.d` is 0755 root:wheel on macOS; `ls -led` ACL lines look like ` 0: group:everyone allow read`; a second non-admin user reached an unpublished OrbStack container over its bridge (HTTP 200).
- Multi-user tests: `sudo -E go test -tags multiuser ./internal/hostcheck/` with `FHIRCTL_MU_AGENT`, `FHIRCTL_MU_GATEWAY` and `FHIRCTL_MU_ADMIN` set, on a throwaway machine only.
