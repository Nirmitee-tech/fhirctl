# Gateway launchers and caller identity

**The agent gateway is a preview. Do not use it with patient data (PHI).**
The gateway as a whole is not built yet. This page covers one part of it: how
a gateway session learns which OS user is calling it, and the small bridge
program an MCP client runs.

## What exists in this part

- `fhirctl gateway bridge`. The MCP client runs it by absolute path as the
  agent's OS user. It takes no arguments and reads no environment variable.
  It connects to the gateway's Unix socket and copies bytes both ways. Only
  bytes from the gateway reach its standard output; its own errors go to
  standard error. Given any argument, it exits with code 2. When the gateway
  service cannot be reached, it exits with code 1 and says so.
- The socket side. For each connection, the gateway asks the kernel which
  user ID is on the other end (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on
  macOS, the same option `getpeereid` reads). It refuses a caller it cannot
  identify, a caller running as the gateway's own user, and a user the signed
  policy does not map to an agent. The reason is logged by the gateway. The
  client only sees the connection close, so nothing but MCP bytes ever reaches
  it.
- The `sudo` launcher identity. The gateway trusts `SUDO_UID` only when the
  host-check record is valid and names the `sudo` launcher, when its real and
  effective user IDs are both the gateway user, and when `SUDO_UID` is a plain
  number naming a mapped agent that is not the gateway user. With the socket
  launcher, `SUDO_UID` is never read.
- The launcher argument check. Through the launcher, the gateway accepts only
  the fixed arguments `gateway --stdio`. `--dev`, `--config` and any patient,
  binding or agent argument are refused by name, and so is any `FHIRCTL_`
  variable. Error messages name the argument or variable, never its value.
  Before it starts the gateway, the launcher changes to `/` and turns off core
  files.
- Windows. Every gateway mode, `doctor`, `install` and `bridge` exit with code
  2 and the message "fhirctl gateway is not supported on Windows in this
  release...". `gateway init` and `gateway keygen` keep working on Windows,
  and so do all other fhirctl commands.
- macOS is a preview. The gateway and `doctor` will print "macOS support is a
  preview: startup checks are not yet tested with separate users on macOS".
- Service unit templates for systemd and launchd, in `deploy/`. See
  `deploy/README.md`.

## How far this was tested

- Tested with real calls, as one OS user, on macOS (the developer laptop):
  the socket server reading real peer credentials from a real bridge process,
  the bridge copying bytes, the same-user refusal, and the bridge binary
  refusing arguments. To test the accept path with one user, the test makes
  the server believe it runs as a different user ID. The peer credential read
  itself is the real kernel call.
- Tested only with a fake OS view: every `sudo` launcher decision (host-check
  record, real and effective user, `SUDO_UID` parsing, unmapped users), every
  socket refusal other than the same-user one, the launcher argument check,
  and the launcher's change to `/` and core file limit. The real calls behind
  them are exercised once, as one user.
- Tested only as logic: the Windows refusal on Linux and macOS. The binary
  test for Windows runs only on the Windows CI job.
- Written but not yet run: the tests with real, separate OS users (build tag
  `multiuser`). The GitHub Actions job `multiuser` creates the users on a
  Linux runner and runs them. It is marked non-blocking (`continue-on-error`)
  until every gateway part is merged. Nothing in this part has been run on
  Linux, Ubuntu or RHEL, or with real separate users.
- Not tested: the service unit templates under systemd or launchd. Their text
  is checked by a unit test only.

## Not in this part yet

- The command that serves MCP on the socket (`gateway --socket` in the unit
  templates) and `gateway --stdio`. They come with the gateway core.
- Reading the host-check record and the signed policy. This part takes them
  through two small interfaces, so `install` and the policy code can supply
  them.
- Writing, starting and removing the service units (`install`,
  `install --uninstall`), and `doctor` reporting whether the service runs.
- Choosing the socket path at install time. Today it is built into the binary
  (`/var/run/fhirctl/gateway.sock`). A different path needs a build with
  `-ldflags "-X github.com/Nirmitee-tech/fhirctl/internal/launch.SocketPath=PATH"`.
