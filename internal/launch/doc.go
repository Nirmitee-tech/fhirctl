// Package launch holds the two ways a gateway session learns who its caller
// is, and the small programs around them:
//
//   - the socket bridge (fhirctl gateway bridge), which the MCP client runs as
//     the agent user and which only copies bytes between stdio and the
//     gateway's Unix socket;
//   - the socket server accept loop, which reads the peer's user ID from the
//     kernel (SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS, the option that
//     getpeereid reads) and turns it into a gwcore.Caller;
//   - the sudo launcher identity, which trusts SUDO_UID only under the
//     conditions of R-V5 (the host-check record names the sudo launcher, the
//     real and effective user are the gateway user, the caller is a mapped
//     agent);
//   - the fixed argument and environment check for the launcher (R-V3), and
//     the process preparation done before exec;
//   - the Windows refusal and the macOS preview notice (R-P2).
//
// Every operating system call goes through the OS interface. The real
// implementation is RealOS. Fast tests use a fake defined only in test files,
// so it can never reach a release binary.
//
// The gateway is a preview and must not be used with patient data (PHI).
package launch
