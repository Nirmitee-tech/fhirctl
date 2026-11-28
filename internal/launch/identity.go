package launch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

// Launcher types, as named in the host-check record and in gwcore.Caller.
const (
	LauncherSocket = "socket"
	LauncherSudo   = "sudo"
)

// Agents answers whether an OS user name is mapped to an agent in the signed
// policy. The policy package supplies it; this package never reads a policy.
type Agents interface {
	IsAgent(username string) bool
}

// HostCheck returns the launcher type named in the host-check record. It must
// return an error when the record is missing, unsigned, stale or for another
// host. The install and doctor packages supply it.
type HostCheck interface {
	LauncherType() (string, error)
}

// ErrIdentity wraps every refusal to identify a caller.
var ErrIdentity = errors.New("caller refused")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrIdentity, fmt.Sprintf(format, a...))
}

// checkCaller applies the rules shared by both launchers: the caller is not
// the gateway's own user, has a user name, and is mapped to an agent.
func checkCaller(v OS, agents Agents, uid, gatewayUID int, launcher string) (gwcore.Caller, error) {
	if uid < 0 {
		return gwcore.Caller{}, refuse("the caller's user ID is unknown")
	}
	if uid == gatewayUID {
		return gwcore.Caller{}, refuse("the caller runs as the gateway's own user (ID %d); the agent must run as a separate OS user", uid)
	}
	name, err := v.Username(uid)
	if err != nil || name == "" {
		return gwcore.Caller{}, refuse("no user name for user ID %d", uid)
	}
	if agents == nil || !agents.IsAgent(name) {
		return gwcore.Caller{}, refuse("user %s (ID %d) is not mapped to an agent in the signed policy", name, uid)
	}
	return gwcore.Caller{UID: uid, Username: name, Launcher: launcher}, nil
}

// ConnIdentity is the identity of one socket connection, read from the
// kernel's peer credentials. It never reads SUDO_UID or anything the client
// sends.
type ConnIdentity struct {
	OS     OS
	Agents Agents
	Conn   net.Conn
}

// Caller implements gwcore.IdentitySource.
func (c ConnIdentity) Caller(ctx context.Context) (gwcore.Caller, error) {
	if err := ctx.Err(); err != nil {
		return gwcore.Caller{}, err
	}
	uid, err := c.OS.PeerUID(c.Conn)
	if err != nil {
		return gwcore.Caller{}, refuse("cannot read the peer credentials of the connection: %v", err)
	}
	return checkCaller(c.OS, c.Agents, uid, c.OS.Geteuid(), LauncherSocket)
}

// SudoIdentity is the identity under the sudo launcher (R-V5). SUDO_UID is
// trusted only when the host-check record is valid and names the sudo
// launcher, the real and effective user IDs are both the gateway user, and
// SUDO_UID names a mapped agent that is not the gateway user. The parent
// process is never inspected.
type SudoIdentity struct {
	OS         OS
	HostCheck  HostCheck
	Agents     Agents
	GatewayUID int
}

// Caller implements gwcore.IdentitySource.
func (s SudoIdentity) Caller(ctx context.Context) (gwcore.Caller, error) {
	if err := ctx.Err(); err != nil {
		return gwcore.Caller{}, err
	}
	if s.HostCheck == nil {
		return gwcore.Caller{}, refuse("no host-check record; run sudo fhirctl gateway install")
	}
	lt, err := s.HostCheck.LauncherType()
	if err != nil {
		return gwcore.Caller{}, refuse("the host-check record is not valid (%v); run sudo fhirctl gateway install", err)
	}
	if lt != LauncherSudo {
		return gwcore.Caller{}, refuse("the host-check record names the %q launcher, so SUDO_UID is ignored", lt)
	}
	if r, e := s.OS.Getuid(), s.OS.Geteuid(); r != s.GatewayUID || e != s.GatewayUID {
		return gwcore.Caller{}, refuse("the gateway must run as the gateway user (ID %d), but runs with real ID %d and effective ID %d", s.GatewayUID, r, e)
	}
	raw, ok := s.OS.Getenv("SUDO_UID")
	if !ok {
		return gwcore.Caller{}, refuse("SUDO_UID is not set; start the gateway through its sudo launcher rule")
	}
	uid, err := ParseUID(raw)
	if err != nil {
		return gwcore.Caller{}, refuse("SUDO_UID is not a user ID: %v", err)
	}
	return checkCaller(s.OS, s.Agents, uid, s.GatewayUID, LauncherSudo)
}

// ParseUID accepts only a plain decimal user ID: digits, no sign, no spaces,
// no leading zero (except "0"), at most 4294967294.
func ParseUID(s string) (int, error) {
	if s == "" || len(s) > 10 {
		return -1, errors.New("empty or too long")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1, errors.New("only digits are allowed")
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return -1, errors.New("leading zero")
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0xFFFFFFFF {
		return -1, errors.New("out of range")
	}
	return int(n), nil
}
