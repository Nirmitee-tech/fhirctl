package hostcheck

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
)

// ForbiddenGroups are the groups the agent user must not hold (R-N1). This
// is a list of known groups, not proof that no other route exists.
var ForbiddenGroups = []string{"admin", "wheel", "sudo", "root", "docker", "podman", "lxd", "incus-admin", "libvirt", "disk", "adm"}

// InboxGroups are the fhirctl groups the agent user must not hold.
var InboxGroups = []string{"fhirctl-approvers", "fhirctl-binders", "fhirctl-revokers"}

// env is one run of the checks: the system view and the users it is about.
type env struct {
	ctx             context.Context
	o               osview.OS
	s               *Settings
	agent, gateway  osview.User
	admin           osview.User
	agentGIDs       map[int]bool
	agentGroupNames map[string]bool
	agentGIDList    []int
	uidNames        map[int]string
}

// idGroups reads a user's groups with /usr/bin/id -G and -Gn by absolute
// path. On macOS this asks Directory Services; /etc/group is never parsed.
func idGroups(ctx context.Context, o osview.OS, user string) ([]int, []string, error) {
	r1 := o.Run(ctx, "/usr/bin/id", "-G", user)
	r2 := o.Run(ctx, "/usr/bin/id", "-Gn", user)
	if r1.Err != nil || r1.Exit != 0 || r2.Err != nil || r2.Exit != 0 {
		return nil, nil, fmt.Errorf("could not read the groups of %s with /usr/bin/id", user)
	}
	var gids []int
	for _, f := range strings.Fields(string(r1.Stdout)) {
		g, err := strconv.ParseInt(f, 10, 64)
		if err != nil {
			return nil, nil, fmt.Errorf("/usr/bin/id -G %s printed %q, which is not a group ID", user, f)
		}
		gids = append(gids, int(int32(g))) // macOS prints nobody's group -2 as 4294967294
	}
	names := strings.Fields(string(r2.Stdout))
	if len(names) != len(gids) {
		return nil, nil, fmt.Errorf("/usr/bin/id printed %d group IDs but %d names for %s", len(gids), len(names), user)
	}
	return gids, names, nil
}

// macMember asks Directory Services whether user is in group, by
// /usr/sbin/dseditgroup -o checkmember. Measured on macOS 26.5 (28 Nov 2026):
// exit 0 for a member, 67 for "NOT a member", 64 with "Group not found." for
// a group that does not exist. Anything else fails closed.
func macMember(ctx context.Context, o osview.OS, user, group string) (bool, error) {
	r := o.Run(ctx, "/usr/sbin/dseditgroup", "-o", "checkmember", "-m", user, group)
	switch {
	case r.Err != nil:
		return false, fmt.Errorf("could not run /usr/sbin/dseditgroup: %v", r.Err)
	case r.Exit == 0:
		return true, nil
	case r.Exit == 67:
		return false, nil
	case r.Exit == 64 && (bytes.Contains(r.Stdout, []byte("Group not found")) || bytes.Contains(r.Stderr, []byte("Group not found"))):
		return false, nil
	}
	return false, fmt.Errorf("/usr/sbin/dseditgroup -o checkmember -m %s %s exited %d: %s", user, group, r.Exit, strings.TrimSpace(string(r.Stdout)+string(r.Stderr)))
}

// groupGID looks a group's ID up with getent (Linux).
func groupGID(ctx context.Context, o osview.OS, group string) (int, bool) {
	r := o.Run(ctx, "/usr/bin/getent", "group", group)
	if r.Err != nil || r.Exit != 0 {
		return 0, false
	}
	f := strings.Split(strings.TrimSpace(string(r.Stdout)), ":")
	if len(f) < 3 {
		return 0, false
	}
	g, err := strconv.Atoi(f[2])
	return g, err == nil
}

// checkAgentGroups is R-V1 check 1 and the group rules of R-N1. It looks
// only at the agent user's own membership. It never asks who else is in a
// group, so an admin group holding root and the human user passes.
func (e *env) checkAgentGroups() (problems []string) {
	groups := append(append(append([]string{}, ForbiddenGroups...), e.s.ExtraForbiddenGroups...), InboxGroups...)
	switch e.o.GOOS() {
	case "darwin":
		for _, g := range groups {
			in, err := macMember(e.ctx, e.o, e.s.AgentUser, g)
			if err != nil {
				problems = append(problems, err.Error())
			} else if in {
				problems = append(problems, groupFix(e.o.GOOS(), e.s.AgentUser, g))
			}
		}
	default:
		for _, g := range groups {
			if e.agentGroupNames[g] {
				problems = append(problems, groupFix(e.o.GOOS(), e.s.AgentUser, g))
				continue
			}
			// A forbidden group that shares its ID with an allowed name is
			// still caught by the numeric ID.
			if gid, ok := groupGID(e.ctx, e.o, g); ok && e.agentGIDs[gid] {
				problems = append(problems, fmt.Sprintf("The agent user %s holds group ID %d, which is the ID of %s under another name. Give %s its own group ID, then remove the agent user from it.", e.s.AgentUser, gid, g, g))
			}
		}
	}
	return problems
}

func groupFix(goos, user, group string) string {
	cmd := fmt.Sprintf("gpasswd -d %s %s", user, group)
	if goos == "darwin" {
		cmd = fmt.Sprintf("dseditgroup -o edit -d %s -t user %s", user, group)
	}
	return fmt.Sprintf("The agent user %s is in the group %s. Remove it (%s), log the agent user out, then rerun install.", user, group, cmd)
}

// checkInboxMembers checks that the admin and gateway users are members of
// fhirctl-binders and fhirctl-revokers (R-P10).
func (e *env) checkInboxMembers() (problems []string) {
	for _, u := range []string{e.s.AdminUser, e.s.GatewayUser} {
		for _, g := range []string{"fhirctl-binders", "fhirctl-revokers"} {
			var in bool
			var err error
			if e.o.GOOS() == "darwin" {
				in, err = macMember(e.ctx, e.o, u, g)
			} else {
				var names []string
				_, names, err = idGroups(e.ctx, e.o, u)
				for _, n := range names {
					in = in || n == g
				}
			}
			if err != nil {
				problems = append(problems, err.Error())
			} else if !in {
				problems = append(problems, fmt.Sprintf("The user %s is not in the group %s. Add it, then restart its services.", u, g))
			}
		}
	}
	return problems
}

func sortedInts(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
