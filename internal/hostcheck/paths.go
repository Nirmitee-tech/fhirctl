package hostcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
)

// R-V46: protected paths and secrets. Both walks use the agent user's group
// list from the OS membership call (never /etc/group). What they prove: what
// modes, owners and ACLs say at the moment of the check. They do not cover
// root, full sudo, backups, or a secret held in another process's memory.

const (
	bitR = 4
	bitW = 2
	bitX = 1
)

// aclEntry is one allow entry. Deny entries are ignored on purpose: the rule
// fails on any allow entry for a name it does not trust, whatever deny entries
// come before it. This is stricter than macOS's own rules.
type aclEntry struct {
	Group bool
	Name  string // macOS: user or group name; Linux: empty
	ID    int    // Linux: numeric ID; macOS: -1
	Read  bool
	Write bool // write, append, add_file, add_subdirectory, delete_child
	Exec  bool // search or execute
	Raw   string
}

var macACLLine = regexp.MustCompile(`^\s*\d+: (user|group):(\S+)( inherited)? (allow|deny) (\S+)`)

// parseMacACL reads the ACL lines that /bin/ls -led prints after the file
// line, for example " 0: group:everyone allow read" (form measured on macOS
// 26.5, 28 Nov 2026).
func parseMacACL(out []byte) []aclEntry {
	var es []aclEntry
	for _, line := range strings.Split(string(out), "\n") {
		m := macACLLine.FindStringSubmatch(line)
		if m == nil || m[4] != "allow" {
			continue
		}
		e := aclEntry{Group: m[1] == "group", Name: m[2], ID: -1, Raw: strings.TrimSpace(line)}
		for _, p := range strings.Split(m[5], ",") {
			switch p {
			case "read", "list":
				e.Read = true
			case "write", "append", "add_file", "add_subdirectory", "delete_child":
				e.Write = true
			case "search", "execute":
				e.Exec = true
			}
		}
		es = append(es, e)
	}
	return es
}

// parsePosixACL reads a Linux system.posix_acl_access value: a 4-byte
// version (2), then 8-byte entries of tag, permissions and ID. Only named
// user (tag 2) and named group (tag 8) entries are returned; the owner, group
// and other entries repeat the mode bits.
func parsePosixACL(b []byte) ([]aclEntry, error) {
	if len(b) < 4 || binary.LittleEndian.Uint32(b) != 2 || (len(b)-4)%8 != 0 {
		return nil, errors.New("unreadable POSIX ACL")
	}
	var es []aclEntry
	for i := 4; i < len(b); i += 8 {
		tag := binary.LittleEndian.Uint16(b[i:])
		perm := binary.LittleEndian.Uint16(b[i+2:])
		id := int(binary.LittleEndian.Uint32(b[i+4:]))
		if tag != 2 && tag != 8 {
			continue
		}
		es = append(es, aclEntry{Group: tag == 8, ID: id, Read: perm&bitR != 0, Write: perm&bitW != 0, Exec: perm&bitX != 0,
			Raw: fmt.Sprintf("%s:%d:%03b", map[bool]string{true: "group", false: "user"}[tag == 8], id, perm)})
	}
	return es, nil
}

// acl reads the allow entries on p. An ACL that cannot be read fails closed.
func (e *env) acl(p string, fi osview.FileInfo) ([]aclEntry, error) {
	switch e.o.GOOS() {
	case "darwin":
		r := e.o.Run(e.ctx, "/bin/ls", "-led", p)
		if r.Err != nil || r.Exit != 0 {
			return nil, fmt.Errorf("could not read the ACL of %s with /bin/ls -led", p)
		}
		return parseMacACL(r.Stdout), nil
	case "linux":
		var es []aclEntry
		names := []string{"system.posix_acl_access"}
		if fi.Mode.IsDir() {
			names = append(names, "system.posix_acl_default")
		}
		for _, n := range names {
			b, err := e.o.Getxattr(p, n)
			if err != nil {
				continue // no ACL set
			}
			more, err := parsePosixACL(b)
			if err != nil {
				return nil, fmt.Errorf("%s on %s: %v", n, p, err)
			}
			es = append(es, more...)
		}
		return es, nil
	}
	return nil, nil
}

// aclAgent reports whether entry names the agent user, one of its groups, or
// everyone.
func (e *env) aclAgent(a aclEntry) bool {
	if a.ID >= 0 {
		if a.Group {
			return e.agentGIDs[a.ID]
		}
		return a.ID == e.agent.UID
	}
	if a.Group {
		return a.Name == "everyone" || e.agentGroupNames[a.Name]
	}
	return a.Name == e.agent.Name
}

// aclTrusted reports whether entry names root or one of the allowed owners.
func (e *env) aclTrusted(a aclEntry, owners map[int]bool) bool {
	if a.Group {
		return false
	}
	if a.ID >= 0 {
		return a.ID == 0 || owners[a.ID]
	}
	if a.Name == "root" {
		return true
	}
	for uid := range owners {
		if n, ok := e.uidNames[uid]; ok && n == a.Name {
			return true
		}
	}
	return false
}

// agentCan reports whether the mode bits or ACL give the agent user bit.
func (e *env) agentCan(fi osview.FileInfo, acl []aclEntry, bit fs.FileMode) bool {
	m := fi.Mode.Perm()
	if fi.UID == e.agent.UID && m&(bit<<6) != 0 || e.agentGIDs[fi.GID] && m&(bit<<3) != 0 || m&bit != 0 {
		return true
	}
	for _, a := range acl {
		if e.aclAgent(a) && (bit == bitR && a.Read || bit == bitW && a.Write || bit == bitX && a.Exec) {
			return true
		}
	}
	return false
}

// writableByOthers names who other than the owner can write fi: the agent
// user, a group it holds, world, or an ACL entry.
func (e *env) writableByOthers(fi osview.FileInfo, acl []aclEntry, owners map[int]bool) string {
	m := fi.Mode.Perm()
	switch {
	case fi.UID == e.agent.UID:
		return "it is owned by the agent user"
	case m&0o002 != 0:
		return "anyone can write it"
	case m&0o020 != 0 && e.agentGIDs[fi.GID]:
		return fmt.Sprintf("group %d, which the agent user holds, can write it", fi.GID)
	}
	for _, a := range acl {
		if a.Write && (e.aclAgent(a) || !e.aclTrusted(a, owners)) {
			return fmt.Sprintf("the ACL entry %q grants write", a.Raw)
		}
	}
	return ""
}

// components lists "/", "/a", "/a/b" ... for an absolute clean path.
func components(p string) []string {
	out := []string{"/"}
	cur := ""
	for _, part := range strings.Split(strings.Trim(p, "/"), "/") {
		if part == "" {
			continue
		}
		cur += "/" + part
		out = append(out, cur)
	}
	return out
}

// writeProtected checks one R-V46 write-protected path. owners are the user
// IDs allowed to own each component (root is always allowed). A symlink
// passes only when root owns it and its target passes. It returns the
// problems found, each naming the path and the fix.
func (e *env) writeProtected(p string, owners map[int]bool) []string {
	return e.writeProtectedDepth(p, owners, 0)
}

func (e *env) writeProtectedDepth(p string, owners map[int]bool, depth int) []string {
	if !path.IsAbs(p) {
		return []string{fmt.Sprintf("%s is not an absolute path. Give the full path in the settings.", p)}
	}
	if depth > 16 {
		return []string{fmt.Sprintf("%s: too many symlinks.", p)}
	}
	p = path.Clean(p)
	for _, c := range components(p) {
		fi, err := e.o.Lstat(c)
		if err != nil {
			return []string{fmt.Sprintf("%s: cannot check %s (%v).", p, c, err)}
		}
		if fi.Mode&fs.ModeSymlink != 0 {
			if fi.UID != 0 {
				return []string{fmt.Sprintf("%s: %s is a symlink not owned by root. Replace it with the real path.", p, c)}
			}
			target := fi.Link
			if !path.IsAbs(target) {
				target = path.Join(path.Dir(c), target)
			}
			return e.writeProtectedDepth(path.Join(target, strings.TrimPrefix(p, c)), owners, depth+1)
		}
		if fi.UID != 0 && !owners[fi.UID] {
			return []string{fmt.Sprintf("%s: %s is owned by user %d. Make root, the admin user or the gateway user its owner.", p, c, fi.UID)}
		}
		acl, err := e.acl(c, fi)
		if err != nil {
			return []string{fmt.Sprintf("%s: %v.", p, err)}
		}
		if why := e.writableByOthers(fi, acl, owners); why != "" {
			return []string{fmt.Sprintf("%s: the agent user could change it, because %s (on %s). Remove that write access.", p, why, c)}
		}
	}
	return nil
}

// secret checks one R-V46 secret file that owner must own and the agent user
// must not be able to read.
func (e *env) secret(p string, owner int, what string) []string {
	if !path.IsAbs(p) {
		return []string{fmt.Sprintf("%s %s is not an absolute path.", what, p)}
	}
	p = path.Clean(p)
	hidden := false // some folder on the path is not searchable by the agent user
	var parent osview.FileInfo
	var parentACL []aclEntry
	comps := components(p)
	for i, c := range comps {
		fi, err := e.o.Lstat(c)
		if errors.Is(err, fs.ErrPermission) && i > 0 {
			// Rule 5: the gateway user cannot see past the folder above.
			if hidden || !e.agentCan(parent, parentACL, bitX) {
				return nil
			}
			return []string{fmt.Sprintf("%s %s: the gateway user cannot see past %s, but the agent user can search it. Close that folder to the agent user, or run install as root.", what, p, comps[i-1])}
		}
		if err != nil {
			return []string{fmt.Sprintf("%s %s: cannot check %s (%v).", what, p, c, err)}
		}
		if fi.Mode&fs.ModeSymlink != 0 {
			return []string{fmt.Sprintf("%s %s: %s is a symlink. A secret's path must have no symlinks; use the real path.", what, p, c)}
		}
		acl, err := e.acl(c, fi)
		if err != nil {
			return []string{fmt.Sprintf("%s %s: %v.", what, p, err)}
		}
		if why := e.writableByOthers(fi, acl, map[int]bool{owner: true, fi.UID: true}); why != "" {
			return []string{fmt.Sprintf("%s %s: the agent user could swap it, because %s (on %s). Remove that access.", what, p, why, c)}
		}
		last := i == len(comps)-1
		if !last {
			if fi.Mode.IsDir() && !e.agentCan(fi, acl, bitX) {
				hidden = true
			}
			parent, parentACL = fi, acl
			continue
		}
		if !fi.Mode.IsRegular() {
			return []string{fmt.Sprintf("%s %s is not a regular file.", what, p)}
		}
		if fi.UID != owner {
			return []string{fmt.Sprintf("%s %s is owned by user %d; it must be owned by user %d. Fix with chown.", what, p, fi.UID, owner)}
		}
		if fi.Nlink != 1 {
			return []string{fmt.Sprintf("%s %s has %d hard links; a second name could sit where the agent can reach it. Remove the other links.", what, p, fi.Nlink)}
		}
		if !hidden && e.agentCan(fi, acl, bitR) {
			return []string{fmt.Sprintf("%s %s can be read by the agent user (mode %v). Run chmod 0600 on it, or close a folder above it.", what, p, fi.Mode.Perm())}
		}
	}
	return nil
}
