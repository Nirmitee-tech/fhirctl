package hostcheck

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// R-V58: no container runtime for the agent user. The startup form checks
// metadata only: a known socket fails when the agent user owns it, or can
// search every folder on its path and write it. The connect test from an
// agent-user child (install, as root) is not built yet; see the feature doc.

// resolve follows every symlink on p through the OS view.
func (e *env) resolve(p string) (string, error) {
	for depth := 0; depth < 16; depth++ {
		changed := false
		for _, c := range components(p) {
			fi, err := e.o.Lstat(c)
			if err != nil {
				return "", err
			}
			if fi.Mode&fs.ModeSymlink != 0 {
				t := fi.Link
				if !path.IsAbs(t) {
					t = path.Join(path.Dir(c), t)
				}
				p = path.Join(t, strings.TrimPrefix(p, c))
				changed = true
				break
			}
		}
		if !changed {
			return path.Clean(p), nil
		}
	}
	return "", fmt.Errorf("too many symlinks under %s", p)
}

// agentReaches reports whether the agent user owns the socket or can search
// every folder above it and write it (R-V46 rule 2).
func (e *env) agentReaches(p string) (bool, error) {
	real, err := e.resolve(p)
	if err != nil {
		return false, err
	}
	comps := components(real)
	for i, c := range comps {
		fi, err := e.o.Lstat(c)
		if err != nil {
			return false, err
		}
		acl, err := e.acl(c, fi)
		if err != nil {
			return false, err
		}
		if i == len(comps)-1 {
			return fi.UID == e.agent.UID || e.agentCan(fi, acl, bitW), nil
		}
		if !e.agentCan(fi, acl, bitX) {
			return false, nil
		}
	}
	return false, nil
}

// runtimeSockets lists the known container runtime sockets that exist.
func (e *env) runtimeSockets() []string {
	var cands []string
	users, _ := e.localUsers()
	names := make([]string, 0, len(users))
	for n := range users {
		names = append(names, n)
	}
	sort.Strings(names)
	if e.o.GOOS() == "darwin" {
		cands = append(cands, "/var/run/docker.sock")
		for _, n := range names {
			u, err := e.o.LookupUser(n)
			if err != nil || !path.IsAbs(u.Home) {
				continue
			}
			cands = append(cands, path.Join(u.Home, ".docker/run/docker.sock"), path.Join(u.Home, ".orbstack/run/docker.sock"))
			if ds, err := e.o.ReadDirNames(path.Join(u.Home, ".colima")); err == nil {
				for _, d := range ds {
					cands = append(cands, path.Join(u.Home, ".colima", d, "docker.sock"), path.Join(u.Home, ".colima", d, "containerd.sock"))
				}
			}
		}
	} else {
		cands = append(cands, "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock")
		uids := map[int]bool{}
		for _, uid := range users {
			uids[uid] = true
		}
		for _, uid := range sortedInts(uids) {
			cands = append(cands, fmt.Sprintf("/run/user/%d/docker.sock", uid), fmt.Sprintf("/run/user/%d/podman/podman.sock", uid))
		}
	}
	cands = append(cands, e.s.ContainerSockets...)
	var out []string
	for _, c := range cands {
		if _, err := e.o.Lstat(c); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// containerRuntime is R-V58 rules 2 and 3 (rule 1, the groups, is part of
// the group check). It returns the problems and the sockets it looked at.
func (e *env) containerRuntime(ls []listener) (problems, seen []string) {
	for _, s := range e.runtimeSockets() {
		reach, err := e.agentReaches(s)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("Could not check the container runtime socket %s (%v).", s, err))
		case reach:
			problems = append(problems, fmt.Sprintf("The agent user can use the container runtime socket %s. Quit that runtime in the agent account, or close the socket to the agent user (R-V58).", s))
		}
		seen = append(seen, fmt.Sprintf("%s reachable=%v", s, reach))
	}
	for _, p := range dockerPorts(e.ctx, ls) {
		problems = append(problems, fmt.Sprintf("The loopback port %d answers as the Docker API. Turn off the Docker TCP listener (R-V58).", p))
	}
	return problems, seen
}
