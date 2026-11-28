//go:build gatewayfake

package main

// This file is built only with -tags gatewayfake, for the one-user binary
// test of the full gateway. It is never part of a release binary: a release
// build lists no gatewayfake tag in `go version -m fhirctl`. It stands in for
// separate OS users so one test user can run inboxd, `serve --socket` and the
// bridge, outside --dev:
//
//   - the host checks read a made-up host from FHIRCTL_GATEWAYFAKE/fake.json;
//   - the socket server sees the test user as the agent user named there;
//   - inboxd sees files in the two inboxes as written by a stand-in member
//     of the inbox groups, and the test user's own group as both groups.
//
// None of this is a security control. What it proves is the wiring, not the
// OS calls; the multi-user CI job runs the parts with real users.

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/gwlog"
	"github.com/Nirmitee-tech/fhirctl/internal/gwrun"
	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview/osviewfake"
	"github.com/Nirmitee-tech/fhirctl/internal/inboxd"
	"github.com/Nirmitee-tech/fhirctl/internal/launch"
)

// fakeSpec is fake.json.
type fakeSpec struct {
	Host      *osviewfake.OS `json:"host"`
	AgentUID  int            `json:"agent_uid"`
	AgentUser string         `json:"agent_user"`
	WriterUID int            `json:"writer_uid"`
}

// launcherAllowedEnv lets the fake host's folder through the launcher check
// in this test build only.
var launcherAllowedEnv = []string{"FHIRCTL_GATEWAYFAKE"}

func gatewaySeams() (gwrun.Seams, string, error) {
	dir := os.Getenv("FHIRCTL_GATEWAYFAKE")
	if dir == "" {
		return gwrun.Seams{}, "", errors.New("this is a gatewayfake test build; set FHIRCTL_GATEWAYFAKE")
	}
	b, err := os.ReadFile(filepath.Join(dir, "fake.json"))
	if err != nil {
		return gwrun.Seams{}, "", err
	}
	var f fakeSpec
	if err := json.Unmarshal(b, &f); err != nil || f.Host == nil {
		return gwrun.Seams{}, "", errors.New("fake.json is not a fake host")
	}
	return gwrun.Seams{Host: f.Host, Launch: fakeLaunch{launch.RealOS(), f}, Inbox: fakeInbox{inboxd.NewOS(), f},
		Log: gwlog.RealOS{}}, dir, nil
}

// fakeLaunch reports the test user, on the other end of a socket, as the
// agent user.
type fakeLaunch struct {
	launch.OS
	f fakeSpec
}

func (l fakeLaunch) PeerUID(c net.Conn) (int, error) {
	uid, err := l.OS.PeerUID(c)
	if err == nil && uid == os.Getuid() {
		return l.f.AgentUID, nil
	}
	return uid, err
}

func (l fakeLaunch) Username(uid int) (string, error) {
	if uid == l.f.AgentUID {
		return l.f.AgentUser, nil
	}
	return l.OS.Username(uid)
}

// fakeInbox maps the test user's own group to both inbox groups and shows
// files in the inboxes as written by the stand-in writer.
type fakeInbox struct {
	inboxd.OS
	f fakeSpec
}

func (i fakeInbox) GroupID(string) (int, error)           { return os.Getgid(), nil }
func (i fakeInbox) ProcessHasGroup(gid int) (bool, error) { return gid == os.Getgid(), nil }
func (i fakeInbox) IsMember(uid int, _ string) (bool, error) {
	return uid == i.f.WriterUID, nil
}

func inInbox(p string) bool {
	d := filepath.Base(filepath.Dir(p))
	return (d == "bindings" || d == "revoke") && filepath.Base(filepath.Dir(filepath.Dir(p))) == "inbox" && !strings.HasPrefix(filepath.Base(p), ".")
}

func (i fakeInbox) remap(p string, st inboxd.Stat) inboxd.Stat {
	if inInbox(p) && st.UID == os.Getuid() {
		st.UID = i.f.WriterUID
	}
	return st
}

func (i fakeInbox) Lstat(p string) (inboxd.Stat, error) {
	st, err := i.OS.Lstat(p)
	return i.remap(p, st), err
}

func (i fakeInbox) OpenRead(p string, limit int64) (inboxd.Stat, []byte, error) {
	st, b, err := i.OS.OpenRead(p, limit)
	return i.remap(p, st), b, err
}
