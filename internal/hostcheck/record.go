package hostcheck

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/signed"
)

// Record is the payload of the host-check record, host-check.json, signed by
// the admin key as type fhirctl.hostcheck.v1. install writes it as root;
// the gateway and doctor check it without privilege by comparing metadata
// (they cannot read the sudo files' contents).
type Record struct {
	DeploymentID       string              `json:"deployment_id"`
	HostID             string              `json:"host_id"`
	Time               time.Time           `json:"time"`
	Launcher           string              `json:"launcher"`
	LauncherPath       string              `json:"launcher_path,omitempty"`
	AgentUser          string              `json:"agent_user"`
	AgentUID           int                 `json:"agent_uid"`
	GatewayUser        string              `json:"gateway_user"`
	GatewayUID         int                 `json:"gateway_uid"`
	AdminUser          string              `json:"admin_user"`
	AdminUID           int                 `json:"admin_uid"`
	ApproverUIDs       map[string]int      `json:"approver_uids,omitempty"`
	AgentGroups        []int               `json:"agent_groups"`
	SudoRules          []string            `json:"sudo_rules"`
	SudoersDMode       uint32              `json:"sudoers_d_mode"`
	SudoFiles          []SudoFile          `json:"sudo_files"`
	SudoDirs           map[string][]string `json:"sudo_dirs"`
	Binary             SudoFile            `json:"binary"`
	LauncherFile       *SudoFile           `json:"launcher_file,omitempty"`
	SecretFiles        []string            `json:"secret_files,omitempty"`
	GatewaySudoHolders []string            `json:"gateway_sudo_holders,omitempty"`
	TrustedSudoUsers   []Reasoned          `json:"trusted_sudo_users,omitempty"`
	SkippedSystemUsers int                 `json:"skipped_system_users,omitempty"`
	ContainerSockets   []string            `json:"container_sockets,omitempty"`
	ProbeForms         []string            `json:"probe_forms,omitempty"`
	Result             string              `json:"result"`
}

// Sign returns the signed host-check file.
func (r *Record) Sign(priv ed25519.PrivateKey) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return signed.Sign(priv, signed.TypeHostCheck, r.DeploymentID, b)
}

func (e *env) fileMeta(p string, hash bool) (SudoFile, error) {
	fi, err := e.o.Lstat(p)
	if err != nil {
		return SudoFile{}, err
	}
	m := SudoFile{Path: p, Size: fi.Size, ModTime: fi.ModTime.UnixNano(), CTime: fi.CTime.UnixNano(), Inode: fi.Inode}
	if hash {
		b, err := e.o.ReadFile(p)
		if err != nil {
			return SudoFile{}, err
		}
		h := sha256.Sum256(b)
		m.SHA256 = hex.EncodeToString(h[:])
	}
	return m, nil
}

// verifyRecord checks the host-check record against this host, the config
// and the current users, groups and sudo files. It returns fatal problems and
// warnings. A stale record is fatal: it refuses new sessions.
func (c *Checker) verifyRecord(e *env, now time.Time) (problems, warnings []string) {
	p := c.Settings.HostCheckFile
	data, err := e.o.ReadFile(p)
	if err != nil {
		return []string{fmt.Sprintf("There is no readable host-check record at %s (%v). Run: sudo fhirctl gateway install", p, err)}, nil
	}
	payload, _, err := signed.Verify(data, signed.Expect{Type: signed.TypeHostCheck, DeploymentID: c.Config.DeploymentID, KeyIDs: []string{c.Config.AdminKeySHA256}})
	if err != nil {
		return []string{fmt.Sprintf("The host-check record %s does not verify (%v). Rerun sudo fhirctl gateway install.", p, err)}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var r Record
	if err := dec.Decode(&r); err != nil {
		return []string{fmt.Sprintf("The host-check record %s could not be read (%v).", p, err)}, nil
	}
	mismatch := func(what string) {
		problems = append(problems, fmt.Sprintf("The host-check record does not match this host: %s. Rerun sudo fhirctl gateway install after checking the change.", what))
	}
	if id, err := e.hostID(); err != nil || id != r.HostID {
		mismatch("it was made on another host")
	}
	if r.Launcher != c.Settings.Launcher {
		mismatch(fmt.Sprintf("it names the %s launcher, the settings name %s", r.Launcher, c.Settings.Launcher))
	}
	if r.AgentUID != e.agent.UID || r.GatewayUID != e.gateway.UID || r.AdminUID != e.admin.UID || r.AgentUser != c.Settings.AgentUser || r.GatewayUser != c.Settings.GatewayUser {
		mismatch("the agent, gateway or admin user changed")
	}
	if !slices.Equal(r.AgentGroups, e.agentGIDList) {
		mismatch(fmt.Sprintf("the agent user's groups changed (recorded %v, now %v)", r.AgentGroups, e.agentGIDList))
	}
	for _, f := range r.SudoFiles {
		now, err := e.fileMeta(f.Path, false)
		if err != nil || now.Size != f.Size || now.ModTime != f.ModTime || now.CTime != f.CTime || now.Inode != f.Inode {
			mismatch(f.Path + " changed")
		}
	}
	for d, names := range r.SudoDirs {
		now, err := e.o.ReadDirNames(d)
		if err != nil || !slices.Equal(now, names) {
			mismatch("the file list of " + d + " changed")
		}
	}
	if fi, err := e.o.Lstat("/etc/sudoers.d"); err == nil && uint32(fi.Mode.Perm()) != r.SudoersDMode {
		mismatch("the mode of /etc/sudoers.d changed")
	}
	if exe, err := e.o.Executable(); err == nil {
		if m, err := e.fileMeta(exe, true); err != nil || m.SHA256 != r.Binary.SHA256 {
			mismatch("the fhirctl binary differs from the one install checked")
		}
	}
	maxAge, _ := c.Settings.maxAge()
	age := now.Sub(r.Time)
	switch {
	case age > maxAge:
		problems = append(problems, fmt.Sprintf("The host-check record is %s old, past the %s limit. New sessions are refused. Rerun sudo fhirctl gateway install.", age.Round(time.Hour), maxAge))
	case age > maxAge-warnBefore:
		warnings = append(warnings, fmt.Sprintf("The host-check record is %s old and goes stale at %s. Rerun sudo fhirctl gateway install soon.", age.Round(time.Hour), maxAge))
	}
	return problems, warnings
}

func modeString(fi fs.FileMode) string { return fmt.Sprintf("%04o", uint32(fi.Perm())) }

func (e *env) secretMeta(p string) string {
	fi, err := e.o.Lstat(path.Clean(p))
	if err != nil {
		return p + " missing"
	}
	return fmt.Sprintf("%s owner=%d mode=%s", p, fi.UID, modeString(fi.Mode))
}
