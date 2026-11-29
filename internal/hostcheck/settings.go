package hostcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"time"
)

// SettingsFormat is the format string of the host settings file.
const SettingsFormat = "fhirctl.gateway-host.v1"

// Settings are the parts of the deployment that the host checks read: who the
// users are, which launcher runs the gateway, which files are protected or
// secret, and how the upstream is reached. They live in their own file next
// to gateway.json until the gateway config gains these fields.
type Settings struct {
	Format               string      `json:"format"`
	AgentUser            string      `json:"agent_user"`
	GatewayUser          string      `json:"gateway_user"`
	AdminUser            string      `json:"admin_user"`
	ApproverUsers        []string    `json:"approver_users,omitempty"`
	Launcher             string      `json:"launcher"` // "socket" or "sudo"
	LauncherPath         string      `json:"launcher_path,omitempty"`
	TrustedSudoUsers     []Reasoned  `json:"trusted_sudo_users,omitempty"`
	ExtraForbiddenGroups []string    `json:"extra_forbidden_groups,omitempty"`
	HostCheckFile        string      `json:"host_check_file"`
	HostCheckMaxAge      string      `json:"host_check_max_age,omitempty"` // Go duration, default 168h, at most 720h
	ProtectedPaths       []string    `json:"protected_paths,omitempty"`    // R-V46 write-protected
	SecretFiles          []string    `json:"secret_files,omitempty"`       // R-V46 secret, owned by the gateway user
	PersonKeyFiles       []PersonKey `json:"person_key_files,omitempty"`   // binder and revoker keys (milestone 1)
	DataFiles            []string    `json:"data_files,omitempty"`         // R-V42
	SecretEnv            []string    `json:"secret_env,omitempty"`         // always refused (R-V46 rule 6)
	ContainerSockets     []string    `json:"container_sockets,omitempty"`
	Upstream             Upstream    `json:"upstream"`
	// Files the gateway reads when it serves outside --dev. They are
	// optional here so doctor and install work before they exist; the serve
	// and inboxd commands require them.
	StateDir        string      `json:"state_dir,omitempty"`
	PolicyFile      string      `json:"policy_file,omitempty"`      // the signature is PolicyFile + ".sig"
	AttestationFile string      `json:"attestation_file,omitempty"` // from fhirctl gateway attest
	Log             LogSettings `json:"log,omitempty"`
}

// LogSettings name the files of the signed log. Only inboxd opens the log,
// the second store and the audit key; sessions read only the HMAC key.
type LogSettings struct {
	File        string `json:"file,omitempty"`
	SecondStore string `json:"second_store,omitempty"`
	AuditKey    string `json:"audit_key,omitempty"` // hex Ed25519 private key, a secret
	HMACKey     string `json:"hmac_key,omitempty"`  // hex HMAC key, a secret
	LogID       string `json:"log_id,omitempty"`    // default "default"
	// Syslog is an extra copy of every log line: tls://host:port, or tcp://,
	// udp:// or unix:// on this machine only. SyslogCA is the CA for tls://.
	Syslog   string `json:"syslog,omitempty"`
	SyslogCA string `json:"syslog_ca,omitempty"`
	// FreeFloor is the least free space, in bytes, on the log's volume for a
	// new session to start. Default 1 GiB.
	FreeFloor int64 `json:"free_floor,omitempty"`
}

// Reasoned is a value with the admin's reason for it.
type Reasoned struct {
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// PersonKey is a person's private key file and the OS user who owns it.
type PersonKey struct {
	Path  string `json:"path"`
	Owner string `json:"owner"`
}

// Upstream says how the gateway reaches the FHIR server.
type Upstream struct {
	Reach           string      `json:"reach"` // "authenticated" or "socket"
	BaseURL         string      `json:"base_url"`
	Socket          string      `json:"socket,omitempty"`
	ProbeTypes      []string    `json:"probe_types,omitempty"` // resource types readable by any agent; default Patient
	Proxy           string      `json:"proxy,omitempty"`
	TLS             UpstreamTLS `json:"tls"`
	OffhostAllow    []Reasoned  `json:"offhost_allow,omitempty"`
	ContainerRanges []string    `json:"container_ranges,omitempty"`
	ContainerNames  []string    `json:"container_names,omitempty"`
	IgnoreFHIRPorts []PortNote  `json:"ignore_fhir_ports,omitempty"`
	BridgeTargets   []string    `json:"bridge_targets,omitempty"` // host:port pairs recorded for R-V55 test 4
}

// UpstreamTLS holds the pin and the client certificate.
type UpstreamTLS struct {
	CAFile       string   `json:"ca_file,omitempty"`
	CASHA256     string   `json:"ca_sha256,omitempty"`
	SPKISHA256   []string `json:"spki_sha256,omitempty"`
	ClientCert   string   `json:"client_cert,omitempty"`
	ClientKey    string   `json:"client_key,omitempty"`
	ClientCAFile string   `json:"client_ca_file,omitempty"` // the CA that issues gateway client certificates
	// CredentialFile holds the bearer token the gateway sends upstream. It
	// is a secret owned by the gateway user and never read from the
	// environment.
	CredentialFile string   `json:"credential_file,omitempty"`
	LocalKeyFiles  []string `json:"local_key_files,omitempty"`
	KeysOffHost    bool     `json:"keys_off_host,omitempty"`
	KeyOwner       string   `json:"key_owner,omitempty"`
}

// PortNote is a port with the admin's reason.
type PortNote struct {
	Port   int    `json:"port"`
	Reason string `json:"reason"`
}

// ParseSettings reads and checks a host settings file. Unknown fields are
// refused so a typo is never ignored.
func ParseSettings(data []byte) (*Settings, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Settings
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("host settings: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("host settings: extra data after the settings object")
	}
	return &s, s.validate()
}

func (s *Settings) validate() error {
	bad := func(f string, a ...any) error { return fmt.Errorf("host settings: "+f, a...) }
	if s.Format != SettingsFormat {
		return bad("format must be %q, got %q", SettingsFormat, s.Format)
	}
	if s.AgentUser == "" || s.GatewayUser == "" || s.AdminUser == "" {
		return bad("agent_user, gateway_user and admin_user are all required")
	}
	switch s.Launcher {
	case "socket":
	case "sudo":
		if !filepath.IsAbs(s.LauncherPath) {
			return bad("launcher sudo needs launcher_path, an absolute path")
		}
	default:
		return bad("launcher must be \"socket\" or \"sudo\", got %q", s.Launcher)
	}
	if !filepath.IsAbs(s.HostCheckFile) {
		return bad("host_check_file must be an absolute path")
	}
	if _, err := s.maxAge(); err != nil {
		return err
	}
	for _, r := range append(append([]Reasoned{}, s.TrustedSudoUsers...), s.Upstream.OffhostAllow...) {
		if r.Value == "" || r.Reason == "" {
			return bad("every trusted_sudo_users and offhost_allow entry needs a value and a reason")
		}
	}
	for _, p := range s.Upstream.IgnoreFHIRPorts {
		if p.Port <= 0 || p.Port > 65535 || p.Reason == "" {
			return bad("every ignore_fhir_ports entry needs a port and a reason")
		}
	}
	for _, c := range s.Upstream.ContainerRanges {
		if _, _, err := net.ParseCIDR(c); err != nil {
			return bad("container_ranges entry %q is not a CIDR range", c)
		}
	}
	for _, p := range []string{s.StateDir, s.PolicyFile, s.AttestationFile, s.Log.File, s.Log.SecondStore, s.Log.AuditKey, s.Log.HMACKey, s.Upstream.TLS.CredentialFile} {
		if p != "" && !filepath.IsAbs(p) {
			return bad("%s must be an absolute path", p)
		}
	}
	u := s.Upstream
	switch u.Reach {
	case "authenticated":
		pu, err := url.Parse(u.BaseURL)
		if err != nil || pu.Host == "" {
			return bad("upstream.base_url %q is not a URL", u.BaseURL)
		}
		if pu.Scheme == "http+unix" {
			return bad("upstream.base_url uses http+unix, which is accepted only with reach socket")
		}
	case "socket":
		if !filepath.IsAbs(u.Socket) {
			return bad("upstream.socket must be an absolute path")
		}
		if pu, err := url.Parse(u.BaseURL); err != nil || pu.Scheme != "http+unix" {
			return bad("with reach socket, upstream.base_url must use the http+unix scheme")
		}
	default:
		return bad("upstream.reach must be \"authenticated\" or \"socket\", got %q", u.Reach)
	}
	return nil
}

const (
	defaultMaxAge = 7 * 24 * time.Hour
	limitMaxAge   = 30 * 24 * time.Hour
	warnBefore    = 48 * time.Hour
)

func (s *Settings) maxAge() (time.Duration, error) {
	if s.HostCheckMaxAge == "" {
		return defaultMaxAge, nil
	}
	d, err := time.ParseDuration(s.HostCheckMaxAge)
	if err != nil || d <= 0 || d > limitMaxAge {
		return 0, fmt.Errorf("host settings: host_check_max_age must be a duration up to 720h (30 days), got %q", s.HostCheckMaxAge)
	}
	return d, nil
}

func (s *Settings) probeTypes() []string {
	if len(s.Upstream.ProbeTypes) == 0 {
		return []string{"Patient"}
	}
	return s.Upstream.ProbeTypes
}
