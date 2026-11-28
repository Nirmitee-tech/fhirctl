// Package gwcore holds the small interfaces that connect the parts of the
// agent gateway. Each part lives in its own package and depends only on these
// interfaces, so the parts can be built and tested separately.
//
// The gateway is not complete until every part is wired together in
// cmd/fhirctl. See docs/features/policy.md for what exists today.
package gwcore

import (
	"context"
	"time"
)

// Caller is who is on the other end of a gateway session, as established by
// the operating system (peer credentials or a verified sudo caller), never by
// anything the client sends.
type Caller struct {
	UID      int
	Username string
	Launcher string // "socket" or "sudo" or "dev"
}

// IdentitySource establishes the Caller for a new session.
type IdentitySource interface {
	Caller(ctx context.Context) (Caller, error)
}

// Binding is a verified, signed binding: which person an agent acts for and
// which patients it may reach. Produced only by the bindings package after
// signature checks.
type Binding struct {
	ID          string
	Serial      uint64
	Agent       string   // agent OS username the binding covers
	Person      string   // human principal the agent acts for
	Signer      string   // who signed the binding
	PatientRefs []string // allowed patient references, for example "Patient/123"
	NotAfter    time.Time
}

// BindingStore returns the current verified binding for an agent user.
type BindingStore interface {
	Current(agent string) (Binding, error)
}

// RevokeChecker reports whether an agent or binding is revoked. Implementations
// must fail closed: any error means "revoked".
type RevokeChecker interface {
	Revoked(agent, bindingID string) (bool, error)
}

// Heartbeat reports the age of the inbox service heartbeat. Sessions refuse new
// tool calls when it is stale.
type Heartbeat interface {
	Age() (time.Duration, error)
}

// LogRecord is one gateway log entry. PHI values must already be hashed by the
// caller; the log writer never sees plain identifiers.
type LogRecord struct {
	Time      time.Time
	Agent     string
	Person    string
	BindingID string
	Tool      string
	Decision  string            // "allowed", "refused" or "error"
	Reason    string            // plain reason, no PHI
	Fields    map[string]string // hashed values and counts only
}

// LogWriter appends records through the single log writer.
type LogWriter interface {
	Append(ctx context.Context, r LogRecord) error
}

// Upstream is the FHIR server the gateway reads from, after the startup checks
// passed. It returns raw FHIR JSON.
type Upstream interface {
	Search(ctx context.Context, resourceType string, params map[string][]string, fn func(raw []byte) error) (int, error)
	Read(ctx context.Context, resourceType, id string) ([]byte, error)
}

// StartupCheck is one check run by install, doctor and gateway start. A
// failed check with Fatal set stops the gateway outside --dev.
type StartupCheck struct {
	Name    string
	OK      bool
	Fatal   bool
	Message string // what is wrong and how to fix it, in plain words
}

// HostChecker runs the startup checks for the current host and config.
type HostChecker interface {
	Check(ctx context.Context) []StartupCheck
}
