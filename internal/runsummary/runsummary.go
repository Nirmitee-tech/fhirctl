// Package runsummary writes and checks run-summary.json: what a run did, which
// servers it talked to and the SHA-256 of each file it left in a folder. With an
// Ed25519 audit key the summary is signed.
//
// A summary proves that the listed files are the ones the key holder's run saw.
// It does not prove that a server stored the data, or that the files are correct.
package runsummary

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SchemaVersion is the version of the file layout.
const SchemaVersion = 1

// File names the summary uses or skips.
const (
	FileName       = "run-summary.json"
	ImportFileName = "import-summary.json"
	CheckpointName = ".fhirctl-checkpoint.json"
	// ExportStateName is the incremental-export state (see transfer.StateFile).
	// It changes on every run, so it is bookkeeping, not output.
	ExportStateName = ".fhirctl-export-state.json"
)

// File is one output file with its size and SHA-256.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Summary is the content of run-summary.json. It holds counts and file hashes
// only, never resource content.
type Summary struct {
	SchemaVersion  int              `json:"schemaVersion"`
	ToolVersion    string           `json:"toolVersion"`
	Command        string           `json:"command"`
	Started        time.Time        `json:"started"`
	Ended          time.Time        `json:"ended"`
	Source         string           `json:"source,omitempty"`
	Target         string           `json:"target,omitempty"`
	Counts         map[string]int64 `json:"counts"` // resources per type; empty for import, which does not count by type
	Written        int64            `json:"written"`
	Skipped        int64            `json:"skipped"`
	Rejected       int64            `json:"rejected"`
	BadLines       int64            `json:"badLines"`
	Files          []File           `json:"files"`
	KeyFingerprint string           `json:"keyFingerprint,omitempty"`
	Signature      string           `json:"signature,omitempty"`
}

// CleanURL keeps the scheme, host and path of a server URL and drops any
// user name, password, query string and fragment, so no secret lands in the file.
func CleanURL(s string) string {
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "" // unreadable: record nothing rather than risk a secret
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// excluded reports whether a file in the folder is outside the summary: the
// summaries themselves, the import checkpoint, the export state and the
// per-run error files.
func excluded(name string) bool {
	return name == FileName || name == ImportFileName || name == CheckpointName || name == ExportStateName || strings.HasSuffix(name, ".errors.ndjson")
}

// HashDir lists every regular file directly in dir, except the excluded ones,
// with its size and SHA-256, sorted by name.
func HashDir(dir string) ([]File, error) {
	names, err := listDir(dir)
	if err != nil {
		return nil, err
	}
	files := make([]File, 0, len(names))
	for _, n := range names {
		f, err := hashFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}

func listDir(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() && !excluded(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func hashFile(path string) (File, error) {
	f, err := os.Open(path)
	if err != nil {
		return File{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return File{}, err
	}
	return File{Name: filepath.Base(path), Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// Canonical returns the bytes that are signed: compact JSON of the summary with
// the signature field empty. encoding/json writes struct fields in a fixed order
// and map keys sorted, so the same summary always gives the same bytes.
func (s *Summary) Canonical() ([]byte, error) {
	c := *s
	c.Signature = ""
	return json.Marshal(&c)
}

// Fingerprint is the hex SHA-256 of a public key.
func Fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// Sign sets the key fingerprint and the signature.
func (s *Summary) Sign(priv ed25519.PrivateKey) error {
	s.KeyFingerprint = Fingerprint(priv.Public().(ed25519.PublicKey))
	b, err := s.Canonical()
	if err != nil {
		return err
	}
	s.Signature = hex.EncodeToString(ed25519.Sign(priv, b))
	return nil
}

// Write saves the summary at path with permission 0600.
func Write(path string, s *Summary) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600) // WriteFile keeps the mode of a file that already existed
}

// Read loads a summary. Unknown fields are refused, because they would sit
// outside the signed bytes.
func Read(path string) (*Summary, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var s Summary
	if err := d.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s is not a fhirctl run summary: %w", filepath.Base(path), err)
	}
	return &s, nil
}

// CheckSignature checks that the summary was signed by the key pub.
func (s *Summary) CheckSignature(pub ed25519.PublicKey) error {
	if s.Signature == "" {
		return errors.New("the summary is not signed. Run with --audit-key to sign it")
	}
	if s.KeyFingerprint != Fingerprint(pub) {
		return errors.New("the summary was signed with a different key than this .pub file")
	}
	sig, err := hex.DecodeString(s.Signature)
	if err != nil {
		return errors.New("the signature is not hex")
	}
	b, err := s.Canonical()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, b, sig) {
		return errors.New("the signature does not match. The summary was changed after it was signed")
	}
	return nil
}

// Report lists the files that do not match the summary.
type Report struct {
	Changed []string // listed, present, but size or hash differs
	Missing []string // listed, not in the folder
	Extra   []string // in the folder, not listed
}

// OK is true when every file matches.
func (r Report) OK() bool { return len(r.Changed)+len(r.Missing)+len(r.Extra) == 0 }

// CheckFiles re-hashes each listed file in dir and finds unlisted files.
func (s *Summary) CheckFiles(dir string) (Report, error) {
	var r Report
	listed := map[string]bool{}
	for _, f := range s.Files {
		listed[f.Name] = true
		// A listed name must be a plain file name in dir, never a path.
		if f.Name != filepath.Base(f.Name) || f.Name == "." || f.Name == ".." {
			r.Changed = append(r.Changed, f.Name)
			continue
		}
		got, err := hashFile(filepath.Join(dir, f.Name))
		switch {
		case errors.Is(err, os.ErrNotExist):
			r.Missing = append(r.Missing, f.Name)
		case err != nil:
			return r, err
		case got.Size != f.Size || got.SHA256 != f.SHA256:
			r.Changed = append(r.Changed, f.Name)
		}
	}
	names, err := listDir(dir)
	if err != nil {
		return r, err
	}
	for _, n := range names {
		if !listed[n] {
			r.Extra = append(r.Extra, n)
		}
	}
	return r, nil
}

// Verify reads the summary at path, checks its signature against pub and
// checks the files in the summary's folder.
func Verify(path string, pub ed25519.PublicKey) (Report, error) {
	s, err := Read(path)
	if err != nil {
		return Report{}, err
	}
	if err := s.CheckSignature(pub); err != nil {
		return Report{}, err
	}
	return s.CheckFiles(filepath.Dir(path))
}

// LoadPrivateKey reads a hex Ed25519 private key made by 'fhirctl audit keygen'.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	k, err := loadHex(path, ed25519.PrivateKeySize)
	if err != nil {
		return nil, errors.New("audit key is not a fhirctl key. Make one with 'fhirctl audit keygen <name>'")
	}
	return ed25519.PrivateKey(k), nil
}

// LoadPublicKey reads a hex Ed25519 public key (.pub file).
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	k, err := loadHex(path, ed25519.PublicKeySize)
	if err != nil {
		return nil, errors.New("public key file is not a fhirctl .pub file. Use the .pub file from 'fhirctl audit keygen'")
	}
	return ed25519.PublicKey(k), nil
}

func loadHex(path string, size int) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != size {
		return nil, errors.New("bad key")
	}
	return k, nil
}
