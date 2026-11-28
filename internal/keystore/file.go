package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
)

// DefaultIterations is the PBKDF2-SHA256 work factor for new files, the
// OWASP 2023 recommendation.
const DefaultIterations = 600_000

const maxIterations = 10_000_000

// ErrBadPassphrase means the file could not be decrypted: the passphrase is
// wrong or the file was changed.
var ErrBadPassphrase = errors.New("keystore file could not be decrypted: wrong passphrase or the file was changed")

// File keeps all secrets in one file, encrypted with AES-256-GCM under a key
// derived from Passphrase with PBKDF2-SHA256 and a random salt. Every save
// uses a fresh salt and nonce and replaces the file atomically at mode 0600.
//
// What it protects: the secrets at rest, against anyone who can read the file
// but does not know the passphrase. GCM also detects any change to the file.
//
// What it does not protect: the passphrase sits in an environment variable,
// which other processes of the same user (and root) can read, and shell
// history may record it. A weak passphrase can be guessed offline; PBKDF2
// only slows that down. Two fhirctl processes saving at the same moment can
// lose one write; there is no lock across processes.
type File struct {
	Path       string
	Passphrase []byte
	Iterations int // for new saves; 0 means DefaultIterations

	mu sync.Mutex
}

type fileFormat struct {
	Version int    `json:"v"`
	KDF     string `json:"kdf"`
	Iter    int    `json:"iter"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Data    []byte `json:"ct"`
}

func fileAD(iter int) []byte {
	return []byte("fhirctl-keystore-v1|pbkdf2-sha256|" + strconv.Itoa(iter))
}

func (f *File) aead(salt []byte, iter int) (cipher.AEAD, error) {
	if len(f.Passphrase) == 0 {
		return nil, fmt.Errorf("keystore passphrase is empty; set %s", PassphraseEnv)
	}
	key, err := pbkdf2.Key(sha256.New, string(f.Passphrase), salt, iter, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (f *File) load() (map[string][]byte, error) {
	fi, err := os.Stat(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("keystore file %s has mode %v, readable by other users; run chmod 600 on it", f.Path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, err
	}
	var ff fileFormat
	if err := json.Unmarshal(raw, &ff); err != nil || ff.Version != 1 || ff.KDF != "pbkdf2-sha256" {
		return nil, fmt.Errorf("keystore file %s is not in a format this version reads", f.Path)
	}
	if ff.Iter < 1 || ff.Iter > maxIterations || len(ff.Salt) < 16 {
		return nil, ErrBadPassphrase
	}
	a, err := f.aead(ff.Salt, ff.Iter)
	if err != nil {
		return nil, err
	}
	if len(ff.Nonce) != a.NonceSize() {
		return nil, ErrBadPassphrase
	}
	plain, err := a.Open(nil, ff.Nonce, ff.Data, fileAD(ff.Iter))
	if err != nil {
		return nil, ErrBadPassphrase
	}
	defer clear(plain)
	m := map[string][]byte{}
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, fmt.Errorf("keystore file %s decrypted but its contents are unreadable: %w", f.Path, err)
	}
	return m, nil
}

func (f *File) save(m map[string][]byte) error {
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	defer clear(plain)
	return f.write(plain)
}

// write seals plain and replaces the file with it atomically.
func (f *File) write(plain []byte) error {
	iter := f.Iterations
	if iter == 0 {
		iter = DefaultIterations
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	a, err := f.aead(salt, iter)
	if err != nil {
		return err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := a.Seal(nil, nonce, plain, fileAD(iter))
	out, err := json.Marshal(fileFormat{Version: 1, KDF: "pbkdf2-sha256", Iter: iter, Salt: salt, Nonce: nonce, Data: ct})
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keystore-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}

func wipe(m map[string][]byte) {
	for _, v := range m {
		clear(v)
	}
}

// Get implements Keystore.
func (f *File) Get(name string) ([]byte, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return nil, err
	}
	v, ok := m[name]
	if !ok {
		wipe(m)
		return nil, ErrNotFound
	}
	out := append([]byte(nil), v...)
	wipe(m)
	return out, nil
}

// Set implements Keystore.
func (f *File) Set(name string, secret []byte) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return err
	}
	defer wipe(m)
	m[name] = append([]byte(nil), secret...)
	return f.save(m)
}

// Delete implements Keystore.
func (f *File) Delete(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.load()
	if err != nil {
		return err
	}
	defer wipe(m)
	if _, ok := m[name]; !ok {
		return nil
	}
	delete(m, name)
	return f.save(m)
}
