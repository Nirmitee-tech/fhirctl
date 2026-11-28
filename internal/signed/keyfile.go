package signed

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"unicode/utf8"
)

// KeyFormat is the format string of a passphrase-protected key file.
const KeyFormat = "fhirctl.key.v1"

// Iterations is the PBKDF2-SHA256 round count used for new key files, and
// the lowest count accepted when opening one.
const Iterations = 600_000

// kdfRounds is Iterations everywhere except this package's own tests, which
// lower it in TestMain to stay fast. Nothing outside the package can change it.
var kdfRounds = Iterations

// MinPassphrase is the shortest passphrase accepted for a new key, in
// characters.
const MinPassphrase = 12

// Key file errors.
var (
	ErrUnprotected   = errors.New("key file is not passphrase-protected")
	ErrWrongPass     = errors.New("wrong passphrase, or the key file was changed")
	ErrWeakPass      = fmt.Errorf("passphrase must be at least %d characters", MinPassphrase)
	ErrOpenToOthers  = errors.New("key file can be read by other users")
	ErrNotAKeyFile   = errors.New("not a fhirctl signing key file")
	ErrKeyFileFormat = errors.New("key file could not be read")
)

// KeyFile is a private key sealed under a passphrase. The public part and
// the person it belongs to are readable without the passphrase.
type KeyFile struct {
	Format     string `json:"format"`
	Role       string `json:"role"`
	PersonID   string `json:"person_id"`
	KeyID      string `json:"key_id"`
	PublicKey  string `json:"public_key"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Sealed     string `json:"sealed"`
}

// Roles a key file can carry.
const (
	RoleAdmin  = "admin"
	RolePerson = "person"
)

func gcm(pass []byte, salt []byte, iter int) (cipher.AEAD, error) {
	k, err := pbkdf2.Key(sha256.New, string(pass), salt, iter, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// CheckPassphrase refuses a passphrase that is too short or not text.
func CheckPassphrase(pass []byte) error {
	if !utf8.Valid(pass) || utf8.RuneCount(pass) < MinPassphrase {
		return ErrWeakPass
	}
	return nil
}

// NewKey makes a key pair and seals the private key under pass. rnd is the
// randomness source (crypto/rand when nil).
func NewKey(role, personID string, pass []byte, rnd io.Reader) ([]byte, ed25519.PublicKey, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	if role != RoleAdmin && role != RolePerson {
		return nil, nil, fmt.Errorf("unknown key role %q", role)
	}
	if err := CheckPassphrase(pass); err != nil {
		return nil, nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rnd)
	if err != nil {
		return nil, nil, err
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rnd, salt); err != nil {
		return nil, nil, err
	}
	aead, _ := gcm(pass, salt, kdfRounds) // fixed sizes: cannot fail
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rnd, nonce); err != nil {
		return nil, nil, err
	}
	id := KeyID(pub)
	kf := KeyFile{
		Format: KeyFormat, Role: role, PersonID: personID, KeyID: id,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		KDF:       "pbkdf2-sha256", Iterations: kdfRounds,
		Salt:   base64.StdEncoding.EncodeToString(salt),
		Nonce:  base64.StdEncoding.EncodeToString(nonce),
		Sealed: base64.StdEncoding.EncodeToString(aead.Seal(nil, nonce, priv.Seed(), []byte(id))),
	}
	out, _ := json.MarshalIndent(kf, "", "  ")
	return append(out, '\n'), pub, nil
}

// ReadKeyFile parses the public part of a key file. It refuses a file with
// no passphrase protection, including the raw keys `fhirctl audit keygen`
// writes.
func ReadKeyFile(data []byte) (*KeyFile, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return nil, fmt.Errorf("%w: %w (a raw key, such as an audit key, cannot sign gateway files)", ErrNotAKeyFile, ErrUnprotected)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var kf KeyFile
	if err := dec.Decode(&kf); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyFileFormat, err)
	}
	if kf.Format != KeyFormat {
		return nil, fmt.Errorf("%w: format %q", ErrNotAKeyFile, kf.Format)
	}
	if kf.KDF == "" || kf.Sealed == "" {
		return nil, ErrUnprotected
	}
	if kf.KDF != "pbkdf2-sha256" || kf.Iterations < kdfRounds {
		return nil, fmt.Errorf("%w: needs pbkdf2-sha256 with at least %d rounds", ErrUnprotected, kdfRounds)
	}
	pub, err := base64.StdEncoding.DecodeString(kf.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || KeyID(pub) != kf.KeyID {
		return nil, fmt.Errorf("%w: public key and key ID do not match", ErrKeyFileFormat)
	}
	return &kf, nil
}

// Open unseals the private key with pass.
func (kf *KeyFile) Open(pass []byte) (ed25519.PrivateKey, error) {
	salt, err1 := base64.StdEncoding.DecodeString(kf.Salt)
	nonce, err2 := base64.StdEncoding.DecodeString(kf.Nonce)
	sealed, err3 := base64.StdEncoding.DecodeString(kf.Sealed)
	if err := errors.Join(err1, err2, err3); err != nil || len(salt) < 16 || len(nonce) != 12 || kf.Iterations < kdfRounds {
		return nil, fmt.Errorf("%w: salt, nonce, rounds or sealed key is not valid", ErrKeyFileFormat)
	}
	aead, _ := gcm(pass, salt, kf.Iterations) // sizes checked above: cannot fail
	seed, err := aead.Open(nil, nonce, sealed, []byte(kf.KeyID))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrWrongPass
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if KeyID(priv.Public().(ed25519.PublicKey)) != kf.KeyID {
		return nil, ErrWrongPass
	}
	return priv, nil
}

// CheckMode refuses a key file that users other than the owner can read or
// change. Callers skip it on Windows, where these mode bits mean nothing.
func CheckMode(m fs.FileMode) error {
	if m.Perm()&0o077 != 0 {
		return fmt.Errorf("%w (mode %v); run chmod 600 on it", ErrOpenToOthers, m.Perm())
	}
	return nil
}
