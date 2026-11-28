// Package securetmp is an encrypted temporary store for NDJSON records.
//
// Each Store makes a private folder (0700) and a random AES-256 key that lives
// only in memory. Records are grouped into chunks of about ChunkSize bytes and
// each chunk is sealed with AES-256-GCM under a fresh random nonce. The
// additional data of every chunk binds the store's file ID, the file name, the
// chunk index and a "last chunk" flag, so the reader detects a changed byte,
// chunks swapped or moved between files, a wrong key, and a file cut short.
//
// What it protects: record contents on disk while a copy runs, and after the
// process dies, since the key never touches disk.
//
// What it does not protect: record lengths and counts are roughly visible from
// chunk sizes; the key is readable from process memory (or a core dump or swap)
// while the store is open; Go may leave copies of plaintext records in freed
// heap memory, which clear() cannot reach; and Close cannot remove files if the
// process is killed first (the files stay encrypted and unreadable, but take
// space until the temp folder is cleaned).
package securetmp

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ChunkSize is the target plaintext size of one chunk. A single record larger
// than this gets a chunk of its own.
const ChunkSize = 64 << 10

// maxChunk caps the ciphertext length read from a chunk header, so a damaged
// header cannot make the reader allocate gigabytes before the GCM check.
const maxChunk = 64 << 20

var magic = [8]byte{'F', 'C', 'S', 'T', 'M', 'P', '0', '1'}

const (
	nonceSize = 12
	idSize    = 16
)

// ErrCorrupt means a file failed authentication: it was changed, reordered,
// cut short, or written under a different key.
var ErrCorrupt = errors.New("encrypted temp file failed verification")

// ErrClosed means the store was already closed.
var ErrClosed = errors.New("encrypted temp store is closed")

// Store holds the key and the folder of encrypted files.
type Store struct {
	mu     sync.Mutex
	key    []byte
	aead   cipher.AEAD
	dir    string
	closed bool
}

// New makes a store in a new private folder under parent ("" means the OS temp
// folder) with a fresh random key.
func New(parent string) (*Store, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, "fhirctl-securetmp-")
	if err != nil {
		return nil, fmt.Errorf("create encrypted temp folder: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	s := &Store{dir: dir}
	s.setKey(key)
	return s, nil
}

func (s *Store) setKey(key []byte) {
	s.key = key
	block, _ := aes.NewCipher(key) // cannot fail for a 32-byte key
	s.aead, _ = cipher.NewGCM(block)
}

// Dir returns the store's folder.
func (s *Store) Dir() string { return s.dir }

// Close wipes the key bytes and deletes the folder and every file in it. It is
// safe to call more than once.
//
// The wipe zeroes the key slice this package holds. The AES key schedule
// inside crypto/aes is a separate copy that Go gives us no way to zero; it is
// released to the garbage collector.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	clear(s.key)
	s.key, s.aead = nil, nil
	return os.RemoveAll(s.dir)
}

func (s *Store) path(name string) (string, error) {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("temp file name %q must be a plain file name", name)
	}
	return filepath.Join(s.dir, name), nil
}

func (s *Store) cipher() (cipher.AEAD, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	return s.aead, nil
}

func additional(id []byte, name string, index uint64, last bool) []byte {
	ad := make([]byte, 0, len(magic)+idSize+len(name)+9)
	ad = append(ad, magic[:]...)
	ad = append(ad, id...)
	ad = append(ad, name...)
	ad = binary.BigEndian.AppendUint64(ad, index)
	if last {
		return append(ad, 1)
	}
	return append(ad, 0)
}

// Writer streams records into one encrypted file. It is not safe for
// concurrent use.
type Writer struct {
	f     *os.File
	bw    *bufio.Writer
	aead  cipher.AEAD
	id    []byte
	name  string
	buf   []byte
	index uint64
	done  bool
}

// Create starts a new encrypted file, replacing any file of the same name.
func (s *Store) Create(name string) (*Writer, error) {
	aead, err := s.cipher()
	if err != nil {
		return nil, err
	}
	p, err := s.path(name)
	if err != nil {
		return nil, err
	}
	id := make([]byte, idSize)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	w := &Writer{f: f, bw: bufio.NewWriterSize(f, ChunkSize+1024), aead: aead, id: id, name: name, buf: make([]byte, 0, ChunkSize)}
	if _, err := w.bw.Write(magic[:]); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := w.bw.Write(id); err != nil {
		_ = f.Close()
		return nil, err
	}
	return w, nil
}

// Write adds one record. A trailing newline is added if missing. The record
// must not contain a newline inside it.
func (w *Writer) Write(record []byte) error {
	if w.done {
		return errors.New("write after close")
	}
	rec := bytes.TrimSuffix(record, []byte{'\n'})
	if bytes.IndexByte(rec, '\n') >= 0 {
		return errors.New("record contains a newline; NDJSON records must be one line")
	}
	if len(w.buf) > 0 && len(w.buf)+len(rec)+1 > ChunkSize {
		if err := w.seal(false); err != nil {
			return err
		}
	}
	w.buf = append(w.buf, rec...)
	w.buf = append(w.buf, '\n')
	return nil
}

func (w *Writer) seal(last bool) error {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := w.aead.Seal(nil, nonce, w.buf, additional(w.id, w.name, w.index, last))
	clear(w.buf)
	w.buf = w.buf[:0]
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ct)))
	for _, b := range [][]byte{hdr[:], nonce, ct} {
		if _, err := w.bw.Write(b); err != nil {
			return err
		}
	}
	w.index++
	return nil
}

// Close seals the last chunk (marked as last, so truncation is detectable),
// flushes, syncs and closes the file.
func (w *Writer) Close() error {
	if w.done {
		return nil
	}
	w.done = true
	err := w.seal(true)
	if err == nil {
		err = w.bw.Flush()
	}
	if err == nil {
		err = w.f.Sync()
	}
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Reader streams records back out of one encrypted file. It is not safe for
// concurrent use.
type Reader struct {
	f     *os.File
	br    *bufio.Reader
	aead  cipher.AEAD
	id    []byte
	name  string
	index uint64
	plain []byte
	pos   int
	last  bool
	err   error
}

// Open starts reading an encrypted file.
func (s *Store) Open(name string) (*Reader, error) {
	aead, err := s.cipher()
	if err != nil {
		return nil, err
	}
	p, err := s.path(name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	r := &Reader{f: f, br: bufio.NewReaderSize(f, ChunkSize+1024), aead: aead, name: name, id: make([]byte, idSize)}
	var m [8]byte
	if _, err := io.ReadFull(r.br, m[:]); err != nil || m != magic {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s: not an encrypted temp file", ErrCorrupt, name)
	}
	if _, err := io.ReadFull(r.br, r.id); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s: header cut short", ErrCorrupt, name)
	}
	return r, nil
}

// Next returns the next record without its newline. The slice is only valid
// until the next call. It returns io.EOF after the last record of a complete
// file, and an error wrapping ErrCorrupt if the file fails verification.
func (r *Reader) Next() ([]byte, error) {
	for r.err == nil && r.pos >= len(r.plain) {
		if r.last {
			// Anything after the last chunk means the file was tampered with.
			if _, err := r.br.ReadByte(); err != io.EOF {
				r.err = fmt.Errorf("%w: %s: data after the last chunk", ErrCorrupt, r.name)
			} else {
				r.err = io.EOF
			}
			break
		}
		r.err = r.open()
	}
	if r.err != nil {
		return nil, r.err
	}
	rest := r.plain[r.pos:]
	i := bytes.IndexByte(rest, '\n')
	if i < 0 {
		r.err = fmt.Errorf("%w: %s: chunk %d has no record end", ErrCorrupt, r.name, r.index-1)
		return nil, r.err
	}
	r.pos += i + 1
	return rest[:i], nil
}

func (r *Reader) open() error {
	var hdr [4 + nonceSize]byte
	if _, err := io.ReadFull(r.br, hdr[:]); err != nil {
		return fmt.Errorf("%w: %s: file ends before its last chunk (chunk %d)", ErrCorrupt, r.name, r.index)
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < uint32(r.aead.Overhead()) || n > maxChunk {
		return fmt.Errorf("%w: %s: chunk %d has an impossible length", ErrCorrupt, r.name, r.index)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(r.br, ct); err != nil {
		return fmt.Errorf("%w: %s: chunk %d cut short", ErrCorrupt, r.name, r.index)
	}
	clear(r.plain)
	nonce := hdr[4:]
	// Try as a middle chunk, then as the last chunk. The flag is part of the
	// authenticated data, so an attacker cannot flip it.
	plain, err := r.aead.Open(r.plain[:0], nonce, ct, additional(r.id, r.name, r.index, false))
	if err != nil {
		plain, err = r.aead.Open(r.plain[:0], nonce, ct, additional(r.id, r.name, r.index, true))
		if err != nil {
			return fmt.Errorf("%w: %s: chunk %d failed authentication (changed, moved, or wrong key)", ErrCorrupt, r.name, r.index)
		}
		r.last = true
	}
	r.plain, r.pos = plain, 0
	r.index++
	return nil
}

// Close closes the file and zeroes the reader's plaintext buffer.
func (r *Reader) Close() error {
	clear(r.plain)
	return r.f.Close()
}
