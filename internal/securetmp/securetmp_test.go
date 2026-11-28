package securetmp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Planted PHI strings; none of them may appear in the raw file.
var phi = []string{"Jane Q Testpatient", "123-45-6789", "MRN-77001234", "1961-04-02", "jane.testpatient@example.org"}

func record(i int) []byte {
	return fmt.Appendf(nil, `{"resourceType":"Patient","id":"p%d","name":[{"text":"%s"}],"identifier":[{"value":"%s"},{"value":"%s"}],"birthDate":"%s","telecom":[{"value":"%s"}]}`,
		i, phi[0], phi[1], phi[2], phi[3], phi[4])
}

func newStore(t testing.TB) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func writeN(t testing.TB, s *Store, name string, n int) {
	t.Helper()
	w, err := s.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := w.Write(record(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func readAll(s *Store, name string) (int, error) {
	r, err := s.Open(name)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	n := 0
	for {
		rec, err := r.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if !bytes.Equal(rec, record(n)) {
			return n, fmt.Errorf("record %d differs", n)
		}
		n++
	}
}

func heapNow() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// TestRoundTripMemoryFlat writes and reads 100k records (about 22 MB of
// plaintext) and checks the live heap stays under 4 MB above the start at
// every sample. It does not call t.Parallel: other tests allocating at the
// same time would make the heap reading meaningless. Go runs it before the
// parallel tests start.
func TestRoundTripMemoryFlat(t *testing.T) {
	const n = 100_000
	const limit = 4 << 20
	s := newStore(t)
	base := heapNow()
	var peak uint64
	sample := func() {
		if h := heapNow(); h > base && h-base > peak {
			peak = h - base
		}
	}
	w, err := s.Create("Patient.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for i := 0; i < n; i++ {
		rec := record(i)
		total += len(rec) + 1
		if err := w.Write(rec); err != nil {
			t.Fatal(err)
		}
		if i%10_000 == 0 {
			sample()
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := s.Open("Patient.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	got := 0
	for {
		rec, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rec, record(got)) {
			t.Fatalf("record %d differs", got)
		}
		got++
		if got%10_000 == 0 {
			sample()
		}
	}
	_ = r.Close()
	if got != n {
		t.Fatalf("read %d records, want %d", got, n)
	}
	t.Logf("plaintext %d bytes, peak live heap growth %d bytes", total, peak)
	if peak > limit {
		t.Fatalf("heap grew %d bytes while streaming %d bytes; want under %d", peak, total, limit)
	}
}

func TestNoPlaintextOnDisk(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	writeN(t, s, "Patient.ndjson", 2000)
	raw, err := os.ReadFile(filepath.Join(s.Dir(), "Patient.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(phi, "resourceType", "Patient") {
		if bytes.Contains(raw, []byte(p)) {
			t.Errorf("plaintext %q found on disk", p)
		}
	}
	// Walk the whole folder too, in case anything else was written.
	entries, _ := os.ReadDir(s.Dir())
	if len(entries) != 1 {
		t.Fatalf("store folder has %d files, want 1", len(entries))
	}
	fi, _ := os.Stat(filepath.Join(s.Dir(), "Patient.ndjson"))
	di, _ := os.Stat(s.Dir())
	if runtime.GOOS != "windows" && (fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700) {
		t.Fatalf("file mode %v, folder mode %v", fi.Mode().Perm(), di.Mode().Perm())
	}
}

// chunks returns the byte offsets of each chunk header in a file.
func chunks(t *testing.T, raw []byte) []int {
	t.Helper()
	var offs []int
	for p := len(magic) + idSize; p < len(raw); {
		offs = append(offs, p)
		p += 4 + nonceSize + int(binary.BigEndian.Uint32(raw[p:]))
	}
	return offs
}

func tamper(t *testing.T, edit func(raw []byte, offs []int) []byte) error {
	t.Helper()
	s := newStore(t)
	writeN(t, s, "f", 2000) // about 400 KB, several chunks
	p := filepath.Join(s.Dir(), "f")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	offs := chunks(t, raw)
	if len(offs) < 3 {
		t.Fatalf("only %d chunks", len(offs))
	}
	if err := os.WriteFile(p, edit(raw, offs), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = readAll(s, "f")
	return err
}

func TestTamperDetected(t *testing.T) {
	t.Parallel()
	cases := map[string]func(raw []byte, offs []int) []byte{
		"flipped ciphertext byte": func(raw []byte, offs []int) []byte {
			raw[offs[1]+4+nonceSize+10] ^= 1
			return raw
		},
		"flipped nonce byte": func(raw []byte, offs []int) []byte {
			raw[offs[0]+4] ^= 1
			return raw
		},
		"flipped file ID": func(raw []byte, offs []int) []byte {
			raw[len(magic)] ^= 1
			return raw
		},
		"swapped chunks 0 and 1": func(raw []byte, offs []int) []byte {
			head := raw[:offs[0]]
			c0, c1, rest := raw[offs[0]:offs[1]], raw[offs[1]:offs[2]], raw[offs[2]:]
			return bytes.Join([][]byte{head, c1, c0, rest}, nil)
		},
		"dropped middle chunk": func(raw []byte, offs []int) []byte {
			return append(append([]byte{}, raw[:offs[1]]...), raw[offs[2]:]...)
		},
		"truncated before last chunk": func(raw []byte, offs []int) []byte {
			return raw[:offs[len(offs)-1]]
		},
		"truncated inside a chunk": func(raw []byte, offs []int) []byte {
			return raw[:len(raw)-5]
		},
		"truncated inside a header": func(raw []byte, offs []int) []byte {
			return raw[:offs[1]+2]
		},
		"duplicated last chunk": func(raw []byte, offs []int) []byte {
			return append(raw, raw[offs[len(offs)-1]:]...)
		},
		"trailing garbage": func(raw []byte, offs []int) []byte {
			return append(raw, 'x')
		},
		"huge length": func(raw []byte, offs []int) []byte {
			binary.BigEndian.PutUint32(raw[offs[0]:], 1<<31)
			return raw
		},
		"tiny length": func(raw []byte, offs []int) []byte {
			binary.BigEndian.PutUint32(raw[offs[0]:], 3)
			return raw
		},
		"bad magic": func(raw []byte, offs []int) []byte {
			raw[0] = 'X'
			return raw
		},
		"header only": func(raw []byte, offs []int) []byte {
			return raw[:offs[0]]
		},
		"cut inside file ID": func(raw []byte, offs []int) []byte {
			return raw[:len(magic)+3]
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := tamper(t, edit); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("got %v, want ErrCorrupt", err)
			}
		})
	}
}

func TestChunkFromOtherFileRejected(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	writeN(t, s, "a", 10)
	writeN(t, s, "b", 10)
	a, _ := os.ReadFile(filepath.Join(s.Dir(), "a"))
	// Same key, same name slot, but file b's bytes under name a.
	b, _ := os.ReadFile(filepath.Join(s.Dir(), "b"))
	if err := os.WriteFile(filepath.Join(s.Dir(), "a"), append(a[:len(magic)+idSize:len(magic)+idSize], b[len(magic)+idSize:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(s, "a"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("spliced chunk accepted: %v", err)
	}
	// A whole file renamed to another name is refused too: the name is bound.
	if err := os.Rename(filepath.Join(s.Dir(), "b"), filepath.Join(s.Dir(), "c")); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(s, "c"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("renamed file accepted: %v", err)
	}
}

func TestWrongKeyFails(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	writeN(t, s, "f", 100)
	other := newStore(t)
	raw, _ := os.ReadFile(filepath.Join(s.Dir(), "f"))
	if err := os.WriteFile(filepath.Join(other.Dir(), "f"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(other, "f"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong key: %v", err)
	}
	// A key differing in one bit also fails.
	k := bytes.Clone(s.key)
	k[0] ^= 1
	other.setKey(k)
	if _, err := readAll(other, "f"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("one-bit key change: %v", err)
	}
}

func TestCloseWipesKeyAndDeletesFiles(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	writeN(t, s, "f", 10)
	key := s.key // same backing array
	if bytes.Equal(key, make([]byte, 32)) {
		t.Fatal("key is all zero before close")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, make([]byte, 32)) {
		t.Fatal("key bytes not wiped")
	}
	if _, err := os.Stat(s.Dir()); !os.IsNotExist(err) {
		t.Fatalf("folder still there: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := s.Create("x"); !errors.Is(err, ErrClosed) {
		t.Fatalf("create after close: %v", err)
	}
	if _, err := s.Open("f"); !errors.Is(err, ErrClosed) {
		t.Fatalf("open after close: %v", err)
	}
}

func TestEdgeCases(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	// Empty file round-trips.
	writeN(t, s, "empty", 0)
	if n, err := readAll(s, "empty"); n != 0 || err != nil {
		t.Fatalf("empty: n=%d err=%v", n, err)
	}
	// A record bigger than a chunk, a trailing newline, and an empty record.
	w, _ := s.Create("big")
	big := []byte(`{"x":"` + strings.Repeat("a", 3*ChunkSize) + `"}`)
	for _, rec := range [][]byte{[]byte(`{"a":1}` + "\n"), big, {}} {
		if err := w.Write(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Write([]byte("a\nb")); err == nil {
		t.Fatal("record with inner newline accepted")
	}
	if err := w.Close(); err != nil || w.Close() != nil {
		t.Fatal("close", err)
	}
	if err := w.Write([]byte("x")); err == nil {
		t.Fatal("write after close accepted")
	}
	r, _ := s.Open("big")
	var got [][]byte
	for {
		rec, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, bytes.Clone(rec))
	}
	if _, err := r.Next(); err != io.EOF {
		t.Fatalf("Next after EOF: %v", err)
	}
	_ = r.Close()
	if len(got) != 3 || string(got[0]) != `{"a":1}` || !bytes.Equal(got[1], big) || len(got[2]) != 0 {
		t.Fatalf("got %d records", len(got))
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "../x"} {
		if _, err := s.Create(bad); err == nil {
			t.Errorf("Create(%q) accepted", bad)
		}
		if _, err := s.Open(bad); err == nil {
			t.Errorf("Open(%q) accepted", bad)
		}
	}
	if _, err := s.Open("missing"); err == nil {
		t.Fatal("missing file opened")
	}
	if _, err := New(filepath.Join(s.Dir(), "big", "no")); err == nil {
		t.Fatal("store under a file accepted")
	}
}

// TestChunkWithoutRecordEnd seals a chunk that lacks a final newline, which
// the writer never does, and checks the reader refuses it.
func TestChunkWithoutRecordEnd(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	w, _ := s.Create("f")
	w.buf = append(w.buf, "no-newline"...)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(s, "f"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v", err)
	}
}

func BenchmarkWriteRead(b *testing.B) {
	s := newStore(b)
	rec := record(1)
	const per = 10_000
	b.SetBytes(int64(per * (len(rec) + 1)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		w, err := s.Create("bench")
		if err != nil {
			b.Fatal(err)
		}
		for j := 0; j < per; j++ {
			if err := w.Write(rec); err != nil {
				b.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			b.Fatal(err)
		}
		r, err := s.Open("bench")
		if err != nil {
			b.Fatal(err)
		}
		for {
			if _, err := r.Next(); err == io.EOF {
				break
			} else if err != nil {
				b.Fatal(err)
			}
		}
		_ = r.Close()
	}
}
