package gwlog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nirmitee-tech/fhirctl/internal/gwcore"
)

func hm(v string) string {
	return HMAC([]byte("0123456789abcdef0123456789abcdef"), "https://fhir.test/r4", v)
}

func TestAppendAndVerify(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	for i := 0; i < 5; i++ {
		mustAppend(t, w, rec("agent-a", "fhir_search", map[string]string{"resource_type": "Observation",
			"patient_hmac": hm("Patient/1"), "hmac_key_id": "k1"}))
	}
	res, err := r.verify()
	if err != nil || res.Records != 5 || res.LastSeq != 5 || res.StoreLast != 5 || res.Removed != nil {
		t.Fatalf("%+v %v", res, err)
	}
	// Reopening continues the same chain.
	w.Close()
	w2 := r.open(t, nil)
	mustAppend(t, w2, rec("agent-a", "fhir_read", nil))
	if res, err := r.verify(); err != nil || res.Records != 6 {
		t.Fatalf("%+v %v", res, err)
	}
	if err := w.Append(context.Background(), rec("a", "x", nil)); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("closed writer: %v", err)
	}
	w.Close() // twice is fine
}

// T24: an edited record, a forged unsigned line, and a cut of the last three
// records all fail verify; the cut is found through the second store.
func TestT24TamperAndCut(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	for i := 0; i < 6; i++ {
		mustAppend(t, w, rec("agent-a", "fhir_search", nil))
	}
	orig, _ := os.ReadFile(r.logPath)
	lines := strings.SplitAfter(strings.TrimSuffix(string(orig), "\n"), "\n")

	edit := strings.Replace(string(orig), `"tool":"fhir_search"`, `"tool":"fhir_readx"`, 1)
	os.WriteFile(r.logPath, []byte(edit), 0o600)
	if _, err := r.verify(); !errors.Is(err, ErrTampered) || !strings.Contains(err.Error(), "record 1") {
		t.Fatalf("edit: %v", err)
	}

	var forged Entry
	json.Unmarshal([]byte(lines[5]), &forged)
	forged.Seq, forged.Prev, forged.Sig = 7, forged.Hash, ""
	b, _ := json.Marshal(forged)
	os.WriteFile(r.logPath, append(orig, append(b, '\n')...), 0o600)
	if _, err := r.verify(); !errors.Is(err, ErrTampered) {
		t.Fatalf("forged: %v", err)
	}

	os.WriteFile(r.logPath, []byte(strings.Join(lines[:3], "")), 0o600)
	_, err := r.verify()
	if !errors.Is(err, ErrTampered) || !strings.Contains(err.Error(), "cut") || !strings.Contains(err.Error(), "up to 6") {
		t.Fatalf("cut: %v", err)
	}

	os.WriteFile(r.logPath, []byte("not json\n"), 0o600)
	if _, err := r.verify(); !errors.Is(err, ErrTampered) {
		t.Fatalf("garbage: %v", err)
	}
	os.WriteFile(r.logPath, nil, 0o600)
	if _, err := r.verify(); !errors.Is(err, ErrTampered) {
		t.Fatalf("empty: %v", err)
	}
	// A reopened writer refuses a log that fails its own check.
	w.Close()
	os.WriteFile(r.logPath, []byte(edit), 0o600)
	if _, err := Open(r.cfg(nil)); !errors.Is(err, ErrTampered) {
		t.Fatalf("open tampered: %v", err)
	}
	os.WriteFile(r.logPath, []byte("x\n"), 0o600)
	if _, err := Open(r.cfg(nil)); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("open garbage: %v", err)
	}
}

func TestVerifySecondStoreRules(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	mustAppend(t, w, rec("a", "t", nil))
	mustAppend(t, w, rec("a", "t", nil))
	good, _ := os.ReadFile(r.store)
	lines := strings.SplitAfter(strings.TrimSuffix(string(good), "\n"), "\n")
	// Unsigned and out-of-sequence store lines are ignored: with only those,
	// verify fails for lack of a valid record.
	var sr StoreRecord
	json.Unmarshal([]byte(lines[0]), &sr)
	sr.Sig = ""
	unsigned, _ := json.Marshal(sr)
	os.WriteFile(r.store, append(append(unsigned, '\n'), lines[1]...), 0o600)
	if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "no valid record") {
		t.Fatalf("unsigned: %v", err)
	}
	// Record 2 missing from the store.
	os.WriteFile(r.store, []byte(lines[0]), 0o600)
	if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "record 2 is not in the second store") {
		t.Fatalf("missing: %v", err)
	}
	// A store hash that differs.
	json.Unmarshal([]byte(lines[1]), &sr)
	sr.Hash = strings.Repeat("0", 64)
	signStore(&sr, r.audit)
	diff, _ := json.Marshal(sr)
	os.WriteFile(r.store, append([]byte(lines[0]), append(diff, '\n')...), 0o600)
	if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("differs: %v", err)
	}
	// A short key is refused.
	if _, err := Verify(VerifyInput{AuditPub: []byte{1}}); err == nil {
		t.Fatal("short key")
	}
	if _, err := Verify(VerifyInput{Log: strings.NewReader("x\n"), Store: strings.NewReader(""), AuditPub: r.auditPub}); !errors.Is(err, ErrTampered) {
		t.Fatalf("bad log: %v", err)
	}
	if _, err := Verify(VerifyInput{Log: strings.NewReader(""), Store: errReader{}, AuditPub: r.auditPub}); err == nil {
		t.Fatal("store read error")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

// T45 and R-C5: a failing second store fails the call, and every later call,
// until the store is back. Nothing is lost: verify passes afterwards.
func TestT45SecondStoreFailure(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	fs := &flakyStore{inner: FileStore{Path: r.store}}
	w := r.open(t, fs)
	mustAppend(t, w, rec("a", "t", nil))
	fs.set(true)
	for i := 0; i < 2; i++ {
		if err := w.Append(context.Background(), rec("a", "t", nil)); !errors.Is(err, ErrWriterDown) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	fs.set(false)
	mustAppend(t, w, rec("a", "t", nil))
	if res, err := r.verify(); err != nil || res.Records != 3 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestBrokenLogFileStopsWriter(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.logPath = r.dir + "/missing-folder/gateway.log"
	w := r.open(t, nil)
	for i := 0; i < 2; i++ {
		if err := w.Append(context.Background(), rec("a", "t", nil)); !errors.Is(err, ErrWriterDown) {
			t.Fatalf("%v", err)
		}
	}
	if _, err := Open(Config{}); err == nil {
		t.Fatal("empty config")
	}
	r2 := newRig(t)
	os.Mkdir(r2.logPath, 0o700)
	if _, err := Open(r2.cfg(nil)); err == nil {
		t.Fatal("log path is a folder")
	}
}

func TestContextCancel(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	gate := make(chan struct{})
	fs := &flakyStore{inner: FileStore{Path: r.store}, block: gate}
	w := r.open(t, fs)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := w.Append(ctx, rec("a", "t", nil)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	// The writer is busy; a second call waits on the send and times out.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	if err := w.Append(ctx2, rec("a", "t", nil)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	close(gate)
}

// Round-robin: a backlog from agent A does not hold agent B's record behind
// all of it.
func TestRoundRobinAcrossAgents(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	gate := make(chan struct{})
	fs := &flakyStore{inner: FileStore{Path: r.store}, block: gate}
	w := r.open(t, fs)
	var wg sync.WaitGroup
	hashes := map[string]string{}
	var mu sync.Mutex
	send := func(name, agent string) {
		defer wg.Done()
		h, err := w.Write(context.Background(), rec(agent, name, nil))
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		hashes[name] = h
		mu.Unlock()
	}
	wg.Add(1)
	go send("a1", "agent-a")
	time.Sleep(30 * time.Millisecond) // a1 is now held in the store
	for _, n := range []string{"a2", "a3", "a4"} {
		wg.Add(1)
		go send(n, "agent-a")
		time.Sleep(15 * time.Millisecond)
	}
	wg.Add(1)
	go send("b1", "agent-b")
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()
	f, _ := os.Open(r.logPath)
	entries, _ := ReadEntries(f)
	f.Close()
	pos := map[string]int64{}
	for _, e := range entries {
		pos[e.Tool] = e.Seq
	}
	if !(pos["b1"] < pos["a4"]) {
		t.Fatalf("agent B waited behind all of agent A: %v", pos)
	}
}

func TestCheckRecord(t *testing.T) {
	t.Parallel()
	ok := rec("a", "fhir_search", map[string]string{"resource_type": "Patient", "patient_hmac": hm("Patient/1") + "," + hm("Patient/2"), "hmac_key_id": "k"})
	if err := CheckRecord(ok); err != nil {
		t.Fatal(err)
	}
	// Counts and list fields: a search may return many ids, so the list
	// fields may run past one plain value, up to 48 KiB.
	long := strings.Repeat("Observation/o1234567,", 1000)
	if err := CheckRecord(rec("a", "fhir_search", map[string]string{"returned": "1000", "withheld": "2", "withheld_reason": "outside-compartment", "resource_ids": long})); err != nil {
		t.Fatal(err)
	}
	bad := []gwcore.LogRecord{
		rec("a", "t", map[string]string{"resource_ids": strings.Repeat(long, 3)}),
		rec("a", "t", map[string]string{"resource_ids": "a\tb"}),
		rec("a", "t", map[string]string{"returned": strings.Repeat("1", 600)}),
		rec("a", "", nil),
		{Tool: "t", Decision: "maybe"},
		rec("a", "t", map[string]string{"name": "Smith"}),
		rec("a", "t", map[string]string{"patient_hmac": "Patient/1", "hmac_key_id": "k"}),
		rec("a", "t", map[string]string{"patient_hmac": "hm:zz" + strings.Repeat("0", 62), "hmac_key_id": "k"}),
		rec("a", "t", map[string]string{"patient_hmac": hm("x")}),
		rec("a", "t", map[string]string{"paths": "a\nb"}),
		rec("a\n", "t", nil),
		rec("a", strings.Repeat("x", 600), nil),
	}
	for i, b := range bad {
		if err := CheckRecord(b); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	// The writer refuses such records before they reach the chain.
	r := newRig(t)
	w := r.open(t, nil)
	if err := w.Append(context.Background(), bad[5]); err == nil || !strings.Contains(err.Error(), "name_hmac") {
		t.Fatalf("%v", err)
	}
	if HMAC([]byte("k"), "u1", "v") == HMAC([]byte("k"), "u2", "v") || HMACKeyID([]byte("a")) == HMACKeyID([]byte("b")) {
		t.Fatal("HMAC must depend on URL and key")
	}
}

// T59 (writer part): a record for a search with name=Smith carries no plain
// name anywhere in the log or the second store.
func TestT59NoPlainValues(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	w := r.open(t, nil)
	mustAppend(t, w, rec("a", "fhir_search", map[string]string{"param_names": "name", "name_hmac": hm("Smith"),
		"patient_hmac": hm("Patient/p-77"), "hmac_key_id": "k"}))
	for _, p := range []string{r.logPath, r.store} {
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, []byte("Smith")) || bytes.Contains(b, []byte("p-77")) {
			t.Fatalf("%s holds a plain value", p)
		}
	}
}

func TestDevLock(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	o := newFakeOS(501)
	d, err := OpenDev(o, r.cfg(nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDev(o, r.cfg(nil)); err == nil || !strings.Contains(err.Error(), "Only one --dev process") {
		t.Fatalf("second: %v", err)
	}
	mustAppend(t, d, rec("a", "t", nil))
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	// After close the lock is free again; a bad config releases it.
	bad := r.cfg(nil)
	bad.LogID = ""
	if _, err := OpenDev(o, bad); err == nil {
		t.Fatal("bad config")
	}
	d2, err := OpenDev(o, r.cfg(nil))
	if err != nil {
		t.Fatal(err)
	}
	d2.Close()
	other := r.cfg(nil)
	other.LogPath = "gateway.log"
	if _, err := OpenDev(&lockErrOS{o}, other); err == nil || !strings.Contains(err.Error(), "taking the log writer lock") {
		t.Fatalf("%v", err)
	}
}

type lockErrOS struct{ *fakeOS }

func (lockErrOS) Lock(string) (func() error, error) { return nil, errors.New("disk gone") }

func TestCheckStoreFile(t *testing.T) {
	t.Parallel()
	o := newFakeOS(600)
	o.stats["/s/ok"] = FileInfo{Mode: 0o640, UID: 0, AppendOnly: true}
	o.stats["/s/plain"] = FileInfo{Mode: 0o640, UID: 0}
	o.stats["/s/mine"] = FileInfo{Mode: 0o640, UID: 600, AppendOnly: true}
	if err := CheckStoreFile(o, "/s/ok", 600); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"/s/plain": "not append-only", "/s/mine": "owned by the gateway user", "/s/none": "second store"} {
		if err := CheckStoreFile(o, p, 600); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestReadKeys(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	os.WriteFile(dir+"/a.key", []byte(hexs(priv)), 0o600)
	os.WriteFile(dir+"/a.pub", []byte(hexs(pub)+"\n"), 0o644)
	if k, err := ReadAuditKey(dir + "/a.key"); err != nil || !k.Equal(priv) {
		t.Fatal(err)
	}
	if k, err := ReadAuditPub(dir + "/a.pub"); err != nil || !k.Equal(pub) {
		t.Fatal(err)
	}
	for _, f := range []func(string) error{
		func(p string) error { _, err := ReadAuditKey(p); return err },
		func(p string) error { _, err := ReadAuditPub(p); return err },
	} {
		if f(dir+"/a.pub") == nil && f(dir+"/a.key") == nil {
			t.Fatal("wrong file accepted")
		}
		if f(dir+"/none") == nil {
			t.Fatal("missing file accepted")
		}
	}
	hd := t.TempDir()
	os.WriteFile(hd+"/one.key", []byte(strings.Repeat("ab", 32)), 0o600)
	keys, err := ReadHMACKeys(hd)
	if err != nil || len(keys) != 1 {
		t.Fatal(keys, err)
	}
	os.WriteFile(hd+"/two.key", []byte("abcd"), 0o600)
	if _, err := ReadHMACKeys(hd); err == nil {
		t.Fatal("short key accepted")
	}
	os.Remove(hd + "/two.key")
	os.Mkdir(hd+"/dir.key", 0o700)
	if _, err := ReadHMACKeys(hd); err == nil {
		t.Fatal("folder accepted")
	}
	if _, err := ReadHMACKeys("[["); err == nil {
		t.Fatal("bad pattern")
	}
}

func hexs(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, h[c>>4], h[c&15])
	}
	return string(out)
}
