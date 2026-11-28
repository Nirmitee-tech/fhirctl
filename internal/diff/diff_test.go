package diff

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "x.ndjson"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDiffFindsEverything(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	write(t, a, `{"resourceType":"Patient","id":"same","gender":"female","meta":{"lastUpdated":"2020-01-01"}}
{"resourceType":"Patient","id":"gone"}
{"resourceType":"Patient","id":"edit","gender":"male"}
`)
	write(t, b, `{"gender":"female","id":"same","resourceType":"Patient","meta":{"lastUpdated":"2026-11-28","versionId":"9"}}
{"resourceType":"Patient","id":"edit","gender":"female"}
{"resourceType":"Patient","id":"new"}
bad line
`)
	r, err := Dirs(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if r.Same != 1 || len(r.Missing) != 1 || r.Missing[0].ID != "gone" || len(r.Extra) != 1 || r.Extra[0].ID != "new" ||
		len(r.Changed) != 1 || r.Changed[0].String() != "Patient/edit" || r.BadLines != 1 || r.Equal() {
		t.Fatalf("%+v", r)
	}
}

func TestDiffEqual(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	body := `{"resourceType":"Observation","id":"1","status":"final"}` + "\n"
	write(t, a, body)
	write(t, b, body)
	r, err := Dirs(a, b)
	if err != nil || !r.Equal() || r.Same != 1 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestCanonicalKeepsOtherMeta(t *testing.T) {
	t.Parallel()
	_, h1, _ := Canonical([]byte(`{"resourceType":"Patient","id":"1","meta":{"profile":["a"]}}`))
	_, h2, _ := Canonical([]byte(`{"resourceType":"Patient","id":"1","meta":{"profile":["b"]}}`))
	if h1 == h2 {
		t.Fatal("profile change ignored")
	}
	if _, _, err := Canonical([]byte(`{"id":"1"}`)); err == nil {
		t.Fatal("missing type accepted")
	}
}

func TestCanonicalRejectsBadJSON(t *testing.T) {
	t.Parallel()
	if _, _, err := Canonical([]byte(`{`)); err == nil {
		t.Fatal("want error")
	}
}

func TestDiffUnreadableFile(t *testing.T) {
	t.Parallel()
	a := t.TempDir()
	if err := os.Mkdir(filepath.Join(a, "trap.ndjson"), 0o700); err != nil { // a folder named like a file
		t.Fatal(err)
	}
	if _, err := Dirs(a, t.TempDir()); err == nil {
		t.Fatal("want error")
	}
	if _, err := Dirs(t.TempDir(), a); err == nil {
		t.Fatal("want error on B side")
	}
}
