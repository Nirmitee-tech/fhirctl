package checkpoint

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMissingFileIsEmpty(t *testing.T) {
	t.Parallel()
	s, err := Load(filepath.Join(t.TempDir(), "none.json"))
	if err != nil || len(s.Done) != 0 {
		t.Fatalf("s=%v err=%v", s, err)
	}
}

func TestSaveAndResume(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "run.json")
	if err := Save(p, &State{RunID: "r1", Done: map[string]int64{"Patient.ndjson": 500}}); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil || s.RunID != "r1" || s.Done["Patient.ndjson"] != 500 {
		t.Fatalf("s=%v err=%v", s, err)
	}
}

func TestSaveLeavesNoTempFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		if err := Save(filepath.Join(dir, "run.json"), &State{Done: map[string]int64{"a": int64(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("want 1 file, got %d", len(entries))
	}
}

func TestCorruptFileIsAnError(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(p, []byte("{half"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("want error")
	}
}

func TestSaveFailsInMissingFolder(t *testing.T) {
	t.Parallel()
	if err := Save(filepath.Join(t.TempDir(), "no", "such", "run.json"), &State{}); err == nil {
		t.Fatal("want error")
	}
}

func TestLoadFailsOnUnreadablePath(t *testing.T) {
	t.Parallel()
	if _, err := Load(t.TempDir()); err == nil { // a folder, not a file
		t.Fatal("want error")
	}
}

func TestLoadFillsEmptyMaps(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "c.json")
	_ = os.WriteFile(p, []byte(`{"runId":"x"}`), 0o600)
	s, err := Load(p)
	if err != nil || s.Done == nil || s.Ahead == nil {
		t.Fatalf("s=%+v err=%v", s, err)
	}
}
