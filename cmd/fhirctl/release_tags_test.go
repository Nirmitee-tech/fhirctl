package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The release job runs scripts/check-no-test-tags.sh on every binary before
// publishing. It must pass a normal build and refuse a gatewayfake build.
func TestReleaseTagCheck(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("the check is a POSIX shell script; the release job runs on Linux")
	}
	script, _ := filepath.Abs("../../scripts/check-no-test-tags.sh")
	for _, c := range []struct {
		tags string
		ok   bool
	}{{"", true}, {"gatewayfake", false}} {
		dir := t.TempDir()
		args := []string{"build", "-o", filepath.Join(dir, "fhirctl")}
		if c.tags != "" {
			args = append(args, "-tags", c.tags)
		}
		if out, err := exec.Command("go", append(args, ".")...).CombinedOutput(); err != nil {
			t.Fatalf("build %q: %v %s", c.tags, err, out)
		}
		out, err := exec.Command("sh", script, dir).CombinedOutput()
		if (err == nil) != c.ok {
			t.Fatalf("tags %q: ok=%v, want %v\n%s", c.tags, err == nil, c.ok, out)
		}
		if !c.ok && !strings.Contains(string(out), "gatewayfake") {
			t.Fatalf("refusal does not name the tag: %s", out)
		}
	}
	empty := t.TempDir()
	os.WriteFile(filepath.Join(empty, "README"), nil, 0o644)
	if err := exec.Command("sh", script, empty).Run(); err == nil {
		t.Fatal("a folder with no binary passed")
	}
}
