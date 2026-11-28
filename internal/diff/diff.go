// Package diff compares two folders of NDJSON files by resource type and id.
//
// Two resources are equal when their canonical JSON matches, ignoring key order
// and the server-managed fields meta.lastUpdated and meta.versionId.
// Memory: it keeps one 32-byte hash per resource of the first folder, so
// 10 million resources need roughly 1 GB (estimate). A disk-backed mode is planned for M4.
package diff

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/Nirmitee-tech/fhirctl/internal/ndjson"
)

// Key names one resource.
type Key struct{ Type, ID string }

func (k Key) String() string { return k.Type + "/" + k.ID }

// Report lists the differences. Missing are in A but not B. Extra are in B but not A.
type Report struct {
	Missing, Extra, Changed []Key
	Same                    int
	BadLines                int
}

// Equal reports whether the two sides match.
func (r Report) Equal() bool { return len(r.Missing)+len(r.Extra)+len(r.Changed) == 0 }

// Canonical returns a stable hash of a resource.
func Canonical(raw []byte) (Key, [32]byte, error) {
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return Key{}, [32]byte{}, err
	}
	t, _ := v["resourceType"].(string)
	id, _ := v["id"].(string)
	if t == "" || id == "" {
		return Key{}, [32]byte{}, fmt.Errorf("resource has no resourceType or id")
	}
	if m, ok := v["meta"].(map[string]any); ok {
		delete(m, "lastUpdated")
		delete(m, "versionId")
		if len(m) == 0 {
			delete(v, "meta")
		}
	}
	b, err := json.Marshal(v) // encoding/json sorts map keys, which makes the output canonical
	if err != nil {
		return Key{}, [32]byte{}, err
	}
	return Key{t, id}, sha256.Sum256(b), nil
}

func load(dir string, fn func(Key, [32]byte)) (bad int, err error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.ndjson"))
	if err != nil {
		return 0, err
	}
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			return bad, err
		}
		_, err = ndjson.Read(f, func(_ int, raw []byte) error {
			k, h, err := Canonical(raw)
			if err != nil {
				bad++
				return nil
			}
			fn(k, h)
			return nil
		}, func(*ndjson.LineError) { bad++ })
		f.Close()
		if err != nil {
			return bad, err
		}
	}
	return bad, nil
}

// Dirs compares folder a with folder b.
func Dirs(a, b string) (Report, error) {
	var r Report
	left := map[Key][32]byte{}
	bad, err := load(a, func(k Key, h [32]byte) { left[k] = h })
	r.BadLines += bad
	if err != nil {
		return r, err
	}
	seen := map[Key]bool{}
	bad, err = load(b, func(k Key, h [32]byte) {
		seen[k] = true
		lh, ok := left[k]
		switch {
		case !ok:
			r.Extra = append(r.Extra, k)
		case lh != h:
			r.Changed = append(r.Changed, k)
		default:
			r.Same++
		}
	})
	r.BadLines += bad
	if err != nil {
		return r, err
	}
	for k := range left {
		if !seen[k] {
			r.Missing = append(r.Missing, k)
		}
	}
	for _, s := range [][]Key{r.Missing, r.Extra, r.Changed} {
		sort.Slice(s, func(i, j int) bool { return s[i].String() < s[j].String() })
	}
	return r, nil
}
