package policy

import (
	"embed"
	"sort"
	"strings"
)

//go:embed examples/*.json
var examplesFS embed.FS

// Examples returns the shipped example policies by name. Each is a starting
// point to edit, not a recommendation.
func Examples() map[string][]byte {
	out := map[string][]byte{}
	entries, _ := examplesFS.ReadDir("examples")
	for _, e := range entries {
		b, _ := examplesFS.ReadFile("examples/" + e.Name())
		out[strings.TrimSuffix(e.Name(), ".json")] = b
	}
	return out
}

// ExampleNames lists the example policies in a stable order.
func ExampleNames() []string {
	ex := Examples()
	names := make([]string, 0, len(ex))
	for n := range ex {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
