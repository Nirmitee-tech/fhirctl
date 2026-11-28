package policy

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Element paths.
//
// A field rule or write path is a dotted list of FHIR element names, such as
// "code", "component.valueQuantity" or "value[x]". A path allows that element
// and everything under it. "value[x]" allows every choice form (valueString,
// valueQuantity and so on). Arrays are passed through: "name.family" reaches
// family in every name. A primitive's extension ("_birthDate") follows the
// rule for the primitive. The single entry "*" allows every field.
//
// This is a small walker for dotted paths, not FHIRPath. It has no functions,
// filters or wildcards inside a path. That is on purpose: a policy author can
// read every rule as a plain list of fields.

type node struct {
	all  bool
	kids map[string]*node
}

const maxPathDepth = 32

func checkSegment(s string) error {
	base := strings.TrimSuffix(s, "[x]")
	if base == "" || base[0] < 'a' || base[0] > 'z' {
		return fmt.Errorf("%w: %q must start with a lowercase letter", ErrBadPath, s)
	}
	for i := 0; i < len(base); i++ {
		c := base[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return fmt.Errorf("%w: %q may only use letters and digits", ErrBadPath, s)
		}
	}
	return nil
}

// splitPath checks a field rule path and returns its segments.
func splitPath(p string) ([]string, error) {
	segs := strings.Split(p, ".")
	if len(segs) > maxPathDepth {
		return nil, fmt.Errorf("%w: %q is deeper than %d elements", ErrBadPath, p, maxPathDepth)
	}
	for _, s := range segs {
		if err := checkSegment(s); err != nil {
			return nil, err
		}
	}
	return segs, nil
}

func buildTree(paths []string) (*node, error) {
	root := &node{kids: map[string]*node{}}
	for _, p := range paths {
		if p == "*" {
			root.all = true
			continue
		}
		segs, err := splitPath(p)
		if err != nil {
			return nil, err
		}
		n := root
		for _, s := range segs {
			c, ok := n.kids[s]
			if !ok {
				c = &node{kids: map[string]*node{}}
				n.kids[s] = c
			}
			n = c
		}
		n.all = true
	}
	return root, nil
}

// lookup finds the rule for one JSON key under n.
func (n *node) lookup(key string) *node {
	key = strings.TrimPrefix(key, "_")
	if c, ok := n.kids[key]; ok {
		return c
	}
	for name, c := range n.kids {
		base, ok := strings.CutSuffix(name, "[x]")
		if ok && len(key) > len(base) && strings.HasPrefix(key, base) && key[len(base)] >= 'A' && key[len(base)] <= 'Z' {
			return c
		}
	}
	return nil
}

// covers reports whether the tree allows the whole element at segs.
func (n *node) covers(segs []string) bool {
	if n.all {
		return true
	}
	for _, s := range segs {
		n = n.lookup(s)
		if n == nil {
			return false
		}
		if n.all {
			return true
		}
	}
	return false
}

// hides reports whether any element of the type is hidden by the rule.
func (n *node) hidesAnything() bool { return !n.all }

// filterValue keeps only what n allows under v. ok is false when nothing is
// left.
func filterValue(v any, n *node, depth int) (any, bool) {
	if n.all {
		return v, true
	}
	if depth > 64 {
		return nil, false
	}
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			c := n.lookup(k)
			if c == nil {
				continue
			}
			if kept, ok := filterValue(val, c, depth+1); ok {
				out[k] = kept
			}
		}
		return out, len(out) > 0
	case []any:
		var out []any
		for _, e := range t {
			if kept, ok := filterValue(e, n, depth+1); ok {
				out = append(out, kept)
			}
		}
		return out, len(out) > 0
	default:
		// A primitive where the rule only allows parts of it: nothing to keep.
		return nil, false
	}
}

// filterResource applies the agent's field rule for the resource's own type.
// resourceType and id are always kept. Contained resources are filtered under
// their own type's rule, or dropped when that type is not readable, and are
// kept only when the parent's rule allows "contained".
func (a *Agent) filterResource(m map[string]any, depth int) (map[string]any, error) {
	t, _ := m["resourceType"].(string)
	tree, ok := a.fields[t]
	if !ok || neverReadable[t] {
		return nil, fmt.Errorf("%w: %s", ErrTypeNotAllowed, t)
	}
	out := map[string]any{"resourceType": t}
	if id, ok := m["id"]; ok {
		out["id"] = id
	}
	for k, v := range m {
		switch k {
		case "resourceType", "id":
			continue
		case "contained":
			if !tree.all && tree.kids["contained"] == nil {
				continue
			}
			list, _ := v.([]any)
			var kept []any
			for _, c := range list {
				cm, ok := c.(map[string]any)
				if !ok || depth > 8 {
					continue
				}
				if f, err := a.filterResource(cm, depth+1); err == nil {
					kept = append(kept, f)
				}
			}
			if len(kept) > 0 {
				out["contained"] = kept
			}
			continue
		}
		if tree.all {
			out[k] = v
			continue
		}
		c := tree.lookup(k)
		if c == nil {
			continue
		}
		if kept, ok := filterValue(v, c, 0); ok {
			out[k] = kept
		}
	}
	return out, nil
}

// Filter returns the resource with only the fields the agent's rules allow,
// at any depth. It refuses a resource whose type the agent cannot read.
func (a *Agent) Filter(raw []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	out, err := a.filterResource(m, 0)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// ParsePatchPath checks one patch operation path and returns the element path
// without indexes. A path is plain element names with optional numeric
// indexes, such as "Task.note[0].text" or "status". The leading type name is
// optional and, when given, must be t. Function calls, filters, wildcards and
// anything else are refused.
func ParsePatchPath(t, p string) ([]string, error) {
	if p == "" || len(p) > 1024 {
		return nil, fmt.Errorf("%w: empty or too long", ErrBadPath)
	}
	segs := strings.Split(p, ".")
	if len(segs) > 0 && segs[0] != "" && segs[0][0] >= 'A' && segs[0][0] <= 'Z' {
		if segs[0] != t {
			return nil, fmt.Errorf("%w: %q starts with a type other than %s", ErrBadPath, p, t)
		}
		segs = segs[1:]
	}
	if len(segs) == 0 || len(segs) > maxPathDepth {
		return nil, fmt.Errorf("%w: %q names no element or is too deep", ErrBadPath, p)
	}
	out := make([]string, len(segs))
	for i, s := range segs {
		name := s
		if j := strings.IndexByte(s, '['); j >= 0 {
			name = s[:j]
			idx := s[j:]
			if len(idx) < 3 || idx[len(idx)-1] != ']' || strings.Trim(idx[1:len(idx)-1], "0123456789") != "" || len(idx) > 12 {
				return nil, fmt.Errorf("%w: %q has an index that is not a plain number", ErrBadPath, p)
			}
		}
		if strings.HasSuffix(name, "[x]") {
			return nil, fmt.Errorf("%w: %q names a choice element; name the exact form, such as valueString", ErrBadPath, p)
		}
		if err := checkSegment(name); err != nil {
			return nil, fmt.Errorf("%w (in %q)", err, p)
		}
		out[i] = name
	}
	return out, nil
}

// CheckPatchPaths allows a write of type t only when every changed element
// path is plain and listed under the agent's write paths for t. The caller
// works out the changed paths by applying the patch to the current version.
func (a *Agent) CheckPatchPaths(t string, paths []string) error {
	tree, ok := a.writes[t]
	if !ok {
		return fmt.Errorf("%w: write %s", ErrTypeNotAllowed, t)
	}
	for _, p := range paths {
		segs, err := ParsePatchPath(t, p)
		if err != nil {
			return err
		}
		if !tree.covers(segs) {
			return fmt.Errorf("%w: %s.%s", ErrPathNotAllowed, t, strings.Join(segs, "."))
		}
	}
	return nil
}
