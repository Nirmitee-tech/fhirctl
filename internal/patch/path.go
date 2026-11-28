// Package patch reads a restricted form of FHIRPath Patch, applies it to a
// resource in memory and reports exactly which element paths it changed, so a
// caller can refuse a patch that touches a path its policy does not list.
//
// It is not a FHIRPath engine. Operation paths are plain dotted element paths
// with optional numeric indexes, such as Patient.name[0].given. Anything else,
// including where(), resolve(), ofType() and every other function, is refused.
package patch

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrPath means an operation path is outside the restricted path language.
var ErrPath = errors.New("path not allowed in a patch")

// Step is one element name with an optional index (-1 when there is none).
type Step struct {
	Name  string
	Index int
}

// Path is a parsed operation path. Steps[0] is the resource type.
type Path []Step

// maxIndex bounds indexes so a crafted path cannot ask for a huge list.
const maxIndex = 9999

// named functions get their own message, since they are the ones most often tried.
var namedFuncs = []string{"where", "resolve", "ofType"}

// ParsePath accepts Type.elem[0].child and nothing else. A bare Type is
// accepted here; Parse allows it only as the target of an add. It checks the shape
// of the path only; it does not check that the elements exist in FHIR.
func ParsePath(s string) (Path, error) {
	if s == "" {
		return nil, fmt.Errorf("%w: empty path", ErrPath)
	}
	if strings.ContainsAny(s, "()") {
		for _, f := range namedFuncs {
			if strings.Contains(s, f+"(") {
				return nil, fmt.Errorf("%w: %q calls %s(), and functions are refused", ErrPath, s, f)
			}
		}
		return nil, fmt.Errorf("%w: %q calls a function, and functions are refused", ErrPath, s)
	}
	parts := strings.Split(s, ".")
	p := make(Path, 0, len(parts))
	for i, part := range parts {
		st, err := parseStep(part)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %v", ErrPath, s, err)
		}
		if i == 0 {
			if st.Index >= 0 || st.Name[0] < 'A' || st.Name[0] > 'Z' {
				return nil, fmt.Errorf("%w: %q must start with a resource type such as Patient", ErrPath, s)
			}
		}
		p = append(p, st)
	}
	return p, nil
}

func parseStep(s string) (Step, error) {
	name, idx := s, -1
	if open := strings.IndexByte(s, '['); open >= 0 {
		if !strings.HasSuffix(s, "]") {
			return Step{}, fmt.Errorf("step %q has an unclosed index", s)
		}
		digits := s[open+1 : len(s)-1]
		if digits == "" || len(digits) > 4 || strings.TrimLeft(digits, "0123456789") != "" {
			return Step{}, fmt.Errorf("step %q needs a plain number index from 0 to %d", s, maxIndex)
		}
		idx, _ = strconv.Atoi(digits)
		name = s[:open]
	}
	if !isIdent(name) {
		return Step{}, fmt.Errorf("step %q is not a plain element name", s)
	}
	return Step{Name: name, Index: idx}, nil
}

func isIdent(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, c := range s {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !letter && (i == 0 || !(c >= '0' && c <= '9' || c == '_')) {
			return false
		}
	}
	return true
}

// String gives the path back with its indexes, for messages.
func (p Path) String() string {
	var b strings.Builder
	for i, st := range p {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(st.Name)
		if st.Index >= 0 {
			fmt.Fprintf(&b, "[%d]", st.Index)
		}
	}
	return b.String()
}

// Allowed is the list of element paths a write may change. Paths passed to it
// carry no indexes, for example Patient.telecom.value. The policy package
// provides its own implementation; this package does not import it.
type Allowed interface {
	Allows(path string) bool
}

// PathList is a simple Allowed: an entry allows itself and every element under
// it, so Patient.telecom allows Patient.telecom.value.
type PathList []string

// Allows reports whether path equals an entry or sits under one.
func (l PathList) Allows(path string) bool {
	for _, e := range l {
		if path == e || strings.HasPrefix(path, e+".") {
			return true
		}
	}
	return false
}
