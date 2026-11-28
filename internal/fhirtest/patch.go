package fhirtest

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ApplyPatch applies a FHIRPath Patch Parameters body to a resource in place.
//
// It supports the five operation types (add, insert, delete, replace, move)
// over simple dotted paths with optional [n] indexes, such as
// "Patient.name[0].given". It refuses any path with a function call or a
// filter. It is a test double: it does not check element types against the
// FHIR specification, so a patch it accepts may still be refused by a real
// server.
func ApplyPatch(res map[string]any, params []byte) error {
	var p struct {
		ResourceType string           `json:"resourceType"`
		Parameter    []map[string]any `json:"parameter"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.ResourceType != "Parameters" {
		return fmt.Errorf("patch body is not a Parameters resource")
	}
	rt, _ := res["resourceType"].(string)
	for i, op := range p.Parameter {
		if op["name"] != "operation" {
			return fmt.Errorf("parameter %d is not named operation", i)
		}
		parts := map[string]any{}
		sub, _ := op["part"].([]any)
		for _, x := range sub {
			pm, _ := x.(map[string]any)
			name, _ := pm["name"].(string)
			if name == "value" {
				parts[name] = partValue(pm)
				continue
			}
			for k, v := range pm {
				if strings.HasPrefix(k, "value") {
					parts[name] = v
				}
			}
		}
		if err := applyOp(res, rt, parts); err != nil {
			return fmt.Errorf("operation %d: %w", i, err)
		}
	}
	return nil
}

// partValue reads value[x], or builds an object from nested parts.
func partValue(pm map[string]any) any {
	for k, v := range pm {
		if strings.HasPrefix(k, "value") {
			return v
		}
	}
	obj := map[string]any{}
	sub, _ := pm["part"].([]any)
	for _, x := range sub {
		sp, _ := x.(map[string]any)
		name, _ := sp["name"].(string)
		obj[name] = partValue(sp)
	}
	return obj
}

type seg struct {
	name string
	idx  int // -1 when absent
}

func parsePath(path, rt string) ([]seg, error) {
	if strings.ContainsAny(path, "()|=' ") {
		return nil, fmt.Errorf("path %q uses a function or filter, which fhirtest refuses", path)
	}
	raw := strings.Split(path, ".")
	if raw[0] != rt {
		return nil, fmt.Errorf("path %q must start with %s", path, rt)
	}
	out := make([]seg, 0, len(raw)-1)
	for _, r := range raw[1:] {
		s := seg{name: r, idx: -1}
		if n, rest, ok := strings.Cut(r, "["); ok {
			i, err := strconv.Atoi(strings.TrimSuffix(rest, "]"))
			if err != nil || !strings.HasSuffix(rest, "]") || i < 0 {
				return nil, fmt.Errorf("path %q has a bad index", path)
			}
			s = seg{n, i}
		}
		if s.name == "" {
			return nil, fmt.Errorf("path %q has an empty element name", path)
		}
		out = append(out, s)
	}
	return out, nil
}

// get returns the value at one segment of a map.
func getSeg(m map[string]any, s seg) (any, bool) {
	v, ok := m[s.name]
	if !ok || s.idx < 0 {
		return v, ok
	}
	a, _ := v.([]any)
	if s.idx >= len(a) {
		return nil, false
	}
	return a[s.idx], true
}

// walk follows all segments but the last and returns the map that holds it.
func walk(res map[string]any, segs []seg) (map[string]any, error) {
	cur := res
	for _, s := range segs[:len(segs)-1] {
		v, ok := getSeg(cur, s)
		m, isMap := v.(map[string]any)
		if !ok || !isMap {
			return nil, fmt.Errorf("element %s not found", s.name)
		}
		cur = m
	}
	return cur, nil
}

func applyOp(res map[string]any, rt string, p map[string]any) error {
	typ, _ := p["type"].(string)
	path, _ := p["path"].(string)
	segs, err := parsePath(path, rt)
	if err != nil {
		return err
	}
	if len(segs) == 0 {
		// Only add may name the resource itself. Wrap it so the add code
		// below finds it as an element of a parent.
		if typ != "add" {
			return fmt.Errorf("%s needs a path to an element, not %q", typ, path)
		}
		res, segs = map[string]any{"": res}, []seg{{"", -1}}
	}
	parent, err := walk(res, segs)
	if err != nil {
		return err
	}
	last := segs[len(segs)-1]
	val, hasVal := p["value"]
	switch typ {
	case "replace":
		if _, ok := getSeg(parent, last); !ok || !hasVal {
			return fmt.Errorf("replace needs an existing element and a value at %s", path)
		}
		set(parent, last, val)
	case "delete":
		if _, ok := getSeg(parent, last); !ok {
			return nil
		}
		if last.idx < 0 {
			delete(parent, last.name)
			return nil
		}
		a := parent[last.name].([]any)
		parent[last.name] = append(a[:last.idx:last.idx], a[last.idx+1:]...)
	case "add":
		name, _ := p["name"].(string)
		target, ok := getSeg(parent, last)
		obj, isMap := target.(map[string]any)
		if !ok || !isMap || name == "" || !hasVal {
			return fmt.Errorf("add needs an existing element at %s, a name and a value", path)
		}
		switch old := obj[name].(type) {
		case nil:
			obj[name] = val
		case []any:
			obj[name] = append(old, val)
		default:
			return fmt.Errorf("add: %s.%s already has a value", path, name)
		}
	case "insert", "move":
		target, ok := getSeg(parent, last)
		a, isArr := target.([]any)
		if !ok || !isArr {
			return fmt.Errorf("%s needs a list at %s", typ, path)
		}
		if typ == "move" {
			src, okS := toIndex(p["source"])
			if !okS || src >= len(a) {
				return fmt.Errorf("move: bad source index")
			}
			val = a[src]
			a = append(a[:src:src], a[src+1:]...)
		} else if !hasVal {
			return fmt.Errorf("insert needs a value")
		}
		key := "index"
		if typ == "move" {
			key = "destination"
		}
		at, okI := toIndex(p[key])
		if !okI || at > len(a) {
			return fmt.Errorf("%s: bad %s", typ, key)
		}
		out := append(append(append([]any{}, a[:at]...), val), a[at:]...)
		set(parent, last, out)
	default:
		return fmt.Errorf("operation type %q is not supported", typ)
	}
	return nil
}

func toIndex(v any) (int, bool) {
	f, ok := v.(float64)
	return int(f), ok && f >= 0 && f == float64(int(f))
}

func set(m map[string]any, s seg, v any) {
	if s.idx < 0 {
		m[s.name] = v
		return
	}
	m[s.name].([]any)[s.idx] = v
}
