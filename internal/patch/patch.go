package patch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

var (
	// ErrFormat means the patch is not in the restricted FHIRPath Patch form.
	ErrFormat = errors.New("patch not in the accepted form")
	// ErrApply means the patch does not fit the resource it is applied to.
	ErrApply = errors.New("patch does not apply to this resource")
	// ErrNotAllowed means the patch changes an element path that is not listed.
	ErrNotAllowed = errors.New("patch changes a path that is not allowed")
)

// maxOps bounds the work one patch can ask for.
const maxOps = 100

// Op is one operation of a patch. Index, Source and Destination are -1 when unused.
type Op struct {
	Type        string
	Path        Path
	Name        string
	Value       any
	Index       int
	Source      int
	Destination int
}

// Patch is a parsed patch: its operations in order.
type Patch struct {
	Ops []Op
}

// parts each operation type must have; any other part is refused.
var opParts = map[string][]string{
	"add":     {"type", "path", "name", "value"},
	"insert":  {"type", "path", "index", "value"},
	"delete":  {"type", "path"},
	"replace": {"type", "path", "value"},
	"move":    {"type", "path", "source", "destination"},
}

type param struct {
	Name string            `json:"name"`
	Part []json.RawMessage `json:"part"`
}

func decode(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("extra data after the JSON value")
	}
	return nil
}

func formatErr(f string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(f, a...))
}

// Parse reads a FHIR Parameters resource holding FHIRPath Patch operations.
// It refuses unknown keys, unknown parts, duplicate parts, and any path outside
// the restricted language of ParsePath.
func Parse(data []byte) (*Patch, error) {
	var top map[string]json.RawMessage
	if err := decode(data, &top); err != nil {
		return nil, formatErr("not a JSON object: %v", err)
	}
	for k := range top {
		if k != "resourceType" && k != "id" && k != "meta" && k != "parameter" {
			return nil, formatErr("unexpected key %q in Parameters", k)
		}
	}
	var rt string
	if json.Unmarshal(top["resourceType"], &rt) != nil || rt != "Parameters" {
		return nil, formatErr(`resourceType must be "Parameters"`)
	}
	var params []json.RawMessage
	if json.Unmarshal(top["parameter"], &params) != nil || len(params) == 0 {
		return nil, formatErr("parameter must be a non-empty list of operations")
	}
	if len(params) > maxOps {
		return nil, formatErr("%d operations; the limit is %d", len(params), maxOps)
	}
	p := &Patch{}
	for i, raw := range params {
		op, err := parseOp(raw)
		if err != nil {
			return nil, fmt.Errorf("operation %d: %w", i+1, err)
		}
		p.Ops = append(p.Ops, op)
	}
	return p, nil
}

func parseOp(raw json.RawMessage) (Op, error) {
	var keys map[string]json.RawMessage
	if decode(raw, &keys) != nil {
		return Op{}, formatErr("not an object")
	}
	for k := range keys {
		if k != "name" && k != "part" {
			return Op{}, formatErr("unexpected key %q; an operation has only name and part", k)
		}
	}
	var pr param
	if decode(raw, &pr) != nil || pr.Name != "operation" {
		return Op{}, formatErr(`each parameter must be named "operation"`)
	}
	got := map[string]map[string]json.RawMessage{}
	for _, rp := range pr.Part {
		var part map[string]json.RawMessage
		if decode(rp, &part) != nil {
			return Op{}, formatErr("a part is not an object")
		}
		var name string
		if json.Unmarshal(part["name"], &name) != nil {
			return Op{}, formatErr("a part has no name")
		}
		if _, dup := got[name]; dup {
			return Op{}, formatErr("part %q appears twice", name)
		}
		got[name] = part
	}
	op := Op{Index: -1, Source: -1, Destination: -1}
	if err := partString(got["type"], "valueCode", &op.Type); err != nil {
		return Op{}, formatErr("type: %v", err)
	}
	want, ok := opParts[op.Type]
	if !ok {
		return Op{}, formatErr("type %q is not one of add, insert, delete, replace, move", op.Type)
	}
	if len(got) != len(want) {
		return Op{}, formatErr("%s needs exactly the parts %s", op.Type, strings.Join(want, ", "))
	}
	for _, w := range want {
		if got[w] == nil {
			return Op{}, formatErr("%s needs exactly the parts %s", op.Type, strings.Join(want, ", "))
		}
	}
	var path string
	if err := partString(got["path"], "valueString", &path); err != nil {
		return Op{}, formatErr("path: %v", err)
	}
	pp, err := ParsePath(path)
	if err != nil {
		return Op{}, err
	}
	op.Path = pp
	if len(pp) == 1 && op.Type != "add" {
		return Op{}, fmt.Errorf("%w: %q names a whole resource; only add may target it", ErrPath, path)
	}
	if p := got["name"]; p != nil {
		if err := partString(p, "valueString", &op.Name); err != nil || !isIdent(op.Name) {
			return Op{}, formatErr("name must be a plain element name")
		}
	}
	for key, dst := range map[string]*int{"index": &op.Index, "source": &op.Source, "destination": &op.Destination} {
		if p := got[key]; p != nil {
			n, err := partInt(p)
			if err != nil {
				return Op{}, formatErr("%s: %v", key, err)
			}
			*dst = n
		}
	}
	if p := got["value"]; p != nil {
		v, err := partValue(p)
		if err != nil {
			return Op{}, formatErr("value: %v", err)
		}
		op.Value = v
	}
	if (op.Type == "insert" || op.Type == "move") && op.Path[len(op.Path)-1].Index >= 0 {
		return Op{}, formatErr("%s needs the path of the list itself, without an index", op.Type)
	}
	return op, nil
}

func onlyKeys(part map[string]json.RawMessage, allowed ...string) error {
	for k := range part {
		if k == "name" {
			continue
		}
		ok := false
		for _, a := range allowed {
			ok = ok || k == a
		}
		if !ok {
			return fmt.Errorf("unexpected key %q", k)
		}
	}
	return nil
}

func partString(part map[string]json.RawMessage, key string, dst *string) error {
	if err := onlyKeys(part, key); err != nil {
		return err
	}
	if json.Unmarshal(part[key], dst) != nil || *dst == "" {
		return fmt.Errorf("needs a non-empty %s", key)
	}
	return nil
}

func partInt(part map[string]json.RawMessage) (int, error) {
	if err := onlyKeys(part, "valueInteger"); err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(string(part["valueInteger"]))
	if err != nil || n < 0 || n > maxIndex {
		return 0, fmt.Errorf("needs a valueInteger from 0 to %d", maxIndex)
	}
	return n, nil
}

// partValue reads value[x], or nested parts that build a complex value.
func partValue(part map[string]json.RawMessage) (any, error) {
	var key string
	for k := range part {
		switch {
		case k == "name":
		case k == "part" || strings.HasPrefix(k, "value") && len(k) > len("value"):
			if key != "" {
				return nil, errors.New("give one value[x] or one part list, not both")
			}
			key = k
		default:
			return nil, fmt.Errorf("unexpected key %q", k)
		}
	}
	if key == "" {
		return nil, errors.New("missing value[x] or part")
	}
	if key != "part" {
		var v any
		if err := decode(part[key], &v); err != nil {
			return nil, err
		}
		if v == nil {
			return nil, errors.New("null value")
		}
		if err := plainKeys(v); err != nil {
			return nil, err
		}
		return v, nil
	}
	var subs []json.RawMessage
	if json.Unmarshal(part["part"], &subs) != nil || len(subs) == 0 {
		return nil, errors.New("part must be a non-empty list")
	}
	obj := map[string]any{}
	for _, rs := range subs {
		var sub map[string]json.RawMessage
		if decode(rs, &sub) != nil {
			return nil, errors.New("a nested part is not an object")
		}
		var name string
		if json.Unmarshal(sub["name"], &name) != nil || !isIdent(name) {
			return nil, errors.New("a nested part needs a plain element name")
		}
		v, err := partValue(sub)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		switch prev := obj[name].(type) {
		case nil:
			obj[name] = v
		case []any:
			obj[name] = append(prev, v)
		default:
			obj[name] = []any{prev, v}
		}
	}
	return obj, nil
}

// Result is the effect of a patch on one resource.
type Result struct {
	// Changed lists every element path whose value differs, without indexes,
	// sorted. A new or removed subtree lists each leaf inside it.
	Changed []string
	// After is the resource with the patch applied.
	After []byte
}

// Effect applies the patch to a copy of the resource and lists what changed.
// The resource is never modified.
func (p *Patch) Effect(resource []byte) (*Result, error) {
	var before, after map[string]any
	if decode(resource, &before) != nil || decode(resource, &after) != nil {
		return nil, fmt.Errorf("%w: the resource is not a JSON object", ErrApply)
	}
	rt, _ := before["resourceType"].(string)
	if rt == "" {
		return nil, fmt.Errorf("%w: the resource has no resourceType", ErrApply)
	}
	for i, op := range p.Ops {
		if op.Path[0].Name != rt {
			return nil, fmt.Errorf("%w: operation %d path %s is for a %s, not a %s", ErrApply, i+1, op.Path, op.Path[0].Name, rt)
		}
		if err := apply(after, op); err != nil {
			return nil, fmt.Errorf("%w: operation %d (%s %s): %v", ErrApply, i+1, op.Type, op.Path, err)
		}
	}
	set := map[string]bool{}
	diff(before, after, rt, set)
	out, err := json.Marshal(after)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrApply, err)
	}
	r := &Result{After: out, Changed: make([]string, 0, len(set))}
	for k := range set {
		r.Changed = append(r.Changed, k)
	}
	sort.Strings(r.Changed)
	return r, nil
}

// Check applies the patch and refuses it if any changed path is not allowed.
// It checks the paths the patch really changes, so a replace of a whole
// element is judged by every field inside the old and new values.
// It does not check that the new values are valid FHIR, that references stay
// inside the bound patient, or that values are not masked: callers do that.
func (p *Patch) Check(resource []byte, allowed Allowed) (*Result, error) {
	r, err := p.Effect(resource)
	if err != nil {
		return nil, err
	}
	var bad []string
	for _, c := range r.Changed {
		if allowed == nil || !allowed.Allows(c) {
			bad = append(bad, c)
		}
	}
	if len(bad) > 0 {
		return r, fmt.Errorf("%w: %s", ErrNotAllowed, strings.Join(bad, ", "))
	}
	return r, nil
}

// loc is one place a path resolved to: parent[key], or parent[key][idx] when idx >= 0.
type loc struct {
	parent map[string]any
	key    string
	idx    int
}

func (l loc) get() any {
	if l.idx >= 0 {
		return l.parent[l.key].([]any)[l.idx]
	}
	return l.parent[l.key]
}

func resolve(root map[string]any, path Path) []loc {
	nodes := []any{root}
	var locs []loc
	for _, st := range path[1:] {
		locs = locs[:0:0]
		for _, n := range nodes {
			m, ok := n.(map[string]any)
			if !ok {
				continue
			}
			v, ok := m[st.Name]
			if !ok {
				continue
			}
			arr, isArr := v.([]any)
			switch {
			case isArr && st.Index >= 0:
				if st.Index < len(arr) {
					locs = append(locs, loc{m, st.Name, st.Index})
				}
			case isArr:
				for i := range arr {
					locs = append(locs, loc{m, st.Name, i})
				}
			case st.Index <= 0:
				locs = append(locs, loc{m, st.Name, -1})
			}
		}
		nodes = nodes[:0:0]
		for _, l := range locs {
			nodes = append(nodes, l.get())
		}
	}
	return locs
}

func one(root map[string]any, path Path) (loc, error) {
	locs := resolve(root, path)
	if len(locs) != 1 {
		return loc{}, fmt.Errorf("the path matches %d elements; it must match exactly one", len(locs))
	}
	return locs[0], nil
}

// container finds the single object that holds the list named by the last step.
func container(root map[string]any, path Path) (map[string]any, []any, error) {
	parent := root
	if len(path) > 2 {
		l, err := one(root, path[:len(path)-1])
		if err != nil {
			return nil, nil, err
		}
		m, ok := l.get().(map[string]any)
		if !ok {
			return nil, nil, errors.New("the parent element is not an object")
		}
		parent = m
	}
	v, ok := parent[path[len(path)-1].Name]
	if !ok {
		return parent, nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, nil, errors.New("the element is not a list")
	}
	return parent, arr, nil
}

func apply(root map[string]any, op Op) error {
	last := op.Path[len(op.Path)-1].Name
	switch op.Type {
	case "delete":
		locs := resolve(root, op.Path)
		if len(locs) > 1 {
			return fmt.Errorf("the path matches %d elements; it must match at most one", len(locs))
		}
		if len(locs) == 0 {
			return nil // FHIRPath Patch: deleting nothing is not an error
		}
		l := locs[0]
		if l.idx < 0 {
			delete(l.parent, l.key)
			return nil
		}
		arr := l.parent[l.key].([]any)
		arr = append(arr[:l.idx:l.idx], arr[l.idx+1:]...)
		if len(arr) == 0 {
			delete(l.parent, l.key)
		} else {
			l.parent[l.key] = arr
		}
	case "replace":
		l, err := one(root, op.Path)
		if err != nil {
			return err
		}
		if l.idx >= 0 {
			l.parent[l.key].([]any)[l.idx] = clone(op.Value)
		} else {
			l.parent[l.key] = clone(op.Value)
		}
	case "add":
		var target any = root
		if len(op.Path) > 1 {
			l, err := one(root, op.Path)
			if err != nil {
				return err
			}
			target = l.get()
		}
		m, ok := target.(map[string]any)
		if !ok {
			return errors.New("the path is not an object, so nothing can be added to it")
		}
		switch cur := m[op.Name].(type) {
		case nil:
			m[op.Name] = clone(op.Value)
		case []any:
			m[op.Name] = append(cur, clone(op.Value))
		default:
			// Without the FHIR definitions we cannot tell a single element from a
			// list, so adding to an element that already has one value is refused.
			return fmt.Errorf("%s already has a value; use replace", op.Name)
		}
	case "insert":
		parent, arr, err := container(root, op.Path)
		if err != nil {
			return err
		}
		if op.Index > len(arr) {
			return fmt.Errorf("index %d is past the end of a list of %d", op.Index, len(arr))
		}
		n := make([]any, 0, len(arr)+1)
		n = append(append(append(n, arr[:op.Index]...), clone(op.Value)), arr[op.Index:]...)
		parent[last] = n
	case "move":
		parent, arr, err := container(root, op.Path)
		if err != nil {
			return err
		}
		if op.Source >= len(arr) || op.Destination >= len(arr) {
			return fmt.Errorf("source %d or destination %d is outside a list of %d", op.Source, op.Destination, len(arr))
		}
		v := arr[op.Source]
		rest := append(append([]any{}, arr[:op.Source]...), arr[op.Source+1:]...)
		n := append(append(append([]any{}, rest[:op.Destination]...), v), rest[op.Destination:]...)
		parent[last] = n
	}
	return nil
}

// plainKeys refuses a value whose object keys are not plain element names, so
// every changed path stays inside the path language. This also refuses the
// _element form FHIR JSON uses for primitive extensions.
func plainKeys(v any) error {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if !isIdent(k) {
				return fmt.Errorf("key %q is not a plain element name", k)
			}
			if err := plainKeys(x); err != nil {
				return err
			}
		}
	case []any:
		for _, x := range t {
			if err := plainKeys(x); err != nil {
				return err
			}
		}
	}
	return nil
}

func clone(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[k] = clone(x)
		}
		return m
	case []any:
		a := make([]any, len(t))
		for i, x := range t {
			a[i] = clone(x)
		}
		return a
	}
	return v
}

// diff records every element path, without indexes, where a and b differ.
// Lists are compared position by position, so an insert at the front marks
// every later element of that list as changed. That over-reports, never under.
func diff(a, b any, path string, out map[string]bool) {
	if reflect.DeepEqual(a, b) {
		return
	}
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		for k, v := range am {
			diff(v, bm[k], path+"."+k, out)
		}
		for k, v := range bm {
			if _, seen := am[k]; !seen {
				leaves(v, path+"."+k, out)
			}
		}
		return
	}
	aa, aok := a.([]any)
	ba, bok := b.([]any)
	if aok && bok {
		for i := 0; i < len(aa) || i < len(ba); i++ {
			switch {
			case i >= len(aa):
				leaves(ba[i], path, out)
			case i >= len(ba):
				leaves(aa[i], path, out)
			default:
				diff(aa[i], ba[i], path, out)
			}
		}
		return
	}
	leaves(a, path, out)
	leaves(b, path, out)
}

func leaves(v any, path string, out map[string]bool) {
	switch t := v.(type) {
	case nil:
		return
	case map[string]any:
		if len(t) == 0 {
			out[path] = true
		}
		for k, x := range t {
			leaves(x, path+"."+k, out)
		}
	case []any:
		if len(t) == 0 {
			out[path] = true
		}
		for _, x := range t {
			leaves(x, path, out)
		}
	default:
		out[path] = true
	}
}
