package scrub

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Placeholders written in place of a removed value.
const (
	PhName    = "[NAME]"
	PhPhone   = "[PHONE]"
	PhEmail   = "[EMAIL]"
	PhAddress = "[ADDRESS]"
	PhID      = "[ID]"
	PhDOB     = "[DOB]"
	PhDate    = "[DATE]"
	PhSSN     = "[SSN]"
	PhURL     = "[URL]"
	PhIP      = "[IP]"
)

// DefaultMinTokenLen is the shortest single word (a given name, a family name
// or a city) that is removed on its own. Shorter words such as "Al" or "Li"
// are removed only as part of a full name. This keeps two-letter words in
// notes intact, and it means a two-letter name typed alone stays in the text.
const DefaultMinTokenLen = 3

// Term is one value learned from a Patient resource.
type Term struct {
	Text        string
	Placeholder string
}

type patientTerms struct {
	terms  []Term
	phones []string // ten-digit US numbers, digits only
}

type matcher struct {
	text   *regexp.Regexp    // nil when there are no text terms
	kinds  map[string]string // lower-case term to placeholder
	phones *regexp.Regexp    // nil when there are no phone numbers
}

// Known holds each patient's own identifying values, keyed by "Patient/<id>".
// Build it with a first pass over Patient resources, then scrub the other
// resources. It is safe for concurrent use.
type Known struct {
	MinTokenLen int // single-word minimum; 0 means DefaultMinTokenLen

	mu       sync.Mutex
	patients map[string]*patientTerms
	compiled map[string]*matcher
}

// NewKnown returns an empty set.
func NewKnown() *Known {
	return &Known{patients: map[string]*patientTerms{}, compiled: map[string]*matcher{}}
}

func (k *Known) minLen() int {
	if k.MinTokenLen > 0 {
		return k.MinTokenLen
	}
	return DefaultMinTokenLen
}

// ErrNotPatient is returned by AddPatient for any other resource type.
var ErrNotPatient = errors.New("scrub: resource is not a Patient")

type humanName struct {
	Text   string   `json:"text"`
	Family string   `json:"family"`
	Given  []string `json:"given"`
	Prefix []string `json:"prefix"`
}

type patientJSON struct {
	ResourceType string      `json:"resourceType"`
	ID           string      `json:"id"`
	Name         []humanName `json:"name"`
	Telecom      []struct {
		System string `json:"system"`
		Value  string `json:"value"`
	} `json:"telecom"`
	Address []struct {
		Line       []string `json:"line"`
		City       string   `json:"city"`
		PostalCode string   `json:"postalCode"`
	} `json:"address"`
	Identifier []struct {
		Value string `json:"value"`
	} `json:"identifier"`
	BirthDate string `json:"birthDate"`
	Contact   []struct {
		Name    *humanName `json:"name"`
		Telecom []struct {
			System string `json:"system"`
			Value  string `json:"value"`
		} `json:"telecom"`
	} `json:"contact"`
}

// AddPatient learns the identifying values of one Patient resource: names,
// contact (relative) names, phone numbers, emails, address lines, city, postal
// code, identifier values and birth date in common written formats.
func (k *Known) AddPatient(raw []byte) error {
	var p patientJSON
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("scrub: patient JSON: %w", err)
	}
	if p.ResourceType != "Patient" {
		return ErrNotPatient
	}
	if p.ID == "" {
		return errors.New("scrub: patient has no id, so notes cannot be linked to it")
	}
	pt := &patientTerms{}
	add := func(text, ph string) {
		text = strings.TrimSpace(text)
		if text != "" {
			pt.terms = append(pt.terms, Term{Text: text, Placeholder: ph})
		}
	}
	addWord := func(text, ph string) {
		text = strings.TrimSpace(text)
		if utf8.RuneCountInString(text) < k.minLen() || IsStopWord(text) {
			return
		}
		add(text, ph)
	}
	addName := func(n humanName) {
		for _, f := range nameForms(n) {
			add(f, PhName)
		}
		for _, w := range nameWords(n) {
			addWord(w, PhName)
		}
	}
	addTelecom := func(system, value string) {
		switch system {
		case "phone", "fax", "sms", "pager":
			if d := phoneDigits(value); d != "" {
				pt.phones = append(pt.phones, d)
			}
		case "email":
			add(value, PhEmail)
		case "url":
			add(value, PhURL)
		default:
			if len(value) >= k.minLen() {
				add(value, PhID)
			}
		}
	}
	for _, n := range p.Name {
		addName(n)
	}
	for _, t := range p.Telecom {
		addTelecom(t.System, t.Value)
	}
	for _, c := range p.Contact {
		if c.Name != nil {
			addName(*c.Name)
		}
		for _, t := range c.Telecom {
			addTelecom(t.System, t.Value)
		}
	}
	for _, a := range p.Address {
		for _, l := range a.Line {
			if len(l) >= k.minLen() {
				add(l, PhAddress)
			}
		}
		addWord(a.City, PhAddress)
		if len(a.PostalCode) >= k.minLen() {
			add(a.PostalCode, PhAddress)
			if zip, _, ok := strings.Cut(a.PostalCode, "-"); ok && len(zip) >= k.minLen() {
				add(zip, PhAddress)
			}
		}
	}
	for _, id := range p.Identifier {
		if len(id.Value) >= k.minLen() {
			add(id.Value, PhID)
		}
	}
	for _, d := range dateForms(p.BirthDate) {
		add(d, PhDOB)
	}

	ref := "Patient/" + p.ID
	k.mu.Lock()
	defer k.mu.Unlock()
	if old, ok := k.patients[ref]; ok {
		old.terms = append(old.terms, pt.terms...)
		old.phones = append(old.phones, pt.phones...)
	} else {
		k.patients[ref] = pt
	}
	delete(k.compiled, ref)
	return nil
}

// Terms returns the values learned for a patient, for reports and tests.
func (k *Known) Terms(ref string) []Term {
	k.mu.Lock()
	defer k.mu.Unlock()
	pt, ok := k.patients[ref]
	if !ok {
		return nil
	}
	out := append([]Term(nil), pt.terms...)
	for _, d := range pt.phones {
		out = append(out, Term{Text: d, Placeholder: PhPhone})
	}
	return out
}

// Len returns the number of patients learned.
func (k *Known) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.patients)
}

func (k *Known) matcher(ref string) *matcher {
	if k == nil || ref == "" {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if m, ok := k.compiled[ref]; ok {
		return m
	}
	pt, ok := k.patients[ref]
	if !ok {
		return nil
	}
	m := &matcher{kinds: map[string]string{}}
	var alts []string
	for _, t := range pt.terms {
		low := strings.ToLower(t.Text)
		if _, dup := m.kinds[low]; dup {
			continue
		}
		m.kinds[low] = t.Placeholder
		alts = append(alts, low)
	}
	if len(alts) > 0 {
		// Longest first, so "Hope Okonkwo" wins over "Okonkwo" at the same spot.
		sort.Slice(alts, func(i, j int) bool { return len(alts[i]) > len(alts[j]) })
		parts := make([]string, len(alts))
		for i, a := range alts {
			parts[i] = flexSpace(regexp.QuoteMeta(a))
		}
		// The separators around the group make the boundary check part of the
		// match, so a longer term that ends mid-word falls back to a shorter one
		// in a single pass. Go's \b is ASCII only and would miss "José".
		m.text = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}_])(` + strings.Join(parts, "|") + `)(?:$|[^\p{L}\p{N}_])`)
	}
	if len(pt.phones) > 0 {
		var ps []string
		for _, d := range pt.phones {
			ps = append(ps, digitPattern(d))
		}
		m.phones = regexp.MustCompile(`(?:\+?1[\s.\-]*)?(?:` + strings.Join(ps, "|") + `)`)
	}
	k.compiled[ref] = m
	return m
}

// flexSpace lets one space in a known value match any run of white space.
func flexSpace(quoted string) string {
	return strings.ReplaceAll(quoted, " ", `\s+`)
}

// digitPattern matches a ten-digit number with any common separators.
func digitPattern(d string) string {
	var b strings.Builder
	for i, r := range d {
		if i > 0 {
			b.WriteString(`[\s().\-]{0,2}`)
		}
		if i == 0 {
			b.WriteString(`\(?`)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// phoneDigits returns the last ten digits of a US number, or "" when the value
// has fewer than seven digits.
func phoneDigits(v string) string {
	var d []byte
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			d = append(d, v[i])
		}
	}
	if len(d) > 10 {
		d = d[len(d)-10:]
	}
	if len(d) < 7 {
		return ""
	}
	return string(d)
}

func nameWords(n humanName) []string {
	var w []string
	w = append(w, n.Given...)
	w = append(w, strings.Fields(n.Family)...)
	w = append(w, strings.Fields(n.Text)...)
	for i := range w {
		w[i] = strings.Trim(w[i], ".,")
	}
	return w
}

var titles = []string{"Mr", "Mr.", "Mrs", "Mrs.", "Ms", "Ms.", "Miss", "Dr", "Dr."}

// nameForms are the multi-word forms of a name. They are removed even when a
// single word in them is a stop word, so "Hope Okonkwo" goes even though
// "hope" alone stays.
func nameForms(n humanName) []string {
	var f []string
	if n.Text != "" {
		f = append(f, n.Text)
	}
	if n.Family == "" {
		return f
	}
	if len(n.Given) > 0 {
		f = append(f,
			strings.Join(n.Given, " ")+" "+n.Family,
			n.Given[0]+" "+n.Family,
			n.Family+", "+n.Given[0],
			n.Family+" "+n.Given[0],
		)
		if len(n.Given) > 1 {
			f = append(f, n.Given[0]+" "+n.Given[1][:1]+". "+n.Family)
		}
	}
	for _, t := range titles {
		f = append(f, t+" "+n.Family)
	}
	return f
}

var monthNames = []string{"January", "February", "March", "April", "May", "June",
	"July", "August", "September", "October", "November", "December"}

// dateForms writes a FHIR date in the formats people type into notes.
func dateForms(s string) []string {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return nil
	}
	y, m, d := t.Date()
	long := monthNames[m-1]
	short := long[:3]
	return []string{
		s,
		fmt.Sprintf("%02d/%02d/%04d", m, d, y),
		fmt.Sprintf("%d/%d/%04d", m, d, y),
		fmt.Sprintf("%02d-%02d-%04d", m, d, y),
		fmt.Sprintf("%d-%d-%04d", m, d, y),
		fmt.Sprintf("%02d/%02d/%02d", m, d, y%100),
		fmt.Sprintf("%d/%d/%02d", m, d, y%100),
		fmt.Sprintf("%02d.%02d.%04d", d, m, y),
		fmt.Sprintf("%s %d, %d", long, d, y),
		fmt.Sprintf("%s %d %d", long, d, y),
		fmt.Sprintf("%s %d, %d", short, d, y),
		fmt.Sprintf("%s. %d, %d", short, d, y),
		fmt.Sprintf("%s %d %d", short, d, y),
		fmt.Sprintf("%d %s %d", d, long, y),
		fmt.Sprintf("%d %s %d", d, short, y),
	}
}
