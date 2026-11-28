// Package scrub removes identifiers from the free-text fields of FHIR
// resources.
//
// What it catches: the patient's own values learned from their Patient
// resource (names, contact names, phone numbers, emails, address lines, city,
// postal code, identifier values, birth date in common formats), and pattern
// matches for US phone numbers, email addresses, SSNs, labelled record numbers
// ("MRN: 123456"), dates, URLs and IP addresses.
//
// What it does not catch: names it was never told about (relatives and staff
// not listed on the Patient resource), nicknames, misspellings, rare spellings,
// a stop-word name standing alone ("Hope said"), single words shorter than
// MinTokenLen, non-US phone formats, free-text fields outside the list in
// Fields, and any identifier in a note whose resource does not point to a
// learned patient (only patterns run there). This is a pattern scrubber. It is
// not HIPAA Safe Harbor de-identification and must not be described as such.
package scrub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// DateMode chooses what happens to a date found by pattern.
type DateMode int

const (
	// DatesReplace writes [DATE] in place of every date. This is the default.
	DatesReplace DateMode = iota
	// DatesShift moves each date it can read by ShiftDays and writes it as
	// YYYY-MM-DD. A date it cannot read is still replaced with [DATE].
	DatesShift
)

// Scrubber removes identifiers. The zero value runs patterns only.
type Scrubber struct {
	Known     *Known
	Dates     DateMode
	ShiftDays int
}

// Report counts what one call removed.
type Report struct {
	Counts             map[string]int // placeholder to number of removals
	Patient            string         // "Patient/<id>" used for known values, or ""
	NoPatient          bool           // true when known values could not be applied
	DroppedAttachments int            // text/plain attachments that could not be decoded
}

func (r *Report) add(ph string, n int) {
	if n == 0 {
		return
	}
	if r.Counts == nil {
		r.Counts = map[string]int{}
	}
	r.Counts[ph] += n
}

// Total is the number of removals across all kinds.
func (r Report) Total() int {
	n := 0
	for _, c := range r.Counts {
		n += c
	}
	return n
}

type pattern struct {
	re    *regexp.Regexp
	ph    string
	group int                   // submatch to replace; 0 is the whole match
	check func(m string) bool   // optional extra test on the replaced text
	trim  func(m string) string // optional: text to keep after the placeholder
	date  bool                  // dates follow the Scrubber's DateMode
	need  string                // skip the regex unless the text has one of these bytes
}

const monthRe = `(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)`

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

func trimURL(m string) string {
	t := strings.TrimRight(m, ".,;:!?)]'\"")
	return m[len(t):]
}

// patterns run in this order, after the known values.
var patterns = []pattern{
	{re: regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`), ph: PhEmail, need: "@"},
	{re: regexp.MustCompile(`(?i)\b(?:https?://|ftp://|www\.)[^\s<>"']+`), ph: PhURL, need: "/wW", trim: trimURL},
	{re: regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`), need: "0123456789", ph: PhIP},
	{re: regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b`), ph: PhIP, need: ":"},
	{re: regexp.MustCompile(`(?i)\b(?:SSN|SS#|social security(?: number| no\.?| #)?)\s*[:#]?\s*(\d{3}[\s\-]?\d{2}[\s\-]?\d{4})\b`), need: "0123456789", ph: PhSSN, group: 1},
	{re: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), need: "0123456789", ph: PhSSN},
	{re: regexp.MustCompile(`(?i)\b(?:MRN|MR#|medical record(?: number| no\.?| #)?|med rec(?: no\.?| #)?|patient id|pt id|account(?: number| no\.?| #)?|acct\.?(?: no\.?| #)?|chart(?: number| no\.?| #)|member id|insurance id|policy(?: number| no\.?| #))\s*[:#]?\s*([a-z0-9][a-z0-9\-]{2,})`), need: "0123456789", ph: PhID, group: 1, check: hasDigit},
	{re: regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+\-]\d{2}:\d{2})?)?\b`), need: "0123456789", ph: PhDate, date: true},
	{re: regexp.MustCompile(`\b\d{1,2}[/\-.]\d{1,2}[/\-.](?:\d{4}|\d{2})\b`), need: "0123456789", ph: PhDate, date: true},
	{re: regexp.MustCompile(`(?i)\b` + monthRe + `\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4}\b`), need: "0123456789", ph: PhDate, date: true},
	{re: regexp.MustCompile(`(?i)\b\d{1,2}(?:st|nd|rd|th)?\s+` + monthRe + `\.?,?\s+\d{4}\b`), need: "0123456789", ph: PhDate, date: true},
	{re: regexp.MustCompile(`(?:\+?1[\s.\-]?)?(?:\(\d{3}\)[\s.\-]?|\b\d{3}[\s.\-]?)\d{3}[\s.\-]?\d{4}\b`), need: "0123456789", ph: PhPhone},
	{re: regexp.MustCompile(`\b\d{3}[\-.]\d{4}\b`), need: "0123456789", ph: PhPhone},
}

var dateLayouts = []string{
	"2006-01-02T15:04:05Z07:00", "2006-01-02T15:04:05.999999999Z07:00", "2006-01-02T15:04Z07:00",
	"2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02",
	"1/2/2006", "1-2-2006", "1.2.2006", "1/2/06", "1-2-06",
	"January 2 2006", "Jan 2 2006", "2 January 2006", "2 Jan 2006",
}

var ordinal = regexp.MustCompile(`(\d)(?:st|nd|rd|th)\b`)

func parseDate(m string) (time.Time, bool) {
	s := ordinal.ReplaceAllString(m, "$1")
	s = strings.NewReplacer(",", "", ". ", " ").Replace(s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 4 && unicode.IsLetter(rune(s[0])) {
		// Normalise the month name so "SEPT" and "sep" both parse.
		f := strings.Fields(s)
		f[0] = canonMonth(f[0])
		s = strings.Join(f, " ")
	} else if f := strings.Fields(s); len(f) == 3 {
		f[1] = canonMonth(f[1])
		s = strings.Join(f, " ")
	}
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func canonMonth(w string) string {
	w = strings.ToLower(strings.TrimSuffix(w, "."))
	for _, m := range monthNames {
		if len(w) >= 3 && strings.HasPrefix(strings.ToLower(m), w[:3]) {
			if len(w) > 3 && w != "sept" {
				return m
			}
			return m[:3]
		}
	}
	return w
}

// Text scrubs one string for the given patient ("Patient/<id>", or "" for
// patterns only) and returns the result with counts by placeholder.
func (s *Scrubber) Text(text, patientRef string) (string, Report) {
	var r Report
	r.Patient = patientRef
	out := s.text(text, patientRef, &r)
	return out, r
}

func (s *Scrubber) text(text, ref string, r *Report) string {
	if text == "" {
		return text
	}
	if m := s.Known.matcher(ref); m != nil {
		if m.text != nil {
			text = replaceKnown(text, m, r)
		}
		if m.phones != nil {
			text = replaceBounded(text, m.phones, func(string) string { r.add(PhPhone, 1); return PhPhone })
		}
	}
	for _, p := range patterns {
		text = s.applyPattern(text, p, r)
	}
	return text
}

func (s *Scrubber) applyPattern(text string, p pattern, r *Report) string {
	if p.need != "" && !strings.ContainsAny(text, p.need) {
		return text
	}
	idx := p.re.FindAllStringSubmatchIndex(text, -1)
	if idx == nil {
		return text
	}
	var b strings.Builder
	last := 0
	for _, loc := range idx {
		a, z := loc[2*p.group], loc[2*p.group+1]
		if a < 0 {
			continue
		}
		m := text[a:z]
		if p.check != nil && !p.check(m) {
			continue
		}
		rep := p.ph
		if p.date && s.Dates == DatesShift {
			if t, ok := parseDate(m); ok {
				rep = t.AddDate(0, 0, s.ShiftDays).Format("2006-01-02")
			}
		}
		keep := ""
		if p.trim != nil {
			keep = p.trim(m)
		}
		r.add(p.ph, 1)
		b.WriteString(text[last:a])
		b.WriteString(rep)
		b.WriteString(keep)
		last = z
	}
	b.WriteString(text[last:])
	return b.String()
}

func isWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// replaceBounded replaces matches that sit on word boundaries. Go's \b is
// ASCII only, so "José" would never match with it; this checks Unicode letters.
func replaceBounded(text string, re *regexp.Regexp, rep func(m string) string) string {
	var b strings.Builder
	last, pos := 0, 0
	for pos <= len(text) {
		loc := re.FindStringIndex(text[pos:])
		if loc == nil {
			break
		}
		a, z := pos+loc[0], pos+loc[1]
		if z == a || !bounded(text, a, z) {
			_, size := utf8.DecodeRuneInString(text[a:])
			if size == 0 {
				break
			}
			pos = a + size
			continue
		}
		b.WriteString(text[last:a])
		b.WriteString(rep(text[a:z]))
		last, pos = z, z
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

func bounded(text string, a, z int) bool {
	first, _ := utf8.DecodeRuneInString(text[a:])
	lastR, _ := utf8.DecodeLastRuneInString(text[:z])
	if isWord(first) && a > 0 {
		prev, _ := utf8.DecodeLastRuneInString(text[:a])
		if isWord(prev) {
			return false
		}
	}
	if isWord(lastR) && z < len(text) {
		next, _ := utf8.DecodeRuneInString(text[z:])
		if isWord(next) {
			return false
		}
	}
	return true
}

var spaces = regexp.MustCompile(`\s+`)

func replaceKnown(text string, m *matcher, r *Report) string {
	var b strings.Builder
	last := 0
	for last < len(text) {
		loc := m.text.FindStringSubmatchIndex(text[last:])
		if loc == nil {
			break
		}
		a, z := last+loc[2], last+loc[3]
		ph, ok := m.kinds[strings.ToLower(spaces.ReplaceAllString(text[a:z], " "))]
		if !ok {
			ph = PhName
		}
		r.add(ph, 1)
		b.WriteString(text[last:a])
		b.WriteString(ph)
		// Resume at the end of the term, not of the trailing separator, so
		// "Okonkwo Okonkwo" loses both words.
		last = z
	}
	if b.Len() == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

var tag = regexp.MustCompile(`<[^>]*>`)

// html scrubs only the text between tags, so attributes such as xmlns stay valid.
func (s *Scrubber) html(div, ref string, r *Report) string {
	var b strings.Builder
	last := 0
	for _, loc := range tag.FindAllStringIndex(div, -1) {
		b.WriteString(s.text(div[last:loc[0]], ref, r))
		b.WriteString(div[loc[0]:loc[1]])
		last = loc[1]
	}
	b.WriteString(s.text(div[last:], ref, r))
	return b.String()
}

// PatientRef finds the patient a resource belongs to: its own id for a
// Patient, otherwise subject, patient or beneficiary. It returns "" when none
// points to a Patient.
func PatientRef(res map[string]any) string {
	if rt, _ := res["resourceType"].(string); rt == "Patient" {
		if id, _ := res["id"].(string); id != "" {
			return "Patient/" + id
		}
		return ""
	}
	for _, k := range []string{"subject", "patient", "beneficiary"} {
		ref, _ := res[k].(map[string]any)
		s, _ := ref["reference"].(string)
		if i := strings.LastIndex(s, "Patient/"); i >= 0 {
			id := s[i+len("Patient/"):]
			if j := strings.Index(id, "/"); j >= 0 {
				id = id[:j]
			}
			return "Patient/" + id
		}
		if id, ok := strings.CutPrefix(s, "urn:uuid:"); ok && id != "" {
			return "Patient/" + id
		}
	}
	return ""
}

// Resource scrubs the free-text fields of one resource, using the patient it
// points to. The input is not changed.
func (s *Scrubber) Resource(raw []byte) ([]byte, Report, error) {
	return s.resource(raw, "", false)
}

// ResourceFor scrubs a resource using known values for the given patient,
// whatever the resource itself points to.
func (s *Scrubber) ResourceFor(raw []byte, patientRef string) ([]byte, Report, error) {
	return s.resource(raw, patientRef, true)
}

func (s *Scrubber) resource(raw []byte, ref string, fixed bool) ([]byte, Report, error) {
	var r Report
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, r, fmt.Errorf("scrub: resource JSON: %w", err)
	}
	root, ok := v.(map[string]any)
	if !ok {
		return nil, r, fmt.Errorf("scrub: resource is not a JSON object")
	}
	if !fixed {
		ref = PatientRef(root)
	}
	r.Patient = ref
	r.NoPatient = s.Known.matcher(ref) == nil
	s.walk(root, "", ref, &r)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return nil, r, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), r, nil
}

// Fields lists the free-text fields that are scanned, for documentation.
var Fields = []string{
	"text.div (narrative of any resource, including contained resources)",
	"note[].text (any Annotation)",
	"Observation.valueString (including component.valueString)",
	"DocumentReference.description",
	"comment (any field named comment, at any depth)",
	"Communication.payload[].contentString",
	"Attachment.data when contentType is text/plain",
}

func (s *Scrubber) walk(v any, rt, ref string, r *Report) {
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			s.walk(x, rt, ref, r)
		}
	case map[string]any:
		if own, ok := t["resourceType"].(string); ok {
			rt = own
		}
		for k, val := range t {
			str, isStr := val.(string)
			switch {
			case k == "text":
				if n, ok := val.(map[string]any); ok {
					if div, ok := n["div"].(string); ok {
						n["div"] = s.html(div, ref, r)
					}
				}
			case k == "note":
				if notes, ok := val.([]any); ok {
					for _, n := range notes {
						if a, ok := n.(map[string]any); ok {
							if txt, ok := a["text"].(string); ok {
								a["text"] = s.text(txt, ref, r)
							}
						}
					}
				}
			case isStr && k == "comment",
				isStr && k == "valueString" && rt == "Observation",
				isStr && k == "description" && rt == "DocumentReference",
				isStr && k == "contentString" && rt == "Communication":
				t[k] = s.text(str, ref, r)
			}
		}
		if ct, ok := t["contentType"].(string); ok && isTextPlain(ct) {
			if data, ok := t["data"].(string); ok {
				dec, err := base64.StdEncoding.DecodeString(data)
				if err != nil || !utf8.Valid(dec) {
					// Cannot read it, so cannot scrub it: drop it rather than pass it on.
					delete(t, "data")
					r.DroppedAttachments++
				} else {
					t["data"] = base64.StdEncoding.EncodeToString([]byte(s.text(string(dec), ref, r)))
				}
			}
		}
		for _, val := range t {
			switch val.(type) {
			case map[string]any, []any:
				s.walk(val, rt, ref, r)
			}
		}
	}
}

func isTextPlain(ct string) bool {
	mt, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(mt), "text/plain")
}
