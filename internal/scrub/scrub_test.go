package scrub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Synthetic patients. None of these people exist.
const patientHope = `{"resourceType":"Patient","id":"p1",
"name":[{"use":"official","family":"Okonkwo","given":["Hope","Marguerite"]}],
"telecom":[{"system":"phone","value":"(617) 555-0142"},{"system":"email","value":"hope.okonkwo@example.org"},{"system":"url","value":"https://hopeblog.example.net/me"},{"system":"other","value":"skype-hokonkwo"}],
"address":[{"line":["48 Larchmont Avenue"],"city":"Somerville","state":"MA","postalCode":"02144"}],
"identifier":[{"system":"urn:mrn","value":"MRN-7781234"},{"system":"urn:ssn","value":"912-44-1876"}],
"birthDate":"1962-03-15",
"contact":[{"name":{"family":"Okonkwo","given":["Daniel"]},"telecom":[{"system":"phone","value":"617-555-0199"}]}]}`

const patientWill = `{"resourceType":"Patient","id":"p2",
"name":[{"family":"Brown","given":["Will"]},{"text":"Billy Brown"}],
"telecom":[{"system":"phone","value":"+1 312 555 0187"},{"system":"email","value":"wbrown77@example.com"}],
"address":[{"line":["1200 N Clark St Apt 5B"],"city":"Hope","postalCode":"60614-2201"}],
"identifier":[{"value":"SYN-44120"}],"birthDate":"1990-11-02"}`

const patientJose = `{"resourceType":"Patient","id":"p3",
"name":[{"family":"Hernández","given":["José","Al"]}],
"telecom":[{"system":"email","value":"jose.h@example.com"},{"system":"phone","value":"555"}],
"address":[{"line":["9 Rue Saint-Denis"],"city":"Quincy"}],
"identifier":[{"value":"77"}],"birthDate":"1955-07-04"}`

func newKnown(t testing.TB) *Known {
	t.Helper()
	k := NewKnown()
	for _, p := range []string{patientHope, patientWill, patientJose} {
		if err := k.AddPatient([]byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	return k
}

type seeded struct {
	patient string
	note    string
	planted []string // every value here must be gone
	keep    []string // every value here must stay
}

// seededNotes is the measured set: 34 notes, each with planted identifiers.
var seededNotes = []seeded{
	{"Patient/p1", "Hope Okonkwo seen today for follow-up of hypertension.", []string{"Hope Okonkwo"}, []string{"hypertension", "follow-up"}},
	{"Patient/p1", "Pt Okonkwo reports chest pain, no hope of quick relief.", []string{"Okonkwo"}, []string{"chest pain", "hope"}},
	{"Patient/p1", "Called patient at (617) 555-0142, left voicemail.", []string{"(617) 555-0142", "555-0142"}, []string{"voicemail"}},
	{"Patient/p1", "Call back on 617.555.0142 or 6175550142.", []string{"617.555.0142", "6175550142"}, nil},
	{"Patient/p1", "Daughter-in-law Marguerite asked about meds; email hope.okonkwo@example.org.", []string{"Marguerite", "hope.okonkwo@example.org"}, []string{"meds"}},
	{"Patient/p1", "Lives at 48 Larchmont Avenue, Somerville 02144.", []string{"48 Larchmont Avenue", "Somerville", "02144"}, nil},
	{"Patient/p1", "DOB 03/15/1962. Graves disease, on methimazole 10 mg.", []string{"03/15/1962"}, []string{"Graves disease", "methimazole 10 mg"}},
	{"Patient/p1", "Born March 15, 1962; BP 120/80, HbA1c 7.2%.", []string{"March 15, 1962"}, []string{"BP 120/80", "HbA1c 7.2%"}},
	{"Patient/p1", "MRN-7781234 confirmed at check-in.", []string{"MRN-7781234"}, []string{"check-in"}},
	{"Patient/p1", "Son Daniel Okonkwo (617-555-0199) is the health care proxy.", []string{"Daniel Okonkwo", "617-555-0199", "Daniel"}, []string{"health care proxy"}},
	{"Patient/p1", "OKONKWO, HOPE  -  lower back pain, may need PT.", []string{"OKONKWO, HOPE", "Okonkwo"}, []string{"lower back pain", "may need PT"}},
	{"Patient/p1", "Mrs. Okonkwo declined the flu shot.", []string{"Mrs. Okonkwo"}, []string{"flu shot"}},
	{"Patient/p1", "Patient blog https://hopeblog.example.net/me mentions anxiety.", []string{"hopeblog.example.net"}, []string{"anxiety"}},
	{"Patient/p1", "Contact via skype-hokonkwo after 5 pm.", []string{"skype-hokonkwo"}, []string{"after 5 pm"}},
	{"Patient/p1", "SSN 912-44-1876 on the insurance form.", []string{"912-44-1876"}, []string{"insurance form"}},
	{"Patient/p1", "hope   okonkwo was afebrile, mass in left breast noted.", []string{"hope   okonkwo"}, []string{"afebrile", "mass in left breast"}},
	{"Patient/p2", "Will Brown presents with brown sputum and cough; will start azithromycin.", []string{"Will Brown"}, []string{"brown sputum", "will start azithromycin"}},
	{"Patient/p2", "Mr. Brown phoned from +1 312 555 0187.", []string{"Mr. Brown", "312 555 0187"}, nil},
	{"Patient/p2", "Billy Brown is a nickname on file; email wbrown77@example.com.", []string{"Billy Brown", "wbrown77@example.com", "Billy"}, nil},
	{"Patient/p2", "Address 1200 N Clark St Apt 5B, zip 60614-2201 or 60614.", []string{"1200 N Clark St Apt 5B", "60614-2201", "60614"}, nil},
	{"Patient/p2", "Record SYN-44120 merged. DOB 11/2/1990.", []string{"SYN-44120", "11/2/1990"}, nil},
	{"Patient/p2", "Born 2 November 1990, now with type 2 diabetes.", []string{"2 November 1990"}, []string{"type 2 diabetes"}},
	{"Patient/p2", "Brown, Will - Wilson disease screen negative.", []string{"Brown, Will"}, []string{"Wilson disease", "negative"}},
	{"Patient/p3", "José Hernández, 70 y/o, seen for COPD exacerbation.", []string{"José Hernández", "José", "Hernández"}, []string{"COPD exacerbation"}},
	{"Patient/p3", "HERNÁNDEZ reports dyspnea; email jose.h@example.com.", []string{"HERNÁNDEZ", "jose.h@example.com"}, []string{"dyspnea"}},
	{"Patient/p3", "Lives at 9 Rue Saint-Denis in Quincy. DOB July 4, 1955.", []string{"9 Rue Saint-Denis", "Quincy", "July 4, 1955"}, nil},
	{"", "MRN: 123456 admitted via ED.", []string{"123456"}, []string{"MRN", "admitted via ED"}},
	{"", "Medical record number 00-998877 transferred.", []string{"00-998877"}, []string{"transferred"}},
	{"", "Neighbor phoned (212) 555-0100 and 212-555-0101 and 555-0102.", []string{"(212) 555-0100", "212-555-0101", "555-0102"}, nil},
	{"", "Results sent to dr.smith@clinic.example.com and http://portal.example.com/x?id=9.", []string{"dr.smith@clinic.example.com", "portal.example.com"}, nil},
	{"", "Login from 10.20.30.40 and 2001:0db8:85a3:0000:0000:8a2e:0370:7334.", []string{"10.20.30.40", "2001:0db8:85a3:0000:0000:8a2e:0370:7334"}, nil},
	{"", "Seen 2024-01-05T09:30:00Z, again on 01/19/2024 and Feb. 2nd, 2024.", []string{"2024-01-05", "01/19/2024", "Feb. 2nd, 2024"}, nil},
	{"", "SSN: 123456789 on file. Visit 5 Jan 2024.", []string{"123456789", "5 Jan 2024"}, nil},
	{"", "Visit www.example.org/help. Social security no. 321 54 9876.", []string{"www.example.org", "321 54 9876"}, []string{"Visit"}},
}

func TestSeededRemovalRate(t *testing.T) {
	t.Parallel()
	s := &Scrubber{Known: newKnown(t)}
	if len(seededNotes) < 30 {
		t.Fatalf("seeded set has %d notes, need at least 30", len(seededNotes))
	}
	planted, removed := 0, 0
	for i, n := range seededNotes {
		out, _ := s.Text(n.note, n.patient)
		low := strings.ToLower(out)
		for _, p := range n.planted {
			planted++
			if strings.Contains(low, strings.ToLower(p)) {
				t.Errorf("note %d: %q still present in %q", i, p, out)
			} else {
				removed++
			}
		}
		for _, k := range n.keep {
			if !strings.Contains(out, k) {
				t.Errorf("note %d: clinical text %q lost in %q", i, k, out)
			}
		}
	}
	t.Logf("seeded set: %d notes, %d planted values, %d removed (%.1f%%)",
		len(seededNotes), planted, removed, 100*float64(removed)/float64(planted))
}

func TestClinicalWordsStay(t *testing.T) {
	t.Parallel()
	s := &Scrubber{Known: newKnown(t)}
	note := "There is hope. Will may improve; brown discharge, May follow-up, Graves disease, Wilson disease, mass, Bell palsy, 120/80, 2.5 mg, 1962 cohort."
	for _, ref := range []string{"Patient/p1", "Patient/p2", "Patient/p3"} {
		out, r := s.Text(note, ref)
		if out != note {
			t.Errorf("%s changed clinical text:\n got %q\nwant %q (%v)", ref, out, note, r.Counts)
		}
	}
}

// TestKnownMisses pins the documented gaps so the docs stay true.
func TestKnownMisses(t *testing.T) {
	t.Parallel()
	s := &Scrubber{Known: newKnown(t)}
	cases := []struct{ ref, note, stays string }{
		{"Patient/p1", "Hope said she is tired.", "Hope"},                       // stop-word name alone
		{"Patient/p1", "Okonkow seen today.", "Okonkow"},                        // misspelling
		{"Patient/p1", "Her sister Ngozi visited.", "Ngozi"},                    // relative not on Patient
		{"Patient/p2", "Moved back to Hope last year.", "Hope"},                 // stop-word city
		{"Patient/p3", "Al came in alone.", "Al"},                               // shorter than MinTokenLen
		{"Patient/p1", "Born in 1962.", "1962"},                                 // year alone
		{"Patient/p1", "UK mobile 07700 900123.", "07700 900123"},               // non-US phone
		{"", "Hope Okonkwo seen today.", "Hope Okonkwo"},                        // no patient link
		{"Patient/p1", "Seen on the fifteenth of March.", "fifteenth of March"}, // date in words
	}
	for _, c := range cases {
		out, _ := s.Text(c.note, c.ref)
		if !strings.Contains(out, c.stays) {
			t.Errorf("%q: expected the documented miss %q to remain, got %q", c.note, c.stays, out)
		}
	}
}

func TestBoundaries(t *testing.T) {
	t.Parallel()
	s := &Scrubber{Known: newKnown(t)}
	cases := []struct{ ref, in, want string }{
		{"Patient/p1", "Okonkwos and xOkonkwo stay", "Okonkwos and xOkonkwo stay"},
		{"Patient/p1", "okonkwo.", "[NAME]."},
		{"Patient/p1", "(Okonkwo)", "([NAME])"},
		{"Patient/p1", "Okonkwo-Smith", "[NAME]-Smith"},
		{"Patient/p1", "Somervilles", "Somervilles"},
		{"Patient/p1", "Marguerite Okonkwo", "[NAME] [NAME]"},
		{"Patient/p1", "Hope M. Okonkwo", "[NAME]"},
		{"Patient/p3", "Josélito", "Josélito"},
		{"Patient/p3", "José.", "[NAME]."},
		{"Patient/p3", "AJosé", "AJosé"},
		{"", "ID 1234567890123 is long", "ID 1234567890123 is long"},
		{"", "patient id was checked", "patient id was checked"},
		{"", "Okonkwo", "Okonkwo"},
		{"", "", ""},
		{"Patient/unknown", "Okonkwo", "Okonkwo"},
	}
	for _, c := range cases {
		got, _ := s.Text(c.in, c.ref)
		if got != c.want {
			t.Errorf("Text(%q, %q) = %q, want %q", c.in, c.ref, got, c.want)
		}
	}
}

func TestDateShift(t *testing.T) {
	t.Parallel()
	s := &Scrubber{Dates: DatesShift, ShiftDays: 10}
	cases := map[string]string{
		"on 2024-01-05":           "on 2024-01-15",
		"on 2024-01-05T09:30:00Z": "on 2024-01-15",
		"on 01/19/2024":           "on 2024-01-29",
		"on 1/2/24":               "on 2024-01-12",
		"on Feb. 2nd, 2024":       "on 2024-02-12",
		"on September 3 2024":     "on 2024-09-13",
		"on Sept 3, 2024":         "on 2024-09-13",
		"on 5 Jan 2024":           "on 2024-01-15",
		"on 13/45/2024":           "on [DATE]",
		"on 31.12.2024":           "on [DATE]", // day-first is not read, so it is replaced
	}
	for in, want := range cases {
		got, r := s.Text(in, "")
		if got != want {
			t.Errorf("shift %q = %q, want %q", in, got, want)
		}
		if r.Counts[PhDate] != 1 {
			t.Errorf("shift %q counted %v", in, r.Counts)
		}
	}
}

func TestResourceFields(t *testing.T) {
	t.Parallel()
	s := &Scrubber{Known: newKnown(t)}
	plain := base64.StdEncoding.EncodeToString([]byte("Hope Okonkwo called 617-555-0142."))
	res := `{"resourceType":"Observation","id":"o1","subject":{"reference":"Patient/p1"},
"text":{"status":"generated","div":"<div xmlns=\"http://www.w3.org/1999/xhtml\"><p>Okonkwo: <b>glucose</b> high</p></div>"},
"code":{"text":"Glucose"},
"valueString":"Reported by Hope Okonkwo",
"note":[{"text":"call (617) 555-0142","authorString":"Okonkwo stays here"}],
"component":[{"valueString":"Somerville"}],
"interpretation":[{"text":"Okonkwo in a code label stays"}],
"extension":[{"url":"x","valueAttachment":{"contentType":"text/plain; charset=utf-8","data":"` + plain + `"}},
  {"url":"y","valueAttachment":{"contentType":"application/pdf","data":"` + plain + `"}},
  {"url":"z","comment":"OKONKWO"}],
"valueQuantity":{"value":5.10}}`
	out, r, err := s.Resource([]byte(res))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	str := string(out)
	for _, want := range []string{
		`xmlns=\"http://www.w3.org/1999/xhtml\"`, `<p>[NAME]: <b>glucose</b> high</p>`,
		`"valueString":"Reported by [NAME]"`, `"text":"call [PHONE]"`, `"authorString":"Okonkwo stays here"`,
		`"valueString":"[ADDRESS]"`, `"text":"Okonkwo in a code label stays"`, `"comment":"[NAME]"`, `"value":5.10`,
	} {
		if !strings.Contains(str, want) {
			t.Errorf("missing %s in %s", want, str)
		}
	}
	exts := m["extension"].([]any)
	got, _ := base64.StdEncoding.DecodeString(exts[0].(map[string]any)["valueAttachment"].(map[string]any)["data"].(string))
	if string(got) != "[NAME] called [PHONE]." {
		t.Errorf("text attachment = %q", got)
	}
	if exts[1].(map[string]any)["valueAttachment"].(map[string]any)["data"] != plain {
		t.Error("pdf attachment must not be touched")
	}
	if r.Patient != "Patient/p1" || r.NoPatient || r.Total() < 7 {
		t.Errorf("report = %+v", r)
	}
}

func TestResourceTypesAndRefs(t *testing.T) {
	t.Parallel()
	s := &Scrubber{Known: newKnown(t)}
	cases := []struct{ in, want, ref string }{
		{`{"resourceType":"DocumentReference","subject":{"reference":"https://x/fhir/Patient/p2/_history/1"},"description":"Will Brown letter"}`, `"description":"[NAME] letter"`, "Patient/p2"},
		{`{"resourceType":"Communication","subject":{"reference":"urn:uuid:p3"},"payload":[{"contentString":"Hola José"}]}`, `"contentString":"Hola [NAME]"`, "Patient/p3"},
		{`{"resourceType":"Claim","patient":{"reference":"Patient/p1"},"item":[{"comment":"Okonkwo"}]}`, `"comment":"[NAME]"`, "Patient/p1"},
		{`{"resourceType":"Patient","id":"p1","text":{"div":"<div>Hope Okonkwo</div>"}}`, `<div>[NAME]</div>`, "Patient/p1"},
		{`{"resourceType":"Encounter","description":"Okonkwo","valueString":"Okonkwo","subject":{"reference":"Group/1"}}`, `"description":"Okonkwo"`, ""},
		{`{"resourceType":"Patient","text":{"div":"<div>x</div>"}}`, `<div>x</div>`, ""},
	}
	for _, c := range cases {
		out, r, err := s.Resource([]byte(c.in))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), c.want) {
			t.Errorf("%s\n got %s\nwant %s", c.in, out, c.want)
		}
		if r.Patient != c.ref {
			t.Errorf("patient ref %q, want %q", r.Patient, c.ref)
		}
	}
	out, r, err := s.ResourceFor([]byte(`{"resourceType":"Observation","valueString":"Okonkwo"}`), "Patient/p1")
	if err != nil || !strings.Contains(string(out), "[NAME]") || r.NoPatient {
		t.Errorf("ResourceFor: %s %+v %v", out, r, err)
	}
}

func TestBadInput(t *testing.T) {
	t.Parallel()
	s := &Scrubber{}
	if _, _, err := s.Resource([]byte(`{bad`)); err == nil {
		t.Error("want error on bad JSON")
	}
	if _, _, err := s.Resource([]byte(`[1]`)); err == nil {
		t.Error("want error on non-object")
	}
	res := `{"resourceType":"DocumentReference","content":[{"attachment":{"contentType":"TEXT/PLAIN","data":"!!not base64"}},{"attachment":{"contentType":"text/plain","data":"` +
		base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe}) + `"}}]}`
	out, r, err := s.Resource([]byte(res))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), `"data"`) || r.DroppedAttachments != 2 || !r.NoPatient {
		t.Errorf("unreadable attachments must be dropped: %s %+v", out, r)
	}
	k := NewKnown()
	if err := k.AddPatient([]byte(`{`)); err == nil {
		t.Error("want JSON error")
	}
	if err := k.AddPatient([]byte(`{"resourceType":"Observation","id":"x"}`)); !errors.Is(err, ErrNotPatient) {
		t.Errorf("want ErrNotPatient, got %v", err)
	}
	if err := k.AddPatient([]byte(`{"resourceType":"Patient"}`)); err == nil {
		t.Error("want error for missing id")
	}
}

func TestKnownTerms(t *testing.T) {
	t.Parallel()
	k := NewKnown()
	k.MinTokenLen = 5
	if err := k.AddPatient([]byte(patientWill)); err != nil {
		t.Fatal(err)
	}
	if k.Len() != 1 || k.Terms("Patient/none") != nil {
		t.Fatal("bad Len or Terms")
	}
	has := map[string]string{}
	for _, tm := range k.Terms("Patient/p2") {
		has[tm.Text] = tm.Placeholder
	}
	if has["Will"] != "" || has["Brown"] != "" || has["Clark"] != "" || has["Billy"] != PhName {
		t.Errorf("stop words and short words must not be single terms: %v", has)
	}
	if has["Will Brown"] != PhName || has["3125550187"] != PhPhone || has["1990-11-02"] != PhDOB || has["November 2, 1990"] != PhDOB {
		t.Errorf("missing terms: %v", has)
	}
	// Adding the same patient again extends the set and recompiles.
	s := &Scrubber{Known: k}
	if out, _ := s.Text("Will Brown", "Patient/p2"); out != "[NAME]" {
		t.Error(out)
	}
	if err := k.AddPatient([]byte(`{"resourceType":"Patient","id":"p2","name":[{"given":["Zebulon"]}]}`)); err != nil {
		t.Fatal(err)
	}
	if out, _ := s.Text("Zebulon", "Patient/p2"); out != "[NAME]" {
		t.Errorf("second pass not applied: %q", out)
	}
	if !IsStopWord(" HOPE ") || IsStopWord("Okonkwo") {
		t.Error("IsStopWord")
	}
	if dateForms("1990") != nil {
		t.Error("partial dates have no forms")
	}
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	s := &Scrubber{Known: newKnown(t)}
	done := make(chan string, 16)
	for i := 0; i < 16; i++ {
		go func() {
			out, _ := s.Text("Hope Okonkwo at 617-555-0142", "Patient/p1")
			done <- out
		}()
	}
	for i := 0; i < 16; i++ {
		if out := <-done; out != "[NAME] at [PHONE]" {
			t.Errorf("got %q", out)
		}
	}
}

func BenchmarkResource(b *testing.B) {
	s := &Scrubber{Known: newKnown(b)}
	var notes []string
	for _, n := range seededNotes {
		notes = append(notes, `{"text":`+jsonString(n.note)+`}`)
	}
	res := []byte(`{"resourceType":"Observation","subject":{"reference":"Patient/p1"},"text":{"div":"<div>Hope Okonkwo 617-555-0142</div>"},"note":[` + strings.Join(notes, ",") + `]}`)
	b.SetBytes(int64(len(res)))
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := s.Resource(res); err != nil {
			b.Fatal(err)
		}
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
