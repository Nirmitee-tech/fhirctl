// Package seed makes deterministic synthetic FHIR R4 test data.
//
// The data is synthetic and is not clinically realistic. Names come from a
// built-in list of obviously fake names, phone numbers sit in the fictional
// 555-0100 to 555-0199 range, and emails use example.com. Codes (LOINC,
// SNOMED CT, RxNorm) are common examples picked by hand. They were not checked
// against a terminology server, and the mix of conditions, medicines and
// results does not follow any real population.
//
// The same Options give byte-identical output on every run and platform:
// one random source seeded from Options.Seed drives every choice, dates come
// from a fixed base date, and JSON keys are written in sorted order.
package seed

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"
)

// Options controls one run.
type Options struct {
	Patients int    // number of patients; must be at least 1
	Seed     uint64 // the same seed gives the same output
	Notes    bool   // add free-text notes that carry the patient's own name and phone
}

// Types lists the resource types written, in load order (referenced types first).
var Types = []string{"Patient", "Encounter", "Observation", "Condition", "MedicationRequest", "AllergyIntolerance"}

// Code systems used in the data.
const (
	LOINC     = "http://loinc.org"
	SNOMED    = "http://snomed.info/sct"
	RxNorm    = "http://www.nlm.nih.gov/research/umls/rxnorm"
	ActCode   = "http://terminology.hl7.org/CodeSystem/v3-ActCode"
	UCUM      = "http://unitsofmeasure.org"
	obsCat    = "http://terminology.hl7.org/CodeSystem/observation-category"
	condClin  = "http://terminology.hl7.org/CodeSystem/condition-clinical"
	condVer   = "http://terminology.hl7.org/CodeSystem/condition-ver-status"
	allerClin = "http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical"
)

// Obviously fake names. Every word is at least three letters and is not a
// common English word, so the scrubber treats each one as a name.
var (
	givenNames  = []string{"Testy", "Sampla", "Demora", "Fakely", "Mockton", "Placida", "Dummond", "Fixtura", "Stubbin", "Proxima", "Synthia", "Exampla"}
	familyNames = []string{"Testperson", "Samplesen", "Fakenamer", "Placeholdt", "Dummyson", "Mockridge", "Fixturez", "Stubworth", "Synthetica", "Examplov"}
	cities      = []string{"Testville", "Sampleton", "Fakesburg", "Mockford", "Demoport"}
	streets     = []string{"Test Street", "Sample Avenue", "Fixture Road", "Mock Lane"}
	areaCodes   = []string{"201", "312", "415", "617", "702"}
	genders     = []string{"female", "male", "other", "unknown"}
)

type coding struct{ system, code, display string }

type condition struct {
	code coding
	med  coding // RxNorm medicine prescribed for it
	psy  bool   // carries the PSY sensitivity label
}

var conditions = []condition{
	{coding{SNOMED, "38341003", "Hypertensive disorder"}, coding{RxNorm, "197361", "Amlodipine 5 MG Oral Tablet"}, false},
	{coding{SNOMED, "44054006", "Diabetes mellitus type 2"}, coding{RxNorm, "860975", "Metformin hydrochloride 500 MG Oral Tablet"}, false},
	{coding{SNOMED, "195967001", "Asthma"}, coding{RxNorm, "745679", "Albuterol 0.09 MG/ACTUAT Metered Dose Inhaler"}, false},
	{coding{SNOMED, "55822004", "Hyperlipidemia"}, coding{RxNorm, "617312", "Atorvastatin 10 MG Oral Tablet"}, false},
	{coding{SNOMED, "35489007", "Depressive disorder"}, coding{RxNorm, "312938", "Sertraline 50 MG Oral Tablet"}, true},
}

var allergies = []coding{
	{SNOMED, "91936005", "Allergy to penicillin"},
	{SNOMED, "91935009", "Allergy to peanut"},
	{SNOMED, "300913006", "Allergy to shellfish"},
}

type lab struct {
	code     coding
	unit     string
	lo, span float64
}

var labs = []lab{
	{coding{LOINC, "2345-7", "Glucose [Mass/volume] in Serum or Plasma"}, "mg/dL", 70, 80},
	{coding{LOINC, "718-7", "Hemoglobin [Mass/volume] in Blood"}, "g/dL", 11, 6},
	{coding{LOINC, "2093-3", "Cholesterol [Mass/volume] in Serum or Plasma"}, "mg/dL", 140, 120},
}

// base is the fixed start date, so output never depends on the clock.
var base = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

type gen struct {
	o    Options
	r    *rand.Rand
	emit func(string, []byte) error
	n    map[string]int
	pfx  string
}

// Generate makes the data and calls emit once per resource, Patients first
// and then each patient's other resources. It stops at the first emit error.
func Generate(o Options, emit func(resourceType string, record []byte) error) (map[string]int, error) {
	if o.Patients < 1 {
		return nil, errors.New("seed: patients must be at least 1")
	}
	g := &gen{o: o, r: rand.New(rand.NewPCG(o.Seed, o.Seed^0x9e3779b97f4a7c15)), emit: emit, n: map[string]int{},
		pfx: fmt.Sprintf("s%d", o.Seed)}
	for i := 1; i <= o.Patients; i++ {
		if err := g.patient(i); err != nil {
			return g.n, err
		}
	}
	return g.n, nil
}

// WriteDir writes one <Type>.ndjson file per type into dir and returns counts.
func WriteDir(o Options, dir string) (map[string]int, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	files := map[string]*os.File{}
	writers := map[string]*bufio.Writer{}
	closeAll := func() error {
		var first error
		for _, t := range Types {
			if w, ok := writers[t]; ok {
				if err := w.Flush(); err != nil && first == nil {
					first = err
				}
				if err := files[t].Close(); err != nil && first == nil {
					first = err
				}
			}
		}
		return first
	}
	for _, t := range Types {
		f, err := os.OpenFile(filepath.Join(dir, t+".ndjson"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			_ = closeAll()
			return nil, err
		}
		files[t], writers[t] = f, bufio.NewWriterSize(f, 1<<16)
	}
	n, err := Generate(o, func(t string, rec []byte) error {
		w := writers[t]
		if _, err := w.Write(rec); err != nil {
			return err
		}
		return w.WriteByte('\n')
	})
	if cerr := closeAll(); err == nil {
		err = cerr
	}
	return n, err
}

func (g *gen) put(t string, v map[string]any) error {
	b, err := json.Marshal(v) // map keys are sorted, so output is stable
	if err != nil {
		return err
	}
	g.n[t]++
	return g.emit(t, b)
}

func (g *gen) id(kind string, parts ...int) string {
	s := g.pfx + "-" + kind
	for _, p := range parts {
		s += fmt.Sprintf("-%d", p)
	}
	return s
}

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func cc(c coding) map[string]any {
	return map[string]any{"coding": []any{map[string]any{"system": c.system, "code": c.code, "display": c.display}}, "text": c.display}
}

func simple(system, code string) map[string]any {
	return map[string]any{"coding": []any{map[string]any{"system": system, "code": code}}}
}

func ref(t, id string) map[string]any { return map[string]any{"reference": t + "/" + id} }

func psyMeta() map[string]any {
	return map[string]any{"security": []any{map[string]any{"system": ActCode, "code": "PSY", "display": "psychiatry information"}}}
}

func day(d int) string { return base.AddDate(0, 0, d).Format("2006-01-02") }

func dateTime(d, minute int) string {
	return base.AddDate(0, 0, d).Add(time.Duration(minute) * time.Minute).Format(time.RFC3339)
}

// person is what a note needs to plant identifiers.
type person struct{ given, family, phone string }

func (g *gen) patient(i int) error {
	r := g.r
	p := person{given: pick(r, givenNames), family: pick(r, familyNames),
		phone: fmt.Sprintf("%s-555-01%02d", pick(r, areaCodes), r.IntN(100))}
	pid := g.id("pat", i)
	birth := base.AddDate(-18-r.IntN(70), 0, -r.IntN(365)).Format("2006-01-02")
	pat := map[string]any{
		"resourceType": "Patient", "id": pid,
		"identifier": []any{map[string]any{"system": "urn:oid:2.16.840.1.113883.19.5", "value": fmt.Sprintf("SYN%07d", i)}},
		"name":       []any{map[string]any{"use": "official", "family": p.family, "given": []any{p.given}}},
		"telecom": []any{
			map[string]any{"system": "phone", "value": p.phone, "use": "home"},
			map[string]any{"system": "email", "value": fmt.Sprintf("%s.%s.%d@example.com", p.given, p.family, i)},
		},
		"gender": pick(r, genders), "birthDate": birth,
		"address": []any{map[string]any{"line": []any{fmt.Sprintf("%d %s", 100+r.IntN(900), pick(r, streets))},
			"city": pick(r, cities), "state": "ZZ", "postalCode": fmt.Sprintf("0%04d", r.IntN(10000)), "country": "US"}},
	}
	if err := g.put("Patient", pat); err != nil {
		return err
	}

	// Conditions the patient has, chosen once so encounters, medicines and
	// conditions agree with each other.
	nc := 1 + r.IntN(2)
	chosen := r.Perm(len(conditions))[:nc]
	ne := 1 + r.IntN(3)
	start := r.IntN(600)
	var firstEnc string
	for e := 1; e <= ne; e++ {
		eid := g.id("enc", i, e)
		if e == 1 {
			firstEnc = eid
		}
		d := start + (e-1)*(30+r.IntN(60))
		min := 8*60 + r.IntN(9*60)
		enc := map[string]any{
			"resourceType": "Encounter", "id": eid, "status": "finished",
			"class":   map[string]any{"system": ActCode, "code": "AMB", "display": "ambulatory"},
			"type":    []any{cc(coding{SNOMED, "185349003", "Encounter for check up"})},
			"subject": ref("Patient", pid),
			"period":  map[string]any{"start": dateTime(d, min), "end": dateTime(d, min+20+r.IntN(40))},
		}
		if err := g.put("Encounter", enc); err != nil {
			return err
		}
		if err := g.vitals(i, e, pid, eid, dateTime(d, min+5)); err != nil {
			return err
		}
		if r.IntN(2) == 0 {
			l := pick(r, labs)
			v := l.lo + r.Float64()*l.span
			obs := g.obs(g.id("lab", i, e), pid, eid, dateTime(d, min+10), "laboratory", l.code)
			obs["valueQuantity"] = qty(v, l.unit)
			if err := g.put("Observation", obs); err != nil {
				return err
			}
		}
	}
	for k, ci := range chosen {
		c := conditions[ci]
		onset := day(start - r.IntN(1000))
		cid := g.id("cond", i, k+1)
		cond := map[string]any{
			"resourceType": "Condition", "id": cid,
			"clinicalStatus":     simple(condClin, "active"),
			"verificationStatus": simple(condVer, "confirmed"),
			"category":           []any{simple("http://terminology.hl7.org/CodeSystem/condition-category", "problem-list-item")},
			"code":               cc(c.code), "subject": ref("Patient", pid), "encounter": ref("Encounter", firstEnc),
			"onsetDateTime": onset,
		}
		if c.psy {
			cond["meta"] = psyMeta()
		}
		if g.o.Notes {
			cond["note"] = []any{map[string]any{"text": note(p, c.code.display, r)}}
		}
		if err := g.put("Condition", cond); err != nil {
			return err
		}
		mr := map[string]any{
			"resourceType": "MedicationRequest", "id": g.id("med", i, k+1),
			"status": "active", "intent": "order",
			"medicationCodeableConcept": cc(c.med),
			"subject":                   ref("Patient", pid), "encounter": ref("Encounter", firstEnc),
			"authoredOn":        dateTime(start, 9*60),
			"reasonReference":   []any{ref("Condition", cid)},
			"dosageInstruction": []any{map[string]any{"text": "Take as directed."}},
		}
		if c.psy {
			mr["meta"] = psyMeta()
		}
		if err := g.put("MedicationRequest", mr); err != nil {
			return err
		}
	}
	if r.IntN(3) == 0 {
		a := pick(r, allergies)
		al := map[string]any{
			"resourceType": "AllergyIntolerance", "id": g.id("alg", i),
			"clinicalStatus": simple(allerClin, "active"),
			"code":           cc(a), "patient": ref("Patient", pid), "recordedDate": day(start),
		}
		if g.o.Notes {
			al["note"] = []any{map[string]any{"text": note(p, a.display, r)}}
		}
		if err := g.put("AllergyIntolerance", al); err != nil {
			return err
		}
	}
	return nil
}

var noteForms = []string{
	"%[1]s %[2]s seen today for %[3]s. Patient agrees with the plan. Call back at %[4]s if symptoms worsen.",
	"Spoke with %[1]s %[2]s by phone (%[4]s) about %[3]s. Follow up in four weeks.",
	"Reviewed %[3]s with %[2]s, %[1]s. Best number is %[4]s.",
}

// note plants the patient's own name and phone in free text, for testing protect.
func note(p person, topic string, r *rand.Rand) string {
	return fmt.Sprintf(pick(r, noteForms), p.given, p.family, topic, p.phone)
}

func qty(v float64, unit string) map[string]any {
	return map[string]any{"value": float64(int(v*10)) / 10, "unit": unit, "system": UCUM, "code": unit}
}

func (g *gen) obs(id, pid, eid, when, cat string, code coding) map[string]any {
	return map[string]any{
		"resourceType": "Observation", "id": id, "status": "final",
		"category": []any{simple(obsCat, cat)},
		"code":     cc(code), "subject": ref("Patient", pid), "encounter": ref("Encounter", eid),
		"effectiveDateTime": when,
	}
}

func (g *gen) vitals(i, e int, pid, eid, when string) error {
	r := g.r
	hr := g.obs(g.id("hr", i, e), pid, eid, when, "vital-signs", coding{LOINC, "8867-4", "Heart rate"})
	hr["valueQuantity"] = qty(float64(55+r.IntN(45)), "/min")
	if err := g.put("Observation", hr); err != nil {
		return err
	}
	bp := g.obs(g.id("bp", i, e), pid, eid, when, "vital-signs", coding{LOINC, "85354-9", "Blood pressure panel with all children optional"})
	bp["component"] = []any{
		map[string]any{"code": cc(coding{LOINC, "8480-6", "Systolic blood pressure"}), "valueQuantity": qty(float64(100+r.IntN(60)), "mm[Hg]")},
		map[string]any{"code": cc(coding{LOINC, "8462-4", "Diastolic blood pressure"}), "valueQuantity": qty(float64(60+r.IntN(35)), "mm[Hg]")},
	}
	return g.put("Observation", bp)
}
