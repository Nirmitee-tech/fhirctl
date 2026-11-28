// Package flatten turns FHIR NDJSON files into one CSV file per resource type,
// with fixed columns, for spreadsheets and analytics tools.
//
// The output holds whatever patient data the input holds. Run protect first
// when the CSV files will leave the secure place where the NDJSON lives.
package flatten

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/ndjson"
)

// Columns lists the CSV header for each supported type. These are a stable
// contract: add columns only at the end, and never rename or reorder them.
var Columns = map[string][]string{
	"Patient":           {"id", "gender", "birthDate", "family", "given", "postalCode"},
	"Observation":       {"id", "status", "patient", "encounter", "effective", "code_system", "code", "code_display", "value", "unit", "components"},
	"Condition":         {"id", "patient", "clinicalStatus", "code_system", "code", "code_display", "onset"},
	"Encounter":         {"id", "status", "class", "patient", "start", "end"},
	"MedicationRequest": {"id", "status", "intent", "patient", "rxnorm", "display", "authoredOn"},
}

// Types returns the supported types in a fixed order.
func Types() []string {
	t := make([]string, 0, len(Columns))
	for k := range Columns {
		t = append(t, k)
	}
	sort.Strings(t)
	return t
}

// RxNormSystem is the code system URI for RxNorm.
const RxNormSystem = "http://www.nlm.nih.gov/research/umls/rxnorm"

// Result counts what a run did. It holds counts only, never patient data.
type Result struct {
	Rows     map[string]int // rows written per supported type
	Skipped  map[string]int // records of unsupported types, per type
	BadLines int            // lines that were not JSON objects
}

// Dir reads every *.ndjson file in in (sorted by name, skipping *.errors.ndjson)
// and writes <Type>.csv into out for each supported type. Every supported type
// gets a file, with only the header when no records were found, so tools that
// read the folder see the same files on every run. Records are read and written
// one at a time, so memory stays flat however large the input is.
func Dir(in, out string) (Result, error) {
	res := Result{Rows: map[string]int{}, Skipped: map[string]int{}}
	files, err := filepath.Glob(filepath.Join(in, "*.ndjson"))
	if err != nil {
		return res, err
	}
	sort.Strings(files)
	if err := os.MkdirAll(out, 0o700); err != nil {
		return res, err
	}
	writers := map[string]*csv.Writer{}
	var closers []*os.File
	closeAll := func() error {
		var first error
		for _, t := range Types() {
			if w := writers[t]; w != nil {
				w.Flush()
				if err := w.Error(); err != nil && first == nil {
					first = err
				}
			}
		}
		for _, f := range closers {
			if err := f.Close(); err != nil && first == nil {
				first = err
			}
		}
		return first
	}
	for _, t := range Types() {
		f, err := os.OpenFile(filepath.Join(out, t+".csv"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			closeAll()
			return res, err
		}
		closers = append(closers, f)
		w := csv.NewWriter(f)
		if err := w.Write(Columns[t]); err != nil {
			closeAll()
			return res, err
		}
		writers[t] = w
		res.Rows[t] = 0
	}
	for _, path := range files {
		if strings.HasSuffix(path, ".errors.ndjson") {
			continue
		}
		if err := file(path, writers, &res); err != nil {
			closeAll()
			return res, err
		}
	}
	return res, closeAll()
}

func file(path string, writers map[string]*csv.Writer, res *Result) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return Stream(f, writers, res)
}

// Stream flattens NDJSON from r into the writers, keyed by resource type.
func Stream(r io.Reader, writers map[string]*csv.Writer, res *Result) error {
	_, err := ndjson.Read(r, func(_ int, raw []byte) error {
		var h struct {
			ResourceType string `json:"resourceType"`
		}
		if json.Unmarshal(raw, &h) != nil {
			res.BadLines++
			return nil
		}
		w := writers[h.ResourceType]
		if w == nil {
			res.Skipped[h.ResourceType]++
			return nil
		}
		row, err := Row(raw)
		if err != nil {
			res.BadLines++
			return nil
		}
		res.Rows[h.ResourceType]++
		return w.Write(row)
	}, func(*ndjson.LineError) { res.BadLines++ })
	return err
}

// ErrUnsupported means Row was given a type that has no CSV columns.
var ErrUnsupported = errors.New("resource type has no CSV columns")

// Row returns the CSV row for one resource, in the order of Columns.
// Missing fields give empty cells.
func Row(raw []byte) ([]string, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var r resource
	if err := d.Decode(&r); err != nil {
		return nil, err
	}
	switch r.ResourceType {
	case "Patient":
		var family, given, postal string
		if n := pickName(r.Name); n != nil {
			family, given = n.Family, strings.Join(n.Given, " ")
		}
		if len(r.Address) > 0 {
			postal = r.Address[0].PostalCode
		}
		return []string{r.ID, r.Gender, r.BirthDate, family, given, postal}, nil
	case "Observation":
		sys, code, disp := r.Code.first()
		val, unit := value(r.valueFields)
		var comps []string
		for _, c := range r.Component {
			_, cc, cd := c.Code.first()
			label := cc
			if label == "" {
				label = cd
			}
			v, u := value(c.valueFields)
			comps = append(comps, strings.TrimSpace(label+"="+strings.TrimSpace(v+" "+u)))
		}
		eff := firstOf(r.EffectiveDateTime, r.EffectiveInstant, r.EffectivePeriod.Start)
		return []string{r.ID, r.Status, r.Subject.Reference, r.Encounter.Reference, eff, sys, code, disp, val, unit, strings.Join(comps, "; ")}, nil
	case "Condition":
		sys, code, disp := r.Code.first()
		_, cs, _ := r.ClinicalStatus.first()
		onset := firstOf(r.OnsetDateTime, r.OnsetPeriod.Start, r.OnsetString)
		return []string{r.ID, r.Subject.Reference, cs, sys, code, disp, onset}, nil
	case "Encounter":
		return []string{r.ID, r.Status, r.encounterClass(), r.Subject.Reference, r.Period.Start, r.Period.End}, nil
	case "MedicationRequest":
		var rx, disp string
		for _, c := range r.MedicationCodeableConcept.Coding {
			if c.System == RxNormSystem && rx == "" {
				rx = c.Code
				if disp == "" {
					disp = c.Display
				}
			}
		}
		if disp == "" {
			_, _, disp = r.MedicationCodeableConcept.first()
		}
		if disp == "" {
			disp = r.MedicationReference.Display
		}
		return []string{r.ID, r.Status, r.Intent, r.Subject.Reference, rx, disp, r.AuthoredOn}, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnsupported, r.ResourceType)
}

type coding struct {
	System  string `json:"system"`
	Code    string `json:"code"`
	Display string `json:"display"`
}

type concept struct {
	Coding []coding `json:"coding"`
	Text   string   `json:"text"`
}

// first returns the first coding's system and code, and its display or the text.
func (c concept) first() (system, code, display string) {
	if len(c.Coding) > 0 {
		system, code, display = c.Coding[0].System, c.Coding[0].Code, c.Coding[0].Display
	}
	if display == "" {
		display = c.Text
	}
	return
}

type ref struct {
	Reference string `json:"reference"`
	Display   string `json:"display"`
}

type period struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

type humanName struct {
	Use    string   `json:"use"`
	Family string   `json:"family"`
	Given  []string `json:"given"`
}

type valueFields struct {
	ValueQuantity *struct {
		Value json.Number `json:"value"`
		Unit  string      `json:"unit"`
		Code  string      `json:"code"`
	} `json:"valueQuantity"`
	ValueCodeableConcept *concept    `json:"valueCodeableConcept"`
	ValueString          *string     `json:"valueString"`
	ValueBoolean         *bool       `json:"valueBoolean"`
	ValueInteger         json.Number `json:"valueInteger"`
	ValueDateTime        string      `json:"valueDateTime"`
}

type resource struct {
	ResourceType string      `json:"resourceType"`
	ID           string      `json:"id"`
	Status       string      `json:"status"`
	Gender       string      `json:"gender"`
	BirthDate    string      `json:"birthDate"`
	Name         []humanName `json:"name"`
	Address      []struct {
		PostalCode string `json:"postalCode"`
	} `json:"address"`
	Subject           ref     `json:"subject"`
	Encounter         ref     `json:"encounter"`
	Code              concept `json:"code"`
	EffectiveDateTime string  `json:"effectiveDateTime"`
	EffectiveInstant  string  `json:"effectiveInstant"`
	EffectivePeriod   period  `json:"effectivePeriod"`
	valueFields
	Component []struct {
		Code concept `json:"code"`
		valueFields
	} `json:"component"`
	ClinicalStatus            concept         `json:"clinicalStatus"`
	OnsetDateTime             string          `json:"onsetDateTime"`
	OnsetPeriod               period          `json:"onsetPeriod"`
	OnsetString               string          `json:"onsetString"`
	Class                     json.RawMessage `json:"class"`
	Period                    period          `json:"period"`
	Intent                    string          `json:"intent"`
	MedicationCodeableConcept concept         `json:"medicationCodeableConcept"`
	MedicationReference       ref             `json:"medicationReference"`
	AuthoredOn                string          `json:"authoredOn"`
}

// encounterClass reads class as an R4 Coding or an R5 list of CodeableConcepts.
func (r *resource) encounterClass() string {
	if len(r.Class) == 0 {
		return ""
	}
	var c coding
	if json.Unmarshal(r.Class, &c) == nil {
		return c.Code
	}
	var list []concept
	if json.Unmarshal(r.Class, &list) == nil && len(list) > 0 {
		_, code, _ := list[0].first()
		return code
	}
	return ""
}

// pickName prefers the official name, then the first one.
func pickName(names []humanName) *humanName {
	for i := range names {
		if names[i].Use == "official" {
			return &names[i]
		}
	}
	if len(names) > 0 {
		return &names[0]
	}
	return nil
}

// value renders the value[x] of an Observation or component, and its unit.
func value(v valueFields) (string, string) {
	switch {
	case v.ValueQuantity != nil:
		u := v.ValueQuantity.Unit
		if u == "" {
			u = v.ValueQuantity.Code
		}
		return v.ValueQuantity.Value.String(), u
	case v.ValueCodeableConcept != nil:
		_, code, disp := v.ValueCodeableConcept.first()
		return firstOf(code, disp), ""
	case v.ValueString != nil:
		return *v.ValueString, ""
	case v.ValueBoolean != nil:
		return fmt.Sprint(*v.ValueBoolean), ""
	case v.ValueInteger != "":
		return v.ValueInteger.String(), ""
	}
	return v.ValueDateTime, ""
}

func firstOf(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
