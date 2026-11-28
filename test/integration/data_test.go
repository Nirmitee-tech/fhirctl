//go:build integration

package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Synthetic data only. Names come from short invented lists, identifiers use
// a test-only system, and no value is taken from a real record.
var (
	givenNames  = []string{"Ava", "Ben", "Cara", "Dev", "Esme", "Finn", "Gita", "Hugo", "Isla", "Jai", "Kira", "Leo"}
	familyNames = []string{"Testwood", "Samplefield", "Mockridge", "Fakeley", "Demoson", "Synthwell", "Placeholt"}
	cities      = []string{"Springfield", "Rivertown", "Lakeview", "Hillcrest"}
)

// vital is one LOINC-coded vital sign with a plausible value range.
type vital struct {
	code, display, unit, ucum string
	lo, hi                    float64
}

var vitals = []vital{
	{"8867-4", "Heart rate", "beats/minute", "/min", 50, 110},
	{"8480-6", "Systolic blood pressure", "mmHg", "mm[Hg]", 95, 160},
	{"8462-4", "Diastolic blood pressure", "mmHg", "mm[Hg]", 55, 100},
	{"29463-7", "Body weight", "kg", "kg", 45, 120},
	{"8310-5", "Body temperature", "Cel", "Cel", 36, 39},
	{"9279-1", "Respiratory rate", "breaths/minute", "/min", 10, 24},
	{"2708-6", "Oxygen saturation", "%", "%", 90, 100},
}

// dataset is what genData wrote.
type dataset struct {
	Dir          string
	Patients     int
	Observations int
}

func (d dataset) Total() int { return d.Patients + d.Observations }

// genData writes Patient.ndjson and Observation.ndjson into dir. Each patient
// gets obsPer observations that reference it. The seed makes it repeatable.
// prefix keeps ids from different data sets apart on one server.
func genData(t *testing.T, dir, prefix string, patients, obsPer int, seed uint64) dataset {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	pf := writer(t, filepath.Join(dir, "Patient.ndjson"))
	of := writer(t, filepath.Join(dir, "Observation.ndjson"))
	base := time.Date(2025, 1, 1, 8, 0, 0, 0, time.UTC)
	nObs := 0
	for i := 1; i <= patients; i++ {
		pid := fmt.Sprintf("%s-pat-%04d", prefix, i)
		gender := []string{"female", "male", "other", "unknown"}[r.IntN(4)]
		birth := time.Date(1935+r.IntN(70), time.Month(1+r.IntN(12)), 1+r.IntN(28), 0, 0, 0, 0, time.UTC)
		pf.add(map[string]any{
			"resourceType": "Patient",
			"id":           pid,
			"active":       true,
			"identifier":   []any{map[string]any{"system": "urn:fhirctl-test:synthetic-mrn", "value": fmt.Sprintf("SYN-%s-%06d", prefix, i)}},
			"name": []any{map[string]any{
				"use": "official", "family": familyNames[r.IntN(len(familyNames))],
				"given": []any{givenNames[r.IntN(len(givenNames))]},
			}},
			"gender":    gender,
			"birthDate": birth.Format("2006-01-02"),
			"address":   []any{map[string]any{"city": cities[r.IntN(len(cities))], "country": "ZZ"}},
		})
		for j := 1; j <= obsPer; j++ {
			v := vitals[r.IntN(len(vitals))]
			// One decimal place, so the value has the same JSON form after a round trip.
			val := float64(int((v.lo+r.Float64()*(v.hi-v.lo))*10)) / 10
			when := base.Add(time.Duration(r.IntN(300*24)) * time.Hour)
			of.add(map[string]any{
				"resourceType": "Observation",
				"id":           fmt.Sprintf("%s-obs-%04d-%02d", prefix, i, j),
				"status":       "final",
				"category": []any{map[string]any{"coding": []any{map[string]any{
					"system": "http://terminology.hl7.org/CodeSystem/observation-category", "code": "vital-signs", "display": "Vital Signs",
				}}}},
				"code": map[string]any{
					"coding": []any{map[string]any{"system": "http://loinc.org", "code": v.code, "display": v.display}},
					"text":   v.display,
				},
				"subject":           map[string]any{"reference": "Patient/" + pid},
				"effectiveDateTime": when.Format(time.RFC3339),
				"valueQuantity":     map[string]any{"value": val, "unit": v.unit, "system": "http://unitsofmeasure.org", "code": v.ucum},
			})
			nObs++
		}
	}
	pf.close()
	of.close()
	return dataset{Dir: dir, Patients: patients, Observations: nObs}
}

type ndWriter struct {
	t *testing.T
	f *os.File
	w *bufio.Writer
}

func writer(t *testing.T, path string) *ndWriter {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return &ndWriter{t, f, bufio.NewWriter(f)}
}

func (n *ndWriter) add(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		n.t.Fatal(err)
	}
	n.w.Write(append(b, '\n'))
}

func (n *ndWriter) close() {
	if err := n.w.Flush(); err != nil {
		n.t.Fatal(err)
	}
	if err := n.f.Close(); err != nil {
		n.t.Fatal(err)
	}
}
