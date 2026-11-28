package fhirtest

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func get(t *testing.T, u string) (int, string) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestPutSetsLastUpdatedAndSearchFilters(t *testing.T) {
	t.Parallel()
	s := New()
	defer s.Close()
	s.PageSize = 1
	s.Seed(`{"resourceType":"Patient","id":"old","meta":{"lastUpdated":"2020-01-01T00:00:00Z"}}`,
		`{"resourceType":"Patient","id":"none"}`)
	req, _ := http.NewRequest(http.MethodPut, s.URL+"/Patient/new", strings.NewReader(`{"resourceType":"Patient","id":"new","meta":{"versionId":"1"}}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	_, body := get(t, s.URL+"/Patient/new")
	if !strings.Contains(body, `"lastUpdated":"`+time.Now().UTC().Format("2006-01-02")) || !strings.Contains(body, `"versionId":"1"`) {
		t.Fatal(body)
	}
	if _, b := get(t, s.URL+"/Patient?_lastUpdated=ge2021-01-01"); !strings.Contains(b, `"new"`) || strings.Contains(b, `"next"`) || strings.Contains(b, `"none"`) {
		t.Fatal(b)
	}
	if _, b := get(t, s.URL+"/Patient?_lastUpdated=ge2019-12-31T00:00:00Z"); !strings.Contains(b, `"new"`) || !strings.Contains(b, "_lastUpdated") {
		t.Fatal("next link must keep the filter: " + b)
	}
	for _, bad := range []string{"lt2020-01-01", "genot-a-time"} {
		if code, _ := get(t, s.URL+"/Patient?_lastUpdated="+bad); code != 400 {
			t.Fatalf("%s: %d", bad, code)
		}
	}
	req, _ = http.NewRequest(http.MethodPut, s.URL+"/Patient/x", strings.NewReader(`["x"]`))
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatal(resp.StatusCode)
	}
	if updatedSince([]byte(`[`), time.Time{}) {
		t.Fatal("bad JSON matched")
	}
}
