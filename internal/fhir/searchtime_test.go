package fhir

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The server time comes from the first page: meta.lastUpdated first, then Date.
func TestSearchWithTime(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		meta, date string
		want       time.Time
	}{
		"bundle meta": {`,"meta":{"lastUpdated":"2026-11-28T10:00:00.5+01:00"}`, "Sat, 28 Nov 2026 12:00:00 GMT", time.Date(2026, 11, 28, 9, 0, 0, 5e8, time.UTC)},
		"date header": {"", "Sat, 28 Nov 2026 12:00:00 GMT", time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)},
		"neither":     {"", "", time.Time{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pages := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				pages++
				if tc.date == "" {
					w.Header()["Date"] = nil // stop net/http adding one
				} else if pages == 1 {
					w.Header().Set("Date", tc.date)
				}
				if pages == 1 {
					w.Write([]byte(`{"resourceType":"Bundle"` + tc.meta + `,"link":[{"relation":"next","url":"http://` + r.Host + `/Patient?p=2"}],"entry":[{"resource":{"resourceType":"Patient","id":"a"}}]}`))
					return
				}
				w.Write([]byte(`{"resourceType":"Bundle","meta":{"lastUpdated":"2030-01-01T00:00:00Z"},"entry":[{"resource":{"resourceType":"Patient","id":"b"}}]}`))
			}))
			defer s.Close()
			n, got, err := New(s.URL, nil).SearchWithTime(context.Background(), "Patient", nil, func(json.RawMessage) error { return nil })
			if err != nil || n != 2 || !got.Equal(tc.want) {
				t.Fatalf("n=%d time=%v err=%v", n, got, err)
			}
		})
	}
}
