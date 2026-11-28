package policy

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Nirmitee-tech/fhirctl/internal/mask"
	"github.com/Nirmitee-tech/fhirctl/internal/scrub"
)

// placeholders are the strings masking and scrubbing put in place of data.
var placeholders = []string{mask.Placeholder, scrub.PhName, scrub.PhPhone, scrub.PhEmail,
	scrub.PhAddress, scrub.PhID, scrub.PhDOB, scrub.PhDate, scrub.PhSSN, scrub.PhURL, scrub.PhIP}

// Outputs remembers values the gateway produced by masking in one session,
// such as shifted dates, so a proposed write cannot copy them back into the
// record. Safe for concurrent use.
type Outputs struct {
	mu   sync.Mutex
	seen map[string]bool
}

// Add records produced values. Empty strings are ignored.
func (o *Outputs) Add(values ...string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen == nil {
		o.seen = map[string]bool{}
	}
	for _, v := range values {
		if v != "" {
			o.seen[v] = true
		}
	}
}

func (o *Outputs) has(v string) bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.seen[v]
}

// CheckValues refuses a proposed write body if any string value in it
// contains a mask placeholder or scrub token, or equals a value recorded in
// o.
//
// What it catches: known placeholders, and values this session handed out.
// What it does not catch: a value the agent retyped by hand, or a masked
// value from another session.
func CheckValues(body []byte, o *Outputs) error {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("%w: body is not JSON", ErrMaskedValue)
	}
	return checkValue(v, o, "")
}

func checkValue(v any, o *Outputs, path string) error {
	switch t := v.(type) {
	case string:
		for _, ph := range placeholders {
			if strings.Contains(t, ph) {
				return fmt.Errorf("%w: %s holds %s", ErrMaskedValue, where(path), ph)
			}
		}
		if o.has(t) {
			return fmt.Errorf("%w: %s holds a value this session produced by masking", ErrMaskedValue, where(path))
		}
	case map[string]any:
		for k, e := range t {
			if err := checkValue(e, o, join(path, k)); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range t {
			if err := checkValue(e, o, path); err != nil {
				return err
			}
		}
	}
	return nil
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "." + b
}

func where(p string) string {
	if p == "" {
		return "the value"
	}
	return p
}
