// Package ndjson streams newline-delimited JSON with constant memory.
package ndjson

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// MaxLine is the longest line accepted. FHIR resources with attachments can be large.
const MaxLine = 64 << 20

// LineError reports a line that is not valid JSON. Reading continues after it.
type LineError struct {
	Line int
	Err  error
}

func (e *LineError) Error() string { return fmt.Sprintf("line %d: %v", e.Line, e.Err) }

// Read calls fn for each non-blank line. The slice passed to fn is reused, so copy it to keep it.
// Invalid JSON lines go to onErr (if set) and are skipped. An error from fn stops the read.
func Read(r io.Reader, fn func(line int, raw []byte) error, onErr func(*LineError)) (n int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), MaxLine)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		if !json.Valid(b) {
			if onErr != nil {
				onErr(&LineError{Line: line, Err: fmt.Errorf("invalid JSON")})
			}
			continue
		}
		if err := fn(line, b); err != nil {
			return n, err
		}
		n++
	}
	return n, sc.Err()
}
