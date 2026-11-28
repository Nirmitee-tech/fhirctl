package ndjson

import (
	"errors"
	"strings"
	"testing"
)

func TestReadValid(t *testing.T) {
	t.Parallel()
	in := "{\"a\":1}\n\n  {\"b\":2}  \n"
	var got []string
	n, err := Read(strings.NewReader(in), func(_ int, raw []byte) error { got = append(got, string(raw)); return nil }, nil)
	if err != nil || n != 2 || got[1] != `{"b":2}` {
		t.Fatalf("n=%d err=%v got=%v", n, err, got)
	}
}

func TestReadBadLineReportedAndSkipped(t *testing.T) {
	t.Parallel()
	in := "{\"a\":1}\nnot json\n{\"c\":3}\n"
	var bad []int
	n, err := Read(strings.NewReader(in), func(int, []byte) error { return nil }, func(e *LineError) { bad = append(bad, e.Line) })
	if err != nil || n != 2 || len(bad) != 1 || bad[0] != 2 {
		t.Fatalf("n=%d err=%v bad=%v", n, err, bad)
	}
}

func TestReadLongLine(t *testing.T) {
	t.Parallel()
	long := `{"x":"` + strings.Repeat("a", 2<<20) + `"}`
	n, err := Read(strings.NewReader(long+"\n"), func(int, []byte) error { return nil }, nil)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestReadStopsOnCallbackError(t *testing.T) {
	t.Parallel()
	stop := errors.New("stop")
	n, err := Read(strings.NewReader("{}\n{}\n"), func(int, []byte) error { return stop }, nil)
	if !errors.Is(err, stop) || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

type lineSource struct{ left int }

func (s *lineSource) Read(p []byte) (int, error) {
	const l = "{\"resourceType\":\"Observation\",\"id\":\"1\"}\n"
	if s.left == 0 {
		return 0, nil
	}
	n := 0
	for s.left > 0 && n+len(l) <= len(p) {
		n += copy(p[n:], l)
		s.left--
	}
	if s.left == 0 && n == 0 {
		return 0, nil
	}
	return n, nil
}

func benchRead(b *testing.B, lines int) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		src := &eofSource{lineSource{left: lines}}
		if _, err := Read(src, func(int, []byte) error { return nil }, nil); err != nil {
			b.Fatal(err)
		}
	}
}

type eofSource struct{ lineSource }

func (s *eofSource) Read(p []byte) (int, error) {
	n, _ := s.lineSource.Read(p)
	if n == 0 && s.left == 0 {
		return 0, ioEOF
	}
	return n, nil
}

func BenchmarkRead1k(b *testing.B)   { benchRead(b, 1_000) }
func BenchmarkRead200k(b *testing.B) { benchRead(b, 200_000) }

// TestReadMemoryFlat checks that allocations do not grow with the number of lines.
// Not parallel: testing.AllocsPerRun refuses to run in a parallel test.
// Skipped under -race: the race detector adds its own allocations per call.
func TestReadMemoryFlat(t *testing.T) {
	if raceOn {
		t.Skip("allocation counts are not meaningful under -race")
	}
	small := testing.AllocsPerRun(3, func() { _, _ = Read(&eofSource{lineSource{left: 1_000}}, func(int, []byte) error { return nil }, nil) })
	big := testing.AllocsPerRun(3, func() {
		_, _ = Read(&eofSource{lineSource{left: 200_000}}, func(int, []byte) error { return nil }, nil)
	})
	if big > small+5 {
		t.Fatalf("allocations grow with input: 1k=%v 200k=%v", small, big)
	}
}
