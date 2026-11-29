//go:build !windows

package gwlog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func TestCountersTake(t *testing.T) {
	t.Parallel()
	ck := &clock{t: time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)}
	c := &Counters{Now: ck.now}
	for i := 0; i < 3; i++ {
		if !c.Take("a", 3, 5) {
			t.Fatalf("call %d refused", i)
		}
	}
	if c.Take("a", 3, 5) {
		t.Fatal("fourth call in a minute allowed")
	}
	if !c.Take("b", 3, 5) {
		t.Fatal("another agent shares a's budget")
	}
	ck.add(time.Minute)
	if !c.Take("a", 3, 5) || !c.Take("a", 3, 5) {
		t.Fatal("new minute refused")
	}
	if c.Take("a", 3, 5) {
		t.Fatal("sixth call in a day allowed")
	}
	ck.add(24 * time.Hour)
	if !c.Take("a", 3, 5) {
		t.Fatal("new day refused")
	}
	if !c.Take("z", 0, 0) {
		t.Fatal("no limits refused")
	}
}

func TestCountersOpenAndSessions(t *testing.T) {
	t.Parallel()
	ck := &clock{t: time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)}
	c := &Counters{Now: ck.now}
	for i := 0; i < DefaultSessionCap; i++ {
		if !c.Open("a") {
			t.Fatalf("open %d refused", i)
		}
	}
	if c.Open("a") {
		t.Fatal("fifth session allowed")
	}
	c.Close("a")
	if !c.Open("a") {
		t.Fatal("place not freed")
	}

	// T75: same agent and binding resumes; idle, max and binding end end it.
	id1, resumed := c.Session("a", "b1", time.Time{})
	if resumed {
		t.Fatal("first session resumed")
	}
	ck.add(10 * time.Minute)
	if id, r := c.Session("a", "b1", time.Time{}); id != id1 || !r {
		t.Fatal("not resumed within idle")
	}
	if id, _ := c.Session("a", "b2", time.Time{}); id == id1 {
		t.Fatal("another binding shares the record")
	}
	ck.add(16 * time.Minute)
	id2, r := c.Session("a", "b1", time.Time{})
	if r || id2 == id1 {
		t.Fatal("idle timeout did not end the session")
	}
	// Kept busy, the record ends at 8 hours and not before.
	began := ck.now()
	for {
		ck.add(15*time.Minute - time.Second)
		if id, r := c.Session("a", "b1", time.Time{}); !r || id != id2 {
			break
		}
	}
	if el := ck.now().Sub(began); el < 8*time.Hour || el > 8*time.Hour+15*time.Minute {
		t.Fatalf("max session ended after %v", el)
	}
	end := ck.now().Add(5 * time.Minute)
	id3, _ := c.Session("a", "b3", end)
	ck.add(6 * time.Minute)
	if id, r := c.Session("a", "b3", end); r || id == id3 {
		t.Fatal("binding end did not end the session")
	}
}

// The ops over the real socket: take, session, open held until the
// connection closes, and a refusal when no counters are set.
func TestCountersOverSocket(t *testing.T) {
	t.Parallel()
	start := func(c *Counters) string {
		state := shortDir(t)
		os.Mkdir(filepath.Join(state, "log"), 0o700)
		l, err := Listen(RealOS{}, state, os.Getuid())
		if err != nil {
			t.Fatal(err)
		}
		srv := &Server{OS: RealOS{}, GatewayUID: os.Getuid(), Counters: c}
		done := make(chan error, 1)
		go func() { done <- srv.Serve(l) }()
		t.Cleanup(func() { l.Close(); <-done })
		return SocketPath(state)
	}
	ctx := context.Background()
	cl := &Client{Socket: start(&Counters{SessionCap: 2})}
	if err := cl.Take(ctx, "a", 0, 2); err != nil {
		t.Fatal(err)
	}
	cl2 := &Client{Socket: cl.Socket} // another process, same store
	if err := cl2.Take(ctx, "a", 0, 2); err != nil {
		t.Fatal(err)
	}
	if err := cl.Take(ctx, "a", 0, 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("shared day budget: %v", err)
	}
	id, _, err := cl.Session(ctx, "a", "b1", time.Time{})
	if err != nil || id == "" {
		t.Fatal(err)
	}
	if id2, resumed, _ := cl2.Session(ctx, "a", "b1", time.Time{}); id2 != id || !resumed {
		t.Fatal("not resumed across clients")
	}
	h1, err := cl.Open(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	h2, err := cl2.Open(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Open(ctx, "a"); !errors.Is(err, ErrSessionCap) {
		t.Fatalf("third open: %v", err)
	}
	h1.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		h, err := cl.Open(ctx, "a")
		if err == nil {
			h.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed place not freed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	h2.Close()

	none := &Client{Socket: start(nil)}
	if err := none.Take(ctx, "a", 0, 0); err == nil || errors.Is(err, ErrLimit) {
		t.Fatalf("no counters: %v", err)
	}
	if _, err := none.Open(ctx, "a"); err == nil {
		t.Fatal("open without counters")
	}
}
