package gwlog

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Counters are the per-agent limits and session records that every gateway
// process of a deployment shares (R-V10, R-V18). They live in inboxd, next to
// the one log writer, and only the gateway user can reach them. They are kept
// in memory: when inboxd restarts, the counts start again from zero, and
// gateway sessions refuse calls until it is back. That is the trade made for
// no extra store; a restart loop would let an agent read past its day budget.
type Counters struct {
	Now        func() time.Time
	SessionCap int           // concurrent sessions per agent; 4 when zero
	Idle       time.Duration // session idle timeout; 15 minutes when zero
	MaxSession time.Duration // longest session; 8 hours when zero

	mu       sync.Mutex
	calls    map[string][]time.Time
	open     map[string]int
	sessions map[string]*session
}

type session struct {
	id         string
	start, use time.Time
	end        time.Time
}

// Defaults (product owner, 29 Nov 2026; judgement, not measured).
const (
	DefaultSessionCap = 4
	DefaultIdle       = 15 * time.Minute
	DefaultMaxSession = 8 * time.Hour
)

func (c *Counters) init() {
	if c.calls == nil {
		c.calls = map[string][]time.Time{}
		c.open = map[string]int{}
		c.sessions = map[string]*session{}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.SessionCap <= 0 {
		c.SessionCap = DefaultSessionCap
	}
	if c.Idle <= 0 {
		c.Idle = DefaultIdle
	}
	if c.MaxSession <= 0 {
		c.MaxSession = DefaultMaxSession
	}
}

// Take counts one call for agent against its per-minute and per-day limits
// (zero means no limit). It returns false, and counts nothing, when either is
// used up.
func (c *Counters) Take(agent string, perMinute, perDay int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	now := c.Now()
	keep := c.calls[agent][:0]
	minute := 0
	for _, t := range c.calls[agent] {
		if now.Sub(t) < 24*time.Hour {
			keep = append(keep, t)
			if now.Sub(t) < time.Minute {
				minute++
			}
		}
	}
	c.calls[agent] = keep
	if (perMinute > 0 && minute >= perMinute) || (perDay > 0 && len(keep) >= perDay) {
		return false
	}
	c.calls[agent] = append(keep, now)
	return true
}

// Open counts one running session for agent. It returns false when the agent
// already has SessionCap sessions open. Each true must be matched by Close.
func (c *Counters) Open(agent string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	if c.open[agent] >= c.SessionCap {
		return false
	}
	c.open[agent]++
	return true
}

// Close ends one session Open counted.
func (c *Counters) Close(agent string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	if c.open[agent] > 0 {
		c.open[agent]--
	}
}

// Session returns the session record ID for agent and binding, and marks it
// used. A new connection with the same agent and active binding resumes the
// record. A record ends after Idle with no call, after MaxSession, or at the
// binding's expiry, whichever is first; the next call then starts a new one.
func (c *Counters) Session(agent, binding string, bindingEnd time.Time) (id string, resumed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	now := c.Now()
	key := agent + "\x00" + binding
	if s := c.sessions[key]; s != nil && now.Sub(s.use) < c.Idle && now.Before(s.end) {
		s.use = now
		return s.id, true
	}
	end := now.Add(c.MaxSession)
	if !bindingEnd.IsZero() && bindingEnd.Before(end) {
		end = bindingEnd
	}
	b := make([]byte, 8)
	rand.Read(b)
	s := &session{id: hex.EncodeToString(b), start: now, use: now, end: end}
	c.sessions[key] = s
	for k, o := range c.sessions { // drop ended records so the map stays small
		if now.Sub(o.use) >= c.Idle || !now.Before(o.end) {
			delete(c.sessions, k)
		}
	}
	return s.id, false
}
