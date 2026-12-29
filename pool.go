package xwire

import (
	"cmp"
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

const (
	refreshEvery = 10 * time.Minute
	refreshGap   = time.Minute // between refreshes made because no token works
	// A token X refused may work again, say after its account was unlocked.
	refusedFor = time.Hour
)

// session is the state of one token.
type session struct {
	token Token

	mu      sync.Mutex
	csrf    string
	guest   string // the guest token, for a guest
	used    time.Time
	refused time.Time        // when X last refused it
	why     error            // ErrAuth or ErrLocked
	busy    int              // requests under way
	quota   map[string]quota // by operation, as X counts them
}

// quota is what X last said is left of a rate limit.
type quota struct {
	left  int
	reset time.Time
}

// left is how many requests of op the token has, as far as known. A fresh
// one counts as full. The caller holds s.mu.
func (s *session) left(op string, now time.Time) int {
	if q, ok := s.quota[op]; ok && q.reset.After(now) {
		return q.left
	}
	return math.MaxInt
}

func newSession(t Token) *session {
	// ct0 is a double-submit CSRF token: X only checks that the cookie and
	// the header agree, so a random one does until X sets its own.
	return &session{token: t, csrf: randomHex(16), quota: map[string]quota{}}
}

func (s *session) ct0() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.csrf
}

func (s *session) setCT0(v string) {
	s.mu.Lock()
	s.csrf = v
	s.mu.Unlock()
}

func (s *session) refuse(why error) {
	s.mu.Lock()
	s.refused, s.why = time.Now(), why
	s.mu.Unlock()
}

// setQuota notes what is left. Answers to concurrent requests come in any
// order, so within a window the count only goes down.
func (s *session) setQuota(op string, left int, reset time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if q, ok := s.quota[op]; ok && q.reset.After(time.Now()) && !reset.After(q.reset) {
		left = min(left, q.left)
		reset = q.reset
	}
	s.quota[op] = quota{left, reset}
}

func (s *session) release() {
	s.mu.Lock()
	s.busy--
	s.mu.Unlock()
}

// pool spreads requests over the sessions so that their rate limits add up.
type pool struct {
	source Source
	warn   func(msg string, args ...any)

	mu       sync.Mutex
	sessions []*session
	loaded   time.Time // the last try, good or not
	tasks    map[string]task
}

// refresh reads the source again when it is due, or when force is set and
// the last read is not too recent. It reports whether it read it.
func (p *pool) refresh(ctx context.Context, force bool) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	age := time.Since(p.loaded)
	if !p.loaded.IsZero() && age < refreshEvery && !(force && age > refreshGap) {
		return false, nil
	}
	tokens, err := p.source.Tokens(ctx)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	p.loaded = time.Now()
	var partial *PartialError
	if err != nil {
		p.warn("getting auth tokens failed", "error", err)
		if errors.As(err, &partial) { // keep the others too: they were not taken back
			for _, s := range p.sessions {
				tokens = append(tokens, s.token)
			}
		} else if len(p.sessions) > 0 {
			return true, nil // go on with the ones at hand
		} else {
			return true, err
		}
	}
	old := map[string]*session{}
	for _, s := range p.sessions {
		old[s.token.AuthToken] = s
	}
	var next []*session
	seen := map[string]bool{}
	for _, t := range tokens {
		if t.AuthToken == "" && !t.guest || seen[t.AuthToken] {
			continue
		}
		seen[t.AuthToken] = true
		if s := old[t.AuthToken]; s != nil {
			next = append(next, s)
		} else {
			next = append(next, newSession(t))
		}
	}
	p.sessions = next
	return true, nil
}

// task remembers which session reads a timeline.
type task struct {
	s    *session
	used time.Time
}

const taskTTL = 15 * time.Minute

// pick returns a session that can run op, or why there is none; the caller
// releases it. The pages of one task stay on one session while it has
// requests left. Otherwise the session with the fewest requests under way is
// taken, then the one with the most left, then the least recently used. With
// first set only the first token counts.
func (p *pool) pick(op, key string, first bool) (*session, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.sessions) == 0 {
		return nil, ErrNoToken
	}
	sessions := p.sessions
	if first {
		sessions = sessions[:1]
	}
	now := time.Now()
	var best *session
	var bestUsed, reset time.Time
	var bestBusy, bestLeft int
	mine := p.tasks[key].s // nil without a task
	var refused error
	for _, s := range sessions {
		s.mu.Lock()
		used, busy, left, until := s.used, s.busy, s.left(op, now), s.quota[op].reset
		bad := !s.refused.IsZero() && now.Sub(s.refused) < refusedFor
		why := s.why
		s.mu.Unlock()
		switch {
		case bad:
			refused = why
		case left <= 0:
			if reset.IsZero() || until.Before(reset) {
				reset = until
			}
		case s == mine:
			best, bestBusy, bestLeft = s, -1, 0 // nothing beats it
		case best == nil || cmp.Or(cmp.Compare(busy, bestBusy), cmp.Compare(bestLeft, left), used.Compare(bestUsed)) < 0:
			best, bestBusy, bestLeft, bestUsed = s, busy, left, used
		}
	}
	switch {
	case best != nil:
		best.mu.Lock()
		best.used = now
		best.busy++
		// Count it now, so that concurrent requests don't overrun the limit.
		if q := best.quota[op]; q.reset.After(now) {
			q.left--
			best.quota[op] = q
		}
		best.mu.Unlock()
		if key != "" {
			for k, t := range p.tasks {
				if now.Sub(t.used) > taskTTL {
					delete(p.tasks, k)
				}
			}
			p.tasks[key] = task{best, now}
		}
		return best, nil
	case !reset.IsZero():
		return nil, &RateLimitError{Reset: reset}
	}
	return nil, refused
}

// TokenStatus describes a token without revealing it.
type TokenStatus struct {
	Name         string
	Err          error     // why X refused it, nil if it works as far as known
	LimitedUntil time.Time // the latest rate limit still in force
}

func (p *pool) status() []TokenStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	var out []TokenStatus
	for _, s := range p.sessions {
		s.mu.Lock()
		st := TokenStatus{Name: s.token.name()}
		if !s.refused.IsZero() && now.Sub(s.refused) < refusedFor {
			st.Err = s.why
		}
		for _, q := range s.quota {
			if q.left <= 0 && q.reset.After(now) && q.reset.After(st.LimitedUntil) {
				st.LimitedUntil = q.reset
			}
		}
		s.mu.Unlock()
		out = append(out, st)
	}
	return out
}
