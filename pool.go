package xwire

import (
	"context"
	"errors"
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
	refused time.Time            // when X last refused it
	why     error                // ErrAuth or ErrLocked
	limited map[string]time.Time // operation → when its limit lifts
}

func newSession(t Token) *session {
	// ct0 is a double-submit CSRF token: X only checks that the cookie and
	// the header agree, so a random one does until X sets its own.
	return &session{token: t, csrf: randomHex(16), limited: map[string]time.Time{}}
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

func (s *session) limit(op string, until time.Time) {
	s.mu.Lock()
	s.limited[op] = until
	s.mu.Unlock()
}

// pool hands out sessions, the least recently used first.
type pool struct {
	source Source
	warn   func(msg string, args ...any)

	mu       sync.Mutex
	sessions []*session
	loaded   time.Time // the last try, good or not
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

// pick returns a session that can run op, or why there is none. With first
// set only the first token counts.
func (p *pool) pick(op string, first bool) (*session, error) {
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
	var refused error
	for _, s := range sessions {
		s.mu.Lock()
		used, until := s.used, s.limited[op]
		bad := !s.refused.IsZero() && now.Sub(s.refused) < refusedFor
		why := s.why
		s.mu.Unlock()
		switch {
		case bad:
			refused = why
		case until.After(now):
			if reset.IsZero() || until.Before(reset) {
				reset = until
			}
		case best == nil || used.Before(bestUsed):
			best, bestUsed = s, used
		}
	}
	switch {
	case best != nil:
		best.mu.Lock()
		best.used = now
		best.mu.Unlock()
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
		for _, until := range s.limited {
			if until.After(now) && until.After(st.LimitedUntil) {
				st.LimitedUntil = until
			}
		}
		s.mu.Unlock()
		out = append(out, st)
	}
	return out
}
