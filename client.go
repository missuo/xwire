// Package xwire reads X through the GraphQL API of its web client, signed in
// with the auth_token cookies of one or more accounts.
package xwire

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// The bearer token of X's web client, the same for every visitor.
	webBearer = "AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs%3D1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA"
	userAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

	maxResponse = 64 << 20
	signerTTL   = time.Hour
	// Rate limits that lift within this time are waited for.
	maxWait = time.Minute
)

var (
	// ErrAuth means X rejected every auth token.
	ErrAuth = errors.New("X rejected the auth token: it is invalid, expired or was logged out")
	// ErrLocked means X has locked the account until it is unlocked on x.com.
	ErrLocked = errors.New("X has locked the account of the auth token; unlock it on x.com")
	// ErrNoToken means the source has no auth token.
	ErrNoToken = errors.New("no auth token")
	// ErrRateLimited matches every RateLimitError.
	ErrRateLimited = errors.New("X rate limit reached")
	// ErrUnavailable matches every UnavailableError.
	ErrUnavailable = errors.New("account unavailable")
	// ErrNoTimeline means X sent no timeline, as for a protected account none
	// of the tokens' accounts follows.
	ErrNoTimeline = errors.New("X returned no timeline: the account may be protected or suspended, or X changed its format")
	// ErrNotFound matches an UnavailableError for an account that is not there.
	ErrNotFound = errors.New("account not found")
)

// RateLimitError says when X lifts a rate limit; for several tokens, the
// first of them.
type RateLimitError struct{ Reset time.Time }

func (e *RateLimitError) Error() string {
	if e.Reset.IsZero() {
		return ErrRateLimited.Error()
	}
	return ErrRateLimited.Error() + " until " + e.Reset.UTC().Format("15:04 UTC")
}

func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

// UnavailableError says an account is suspended, deactivated or not found.
type UnavailableError struct {
	Account string
	Reason  string // "suspended", "unavailable" or "not found"
}

func (e *UnavailableError) Error() string { return "@" + e.Account + " is " + e.Reason }
func (e *UnavailableError) Unwrap() error { return ErrUnavailable }
func (e *UnavailableError) Is(target error) bool {
	return target == ErrNotFound && e.Reason == "not found"
}

// Client reads X. It is safe for concurrent use.
type Client struct {
	http *http.Client
	log  *slog.Logger
	pool *pool
	base string // https://x.com, but for tests

	signing     sync.Mutex // one signer setup at a time
	mu          sync.Mutex
	signer      *txSigner
	signerAt    time.Time
	queryIDs    map[string]string
	refreshedAt time.Time
}

type Option func(*Client)

// WithHTTPClient sets the HTTP client, for a proxy say.
func WithHTTPClient(c *http.Client) Option { return func(x *Client) { x.http = c } }

// WithLogger logs what a caller does not see otherwise, such as a token that
// stopped working while others went on. By default nothing is logged.
func WithLogger(l *slog.Logger) Option { return func(x *Client) { x.log = l } }

// New returns a client that uses the tokens of source.
func New(source Source, opts ...Option) *Client {
	c := &Client{
		http: &http.Client{Timeout: time.Minute}, log: slog.New(slog.DiscardHandler),
		base: "https://x.com", queryIDs: map[string]string{},
	}
	for op, id := range defaultQueryIDs {
		c.queryIDs[op] = id
	}
	for _, o := range opts {
		o(c)
	}
	c.pool = &pool{source: source, tasks: map[string]task{}, warn: func(msg string, args ...any) { c.log.Warn(msg, args...) }}
	return c
}

// Status describes the tokens in use. It is empty before the first request.
func (c *Client) Status() []TokenStatus { return c.pool.status() }

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type apiErrors []struct {
	Message string `json:"message"`
	Code    int    `json:"code"`
}

// err returns the first error as one callers can tell apart.
func (e apiErrors) err() error {
	if len(e) == 0 {
		return nil
	}
	lower := strings.ToLower(e[0].Message)
	switch code := e[0].Code; {
	case code == 32 || code == 89 || strings.Contains(lower, "could not authenticate"):
		return ErrAuth
	case code == 326 || strings.Contains(lower, "account is temporarily locked"):
		return ErrLocked
	case code == 88 || strings.Contains(lower, "rate limit"):
		return &RateLimitError{}
	}
	return fmt.Errorf("X: %s (code %d)", e[0].Message, e[0].Code)
}

// query runs a GraphQL query. Queries with the same key, if any, are pages of
// one timeline. When X limits or refuses a token it goes on
// with the next one. parse reads the response; its errors count as well, as X
// reports some with a status of 200. With first set only the first token is
// used, for what belongs to its account.
func (c *Client) query(ctx context.Context, op, key string, vars map[string]any, features, toggles map[string]bool, first bool, parse func([]byte) error) error {
	if _, err := c.pool.refresh(ctx, false); err != nil {
		return err
	}
	for {
		s, err := c.pool.pick(op, key, first)
		if err != nil {
			var limit *RateLimitError
			if errors.As(err, &limit) {
				if wait := time.Until(limit.Reset); wait <= maxWait {
					if err := sleep(ctx, wait+time.Second); err != nil {
						return err
					}
					continue
				}
			}
			// The source may have better ones by now.
			again, rerr := c.pool.refresh(ctx, true)
			if rerr != nil {
				return rerr
			}
			if again {
				if s, perr := c.pool.pick(op, key, first); perr == nil {
					s.release()
					continue
				}
			}
			return err
		}
		body, err := c.queryAs(ctx, s, op, vars, features, toggles)
		s.release()
		if err == nil {
			err = parse(body)
		}
		var limit *RateLimitError
		switch {
		case errors.As(err, &limit):
			if limit.Reset.IsZero() {
				limit.Reset = time.Now().Add(15 * time.Minute)
			}
			s.setQuota(op, 0, limit.Reset)
			c.log.Info("rate limited", "token", s.token.name(), "operation", op, "until", limit.Reset)
		case errors.Is(err, ErrAuth), errors.Is(err, ErrLocked):
			s.refuse(err)
			c.log.Warn("X refused an auth token", "token", s.token.name(), "error", err)
		default:
			return err
		}
	}
}

func (c *Client) queryAs(ctx context.Context, s *session, op string, vars map[string]any, features, toggles map[string]bool) ([]byte, error) {
	q := url.Values{"variables": {toJSON(vars)}, "features": {toJSON(features)}}
	if len(toggles) > 0 {
		q.Set("fieldToggles", toJSON(toggles))
	}
	renewed := false
	for attempt := 0; ; attempt++ {
		c.mu.Lock()
		id := c.queryIDs[op]
		c.mu.Unlock()
		path := "/i/api/graphql/" + id + "/" + op
		body, status, reset, err := c.get(ctx, s, op, path, q)
		if err != nil {
			return nil, err
		}
		switch {
		case status == http.StatusOK:
			return body, nil
		case status == http.StatusTooManyRequests:
			return nil, &RateLimitError{Reset: reset}
		case status == http.StatusUnauthorized:
			return nil, ErrAuth
		case status == http.StatusForbidden && attempt == 0:
			continue // with the ct0 X just set
		case (status == http.StatusNotFound || status == http.StatusBadRequest && strings.Contains(string(body), "query")) && !renewed:
			renewed = true
			err := c.refreshQueryIDs(ctx, s)
			if err == nil {
				continue
			}
			c.log.Warn("looking up X's current query IDs failed", "error", err)
		}
		var resp struct {
			Errors apiErrors `json:"errors"`
		}
		_ = json.Unmarshal(body, &resp)
		switch err := resp.Errors.err(); {
		case err != nil:
			return nil, fmt.Errorf("%s: %w", op, err)
		case status == http.StatusNotFound:
			return nil, fmt.Errorf("%s: X no longer serves this query (404); xwire needs an update", op)
		}
		msg := []rune(strings.TrimSpace(string(body)))
		return nil, fmt.Errorf("%s: X answered %d: %s", op, status, string(msg[:min(len(msg), 200)]))
	}
}

// get sends one signed-in API request.
func (c *Client) get(ctx context.Context, s *session, op, path string, q url.Values) (body []byte, status int, reset time.Time, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, 0, reset, err
	}
	ct0 := s.ct0()
	for k, v := range map[string]string{
		"Authorization":             "Bearer " + webBearer,
		"User-Agent":                userAgent,
		"Accept":                    "*/*",
		"Accept-Language":           "en-US,en;q=0.9",
		"Content-Type":              "application/json",
		"Referer":                   "https://x.com/",
		"Origin":                    "https://x.com",
		"X-Twitter-Active-User":     "yes",
		"X-Twitter-Client-Language": "en",
		"X-Csrf-Token":              ct0,
		"Sec-Fetch-Dest":            "empty",
		"Sec-Fetch-Mode":            "cors",
		"Sec-Fetch-Site":            "same-origin",
	} {
		req.Header.Set(k, v)
	}
	if s.token.guest {
		gt, err := c.guestToken(ctx, s)
		if err != nil {
			return nil, 0, reset, err
		}
		req.Header.Set("X-Guest-Token", gt)
		req.Header.Set("Cookie", "ct0="+ct0+"; gt="+gt)
	} else {
		req.Header.Set("X-Twitter-Auth-Type", "OAuth2Session")
		req.Header.Set("Cookie", "auth_token="+s.token.AuthToken+"; ct0="+ct0)
	}
	if id := c.transactionID(ctx, http.MethodGet, path); id != "" {
		req.Header.Set("X-Client-Transaction-Id", id)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, reset, err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err == nil && len(body) > maxResponse {
		err = errors.New("X's response is too large")
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == "ct0" && ck.Value != "" {
			s.setCT0(ck.Value)
		}
	}
	reset = rateLimitReset(resp.Header)
	if left, err := strconv.Atoi(resp.Header.Get("X-Rate-Limit-Remaining")); err == nil && resp.StatusCode == http.StatusOK && !reset.IsZero() {
		s.setQuota(op, left, reset)
	}
	return body, resp.StatusCode, reset, err
}

func (c *Client) guestToken(ctx context.Context, s *session) (string, error) {
	s.mu.Lock()
	gt := s.guest
	s.mu.Unlock()
	if gt != "" {
		return gt, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.x.com/1.1/guest/activate.json", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+webBearer)
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Token string `json:"guest_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || out.Token == "" {
		return "", fmt.Errorf("guest access is unavailable (%s)", resp.Status)
	}
	s.mu.Lock()
	s.guest = out.Token
	s.mu.Unlock()
	return out.Token, nil
}

func rateLimitReset(h http.Header) time.Time {
	if v, err := strconv.ParseInt(h.Get("X-Rate-Limit-Reset"), 10, 64); err == nil && v > 0 {
		return time.Unix(v, 0)
	}
	if v, err := strconv.Atoi(h.Get("Retry-After")); err == nil && v > 0 {
		return time.Now().Add(time.Duration(v) * time.Second)
	}
	return time.Time{}
}

// fetchPage GETs a page, signed in when s is set: the classic web client,
// which holds the query IDs, is served signed in only.
func (c *Client) fetchPage(ctx context.Context, rawURL string, s *session) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	if s != nil && !s.token.guest {
		req.Header.Set("Cookie", "auth_token="+s.token.AuthToken+"; ct0="+s.ct0())
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %s", rawURL, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	return string(body), err
}

// transactionID signs a request the way X's web client does, or returns ""
// when the signer can't be set up: X accepts most requests without one.
func (c *Client) transactionID(ctx context.Context, method, path string) string {
	c.signing.Lock()
	defer c.signing.Unlock()
	c.mu.Lock()
	signer, at := c.signer, c.signerAt
	c.mu.Unlock()
	// After a failure, try again a minute later, not on every request.
	if signer == nil && (at.IsZero() || time.Since(at) > time.Minute) || time.Since(at) > signerTTL {
		fresh, err := newTxSigner(ctx, c)
		if err != nil {
			c.log.Warn("signing requests is not possible", "error", err)
		} else {
			signer = fresh
		}
		c.mu.Lock()
		c.signer, c.signerAt = signer, time.Now()
		c.mu.Unlock()
	}
	if signer == nil {
		return ""
	}
	return signer.id(method, path, time.Now())
}

var (
	reMainJS  = regexp.MustCompile(`https://abs\.twimg\.com/responsive-web/client-web(?:-legacy)?/main\.[A-Za-z0-9_-]+\.js`)
	reQueryID = regexp.MustCompile(`queryId:"([A-Za-z0-9_-]+)",operationName:"(\w+)"`)
)

// refreshQueryIDs reads the current query IDs from the web client, at most
// every 10 minutes.
func (c *Client) refreshQueryIDs(ctx context.Context, s *session) error {
	c.mu.Lock()
	if !c.refreshedAt.IsZero() && time.Since(c.refreshedAt) < 10*time.Minute {
		c.mu.Unlock()
		return errors.New("they were looked up recently")
	}
	c.refreshedAt = time.Now()
	c.mu.Unlock()

	home, err := c.fetchPage(ctx, c.base+"/", s)
	if err != nil {
		return err
	}
	mainURL := reMainJS.FindString(home)
	if mainURL == "" {
		return errors.New("the web client's main.js was not found")
	}
	js, err := c.fetchPage(ctx, mainURL, nil)
	if err != nil {
		return err
	}
	found := 0
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range reQueryID.FindAllStringSubmatch(js, -1) {
		if _, used := defaultQueryIDs[m[2]]; used {
			c.queryIDs[m[2]] = m[1]
			found++
		}
	}
	if found == 0 {
		return errors.New("main.js has no query IDs")
	}
	return nil
}

func toJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
