package xwire

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var ctx = context.Background()

func TestStatic(t *testing.T) {
	got, _ := Static("a, b\nc", "ct0=x; auth_token=d; lang=en", "").Tokens(ctx)
	var s []string
	for _, x := range got {
		s = append(s, x.AuthToken)
	}
	if strings.Join(s, "") != "abcd" {
		t.Error(s)
	}
}

func TestEnvelope(t *testing.T) {
	key := NewKey()
	in := Payload{Tokens: []Token{{ID: "alt", AuthToken: "secret"}}}
	e, err := Seal(key, in)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(e); strings.Contains(string(b), "secret") {
		t.Error("the token is readable")
	}
	if p, err := Open(key, e); err != nil || p.Tokens[0] != in.Tokens[0] {
		t.Error(p, err)
	}
	if _, err := Open(NewKey(), e); err == nil {
		t.Error("another key opened it")
	}
	bad := *e
	bad.Data = "AAAA" + e.Data[4:]
	if _, err := Open(key, &bad); err == nil {
		t.Error("altered data was accepted")
	}
	in.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	e, _ = Seal(key, in)
	if _, err := Open(key, e); err == nil {
		t.Error("an expired envelope was accepted")
	}
	// Made by WebCrypto with the README's code; keeps the format from drifting.
	const jsKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	var js Envelope
	if err := json.Unmarshal([]byte(jsEnvelope), &js); err != nil {
		t.Fatal(err)
	}
	if p, err := Open(jsKey, &js); err != nil || p.Tokens[0].AuthToken != "example" {
		t.Error(p, err)
	}
}

func TestAPI(t *testing.T) {
	key := NewKey()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		e, _ := Seal(key, Payload{Tokens: []Token{{AuthToken: "t"}}})
		_ = json.NewEncoder(w).Encode(e)
	}))
	defer srv.Close()
	if got, err := (&API{URL: srv.URL, Key: key, Bearer: "pw"}).Tokens(ctx); err != nil || got[0].AuthToken != "t" {
		t.Error(got, err)
	}
	if _, err := (&API{URL: srv.URL, Key: key}).Tokens(ctx); err == nil {
		t.Error("401 was accepted")
	}
	if _, err := (&API{URL: "http://example.com/?k=hush", Key: key}).Tokens(ctx); err == nil || strings.Contains(err.Error(), "hush") {
		t.Error(err)
	}
}

// fakeX answers by token: what it maps to is the status or the error code.
type fakeX struct {
	answer map[string]int
	calls  []string
	left   map[string]int // requests left, if set
	hold   chan struct{}  // if set, answers wait for it
	mu     sync.Mutex
}

func (f *fakeX) client(t *testing.T, src Source) *Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/i/api/") {
			w.WriteHeader(http.StatusNotFound) // no signer
			return
		}
		ck, _ := r.Cookie("auth_token")
		f.mu.Lock()
		f.calls = append(f.calls, ck.Value)
		if f.left != nil {
			f.left[ck.Value]--
			w.Header().Set("X-Rate-Limit-Remaining", strconv.Itoa(max(f.left[ck.Value], 0)))
			w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10))
			if f.left[ck.Value] < 0 {
				w.WriteHeader(http.StatusTooManyRequests)
				f.mu.Unlock()
				return
			}
		}
		f.mu.Unlock()
		if f.hold != nil {
			<-f.hold
		}
		if !strings.Contains(r.URL.Path, "/User") || strings.Contains(r.URL.Path, "/UserTweets") {
			_, _ = w.Write([]byte(page))
			return
		}
		switch a := f.answer[ck.Value]; a {
		case 0:
			_, _ = w.Write([]byte(`{"data":{"user":{"result":{"rest_id":"1","core":{"screen_name":"` + ck.Value + `"}}}}}`))
		case 326:
			_, _ = w.Write([]byte(`{"errors":[{"code":326,"message":"locked"}]}`))
		default:
			w.WriteHeader(a)
		}
	}))
	t.Cleanup(srv.Close)
	c := New(src)
	c.base = srv.URL
	return c
}

func TestRotation(t *testing.T) {
	f := &fakeX{}
	c := f.client(t, Static("a,b,c"))
	for range 6 {
		if _, err := c.User(ctx, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if s := strings.Join(f.calls, ""); s != "abcabc" {
		t.Error(s)
	}
}

func TestFailover(t *testing.T) {
	f := &fakeX{answer: map[string]int{"a": 401, "b": 429, "c": 326}}
	c := f.client(t, Static("a,b,c,d"))
	for range 3 {
		if u, err := c.User(ctx, "x"); err != nil || u.Handle != "d" {
			t.Fatal(u, err)
		}
	}
	if s := strings.Join(f.calls, ""); s != "abcddd" {
		t.Error("failed tokens were used again: " + s)
	}
	st := c.Status()
	if !errors.Is(st[0].Err, ErrAuth) || st[1].LimitedUntil.IsZero() || !errors.Is(st[2].Err, ErrLocked) || st[3].Err != nil {
		t.Errorf("%+v", st)
	}
	if strings.HasSuffix(st[0].Name, "-a") {
		t.Error("the name gives the token away")
	}
	// Rate limits hold per operation; what is the account's own stays on the first token.
	if _, err := c.Bookmarks(ctx, 20, ""); !errors.Is(err, ErrAuth) {
		t.Error(err)
	}
}

func TestAllFailed(t *testing.T) {
	c := (&fakeX{answer: map[string]int{"a": 401, "b": 429}}).client(t, Static("a,b"))
	var limit *RateLimitError
	if _, err := c.User(ctx, "x"); !errors.As(err, &limit) || time.Until(limit.Reset) < 14*time.Minute {
		t.Error(err)
	}
	c = (&fakeX{answer: map[string]int{"a": 401}}).client(t, Static("a"))
	if _, err := c.User(ctx, "x"); !errors.Is(err, ErrAuth) {
		t.Error(err)
	}
	if _, err := New(Static("")).User(ctx, "x"); !errors.Is(err, ErrNoToken) {
		t.Error(err)
	}
}

type sourceFunc func() ([]Token, error)

func (f sourceFunc) Tokens(context.Context) ([]Token, error) { return f() }

// A source that replaces a dead token is asked again; one that fails leaves
// the tokens at hand.
func TestRefresh(t *testing.T) {
	list, fail := []Token{{AuthToken: "a"}}, error(nil)
	f := &fakeX{answer: map[string]int{}}
	c := f.client(t, sourceFunc(func() ([]Token, error) { return list, fail }))
	if _, err := c.User(ctx, "x"); err != nil {
		t.Fatal(err)
	}
	f.answer["a"], list = 401, []Token{{AuthToken: "b"}}
	c.pool.loaded = time.Now().Add(-2 * refreshGap)
	if u, err := c.User(ctx, "x"); err != nil || u.Handle != "b" {
		t.Fatal(u, err)
	}
	fail, c.pool.loaded = errors.New("down"), time.Now().Add(-2*refreshEvery)
	if u, err := c.User(ctx, "x"); err != nil || u.Handle != "b" {
		t.Error(u, err)
	}
	// One of two sources down: the other's tokens join those at hand.
	c.pool.source = Join(Static("n"), sourceFunc(func() ([]Token, error) { return nil, fail }))
	c.pool.loaded = time.Time{}
	if _, err := c.User(ctx, "x"); err != nil || len(c.Status()) != 2 {
		t.Error(c.Status(), err)
	}
}

const jsEnvelope = `{"v":1,"alg":"A256GCM","nonce":"5SxPPBVitmge85iR","data":"LuOHeSsOMwIAr6ZdRPxlrQRbfS8XNUW50mL9ZENIWKgfTHSu1dZJ/XfIbIItjm3LE3E73Tj0b7I2hAT8JBpBDUnr"}`

// One timeline uses up a token before it moves on, and no request is wasted
// on a 429; a second timeline goes to another token.
func TestQuota(t *testing.T) {
	f := &fakeX{left: map[string]int{"a": 3, "b": 9, "c": 2}}
	c := f.client(t, Static("a,b,c"))
	read := func(user string, pages int) {
		t.Helper()
		for i := range pages {
			if _, err := c.Tweets(ctx, user, strconv.Itoa(i)); err != nil {
				t.Fatal(err)
			}
		}
	}
	read("1", 2)
	read("2", 2)
	read("1", 4)
	if s := strings.Join(f.calls, ""); s != "aabbaccb" {
		t.Error(s)
	}
	read("3", 6)
	var limit *RateLimitError
	if _, err := c.Tweets(ctx, "3", ""); !errors.As(err, &limit) || len(f.calls) != 14 {
		t.Error(err, len(f.calls), f.calls)
	}
}

// Parallel calls run at once, spread evenly.
func TestParallel(t *testing.T) {
	f := &fakeX{hold: make(chan struct{})}
	c := f.client(t, Static("a,b,c"))
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			if _, err := c.Tweets(ctx, strconv.Itoa(i), ""); err != nil {
				t.Error(err)
			}
		})
	}
	n := map[string]int{}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		f.mu.Lock()
		if len(f.calls) == 6 {
			for _, s := range f.calls {
				n[s]++
			}
		}
		f.mu.Unlock()
		if len(n) > 0 {
			break
		}
	}
	close(f.hold)
	wg.Wait()
	if n["a"] != 2 || n["b"] != 2 || n["c"] != 2 {
		t.Error("not six at once, two per token:", n)
	}
}
