package xwire

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Token is the auth_token cookie of a signed-in X account.
type Token struct {
	ID        string `json:"id,omitempty"` // a name for logs; optional
	AuthToken string `json:"auth_token"`

	guest bool
}

// name identifies a token in logs without giving it away.
func (t Token) name() string {
	if t.ID != "" {
		return t.ID
	}
	sum := sha256.Sum256([]byte(t.AuthToken))
	return "token-" + hex.EncodeToString(sum[:4])
}

// Source provides auth tokens. A Client asks it again from time to time.
type Source interface {
	Tokens(ctx context.Context) ([]Token, error)
}

type static []Token

func (s static) Tokens(context.Context) ([]Token, error) { return s, nil }

var reCookie = regexp.MustCompile(`(?:^|[;\s"])auth_token=([^;\s"]+)`)

// Static is a fixed list of tokens. Each may be a bare auth_token or a whole
// Cookie header, and one string may hold several bare ones, separated by
// commas or spaces.
func Static(tokens ...string) Source {
	var out static
	for _, s := range tokens {
		if m := reCookie.FindStringSubmatch(s); m != nil {
			out = append(out, Token{AuthToken: m[1]})
			continue
		}
		for _, f := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(", \t\r\n", r) }) {
			out = append(out, Token{AuthToken: strings.Trim(f, `"`)})
		}
	}
	return out
}

// Guest reads X without an account. X limits it to looking up users.
func Guest() Source { return static{{ID: "guest", guest: true}} }

type joined []Source

// Join combines sources. It fails only when none of them has a token.
func Join(sources ...Source) Source { return joined(sources) }

func (j joined) Tokens(ctx context.Context) ([]Token, error) {
	var out []Token
	var errs []error
	for _, s := range j {
		t, err := s.Tokens(ctx)
		if err != nil {
			errs = append(errs, err)
		}
		out = append(out, t...)
	}
	if len(out) > 0 && len(errs) > 0 {
		return out, &PartialError{errors.Join(errs...)}
	}
	return out, errors.Join(errs...)
}

// PartialError comes with the tokens of the sources that did work.
type PartialError struct{ Err error }

func (e *PartialError) Error() string { return e.Err.Error() }
func (e *PartialError) Unwrap() error { return e.Err }

// Envelope is what a token API returns: a Payload as JSON, encrypted with
// AES-256-GCM. Nonce (12 bytes) and Data (ciphertext, then the 16-byte tag)
// are standard base64; the additional data is "xwire/tokens/v1".
type Envelope struct {
	Version   int    `json:"v"`   // 1
	Algorithm string `json:"alg"` // "A256GCM"
	Nonce     string `json:"nonce"`
	Data      string `json:"data"`
}

// Payload is the content of an Envelope.
type Payload struct {
	Tokens []Token `json:"tokens"`
	// ExpiresAt, in Unix seconds, limits how long a copy of the response
	// can be replayed. 0 means no limit.
	ExpiresAt int64 `json:"expires_at,omitempty"`
}

const (
	envelopeVersion   = 1
	envelopeAlgorithm = "A256GCM"
	envelopeAAD       = "xwire/tokens/v1"
)

// NewKey returns a random encryption key, in base64.
func NewKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func sealer(key string) (cipher.AEAD, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil || len(b) != 32 {
		return nil, errors.New("the token key must be 32 bytes in base64")
	}
	block, err := aes.NewCipher(b)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts a payload for a token API to return.
func Seal(key string, p Payload) (*Envelope, error) {
	aead, err := sealer(key)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Envelope{
		Version: envelopeVersion, Algorithm: envelopeAlgorithm,
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Data:  base64.StdEncoding.EncodeToString(aead.Seal(nil, nonce, plain, []byte(envelopeAAD))),
	}, nil
}

// Open decrypts an envelope and checks that it has not expired.
func Open(key string, e *Envelope) (*Payload, error) {
	aead, err := sealer(key)
	if err != nil {
		return nil, err
	}
	if e.Version != envelopeVersion || e.Algorithm != envelopeAlgorithm {
		return nil, fmt.Errorf("unknown token envelope: version %d, algorithm %q", e.Version, e.Algorithm)
	}
	nonce, err := base64.StdEncoding.DecodeString(e.Nonce)
	if err != nil || len(nonce) != aead.NonceSize() {
		return nil, errors.New("the token envelope has an invalid nonce")
	}
	data, err := base64.StdEncoding.DecodeString(e.Data)
	if err != nil {
		return nil, errors.New("the token envelope has invalid data")
	}
	plain, err := aead.Open(nil, nonce, data, []byte(envelopeAAD))
	if err != nil {
		return nil, errors.New("the token envelope cannot be decrypted: wrong key or altered data")
	}
	var p Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, errors.New("the decrypted token payload is not valid JSON")
	}
	if p.ExpiresAt != 0 && time.Now().Unix() > p.ExpiresAt {
		return nil, errors.New("the token envelope has expired")
	}
	return &p, nil
}

// API gets tokens from a URL that returns an Envelope.
type API struct {
	URL    string
	Key    string       // decrypts the response, see NewKey
	Bearer string       // sent as "Authorization: Bearer …" if set
	HTTP   *http.Client // nil for a default one
}

func (a *API) Tokens(ctx context.Context) ([]Token, error) {
	u, err := url.Parse(a.URL)
	if err != nil {
		return nil, errors.New("the token API's URL is invalid")
	}
	if h := u.Hostname(); u.Scheme != "https" && h != "localhost" && h != "127.0.0.1" && h != "::1" {
		return nil, errors.New("the token API's URL must use https")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if a.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+a.Bearer)
	}
	client := a.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		// The error of net/http names the whole URL, which may hold a secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("token API %s: %w", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token API %s answered %s", u.Host, resp.Status)
	}
	var e Envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&e); err != nil {
		return nil, fmt.Errorf("token API %s returned invalid JSON", u.Host)
	}
	p, err := Open(a.Key, &e)
	if err != nil {
		return nil, fmt.Errorf("token API %s: %w", u.Host, err)
	}
	return p.Tokens, nil
}
