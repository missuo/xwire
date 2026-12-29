# xwire

A Go library that reads X through the GraphQL API of its web client: accounts,
posts, replies, media, likes and bookmarks. It uses the `auth_token` cookies of
one or more accounts and only the standard library.

```sh
go get github.com/missuo/xwire
```

```go
c := xwire.New(xwire.Static(os.Getenv("X_AUTH_TOKEN")))

user, err := c.User(ctx, "NASA")
page, err := c.Timeline(ctx, xwire.MediaTab, user.ID, 40, "") // page.Next is the next cursor
```

X changes its web client without notice, so anything here can break. Using it
may be against X's terms, and X may lock accounts that read a lot: use
accounts you can afford to lose.

## Several tokens

```go
c := xwire.New(xwire.Join(
	xwire.Static("token1,token2"),
	&xwire.API{URL: "https://example.com/tokens", Key: key, Bearer: password},
))
```

- The rate limits of the tokens add up. X counts them per token and kind of
  request and reports what is left; each new task goes to the token with the
  fewest requests under way, then to the one with the most left.
- The pages of one timeline stay on one token. When it runs out, the next one
  goes on from the same cursor, without waiting.
- Calls run in parallel when you make them in parallel: `Client` is safe for
  that.
- A token without requests left rests until X lifts the limit. When all are limited, limits of up to a minute are waited for; otherwise
  the call returns a `*RateLimitError` with the time the first one lifts.
- A token X rejects, or whose account is locked, is left out for an hour.
- Sources are read again every 10 minutes, and sooner when no token works. When
  a source fails, the tokens it gave before stay in use.
- Likes and bookmarks belong to one account, so they use the first token only.

`xwire.Guest()` reads without an account, which X limits to looking up accounts.
`xwire.WithLogger` logs refused tokens, by name and never by value, and
`Client.Status` lists the state of each.

## Token API

`xwire.API` sends a GET, with `Authorization: Bearer …` if `Bearer` is set, and
expects status 200 and this JSON:

```json
{
  "v": 1,
  "alg": "A256GCM",
  "nonce": "<12 random bytes, base64>",
  "data": "<ciphertext followed by the 16-byte tag, base64>"
}
```

`data` is the JSON below, encrypted with AES-256-GCM. The key is 32 bytes,
written in standard base64. The additional authenticated data is the text
`xwire/tokens/v1`. Every response needs a new random nonce.

```json
{
  "tokens": [
    { "id": "alt-1", "auth_token": "…" },
    { "auth_token": "…" }
  ],
  "expires_at": 1798624800
}
```

`id` is a name for logs. `expires_at`, in Unix seconds, stops an old response
from being replayed; both are optional. The URL must use https, except on
localhost.

In Go, `xwire.Seal(key, payload)` makes the response. In JavaScript (Node,
Workers, browsers):

```js
async function seal(keyBase64, payload) {
  const bytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const base64 = (b) => btoa(Array.from(new Uint8Array(b), (c) => String.fromCharCode(c)).join(""));
  const utf8 = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", bytes(keyBase64), "AES-GCM", false, ["encrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: utf8.encode("xwire/tokens/v1") },
    key, utf8.encode(JSON.stringify(payload)));
  return { v: 1, alg: "A256GCM", nonce: base64(nonce), data: base64(data) };
}
```

The command makes one by hand:

```sh
go install github.com/missuo/xwire/cmd/xwire@latest
export XWIRE_KEY=$(xwire key)
xwire seal -ttl 24h < tokens.txt > tokens.json   # one token per line
xwire open < tokens.json                         # checks it
```

## License

[GPL-3.0](LICENSE)
