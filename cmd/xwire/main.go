// Command xwire makes and checks the encrypted token responses that
// xwire.API reads, and tries tokens out.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/missuo/xwire"
)

const usage = `xwire <command>

  key            print a new encryption key
  seal [-ttl d]  read auth tokens from stdin, one per line ("name token" or
                 just "token"), and print them encrypted, as JSON
  open           read encrypted JSON from stdin and check it; prints how many
                 tokens it has, not the tokens
  user <handle>  look an account up on X with the configured tokens

Environment:
  XWIRE_KEY        the encryption key, for seal, open and XWIRE_API_URL
  XWIRE_TOKENS     auth tokens, separated by commas
  XWIRE_API_URL    an API that returns encrypted tokens
  XWIRE_API_BEARER sent to that API as a bearer token
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "xwire:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("no command\n\n" + usage)
	}
	key := os.Getenv("XWIRE_KEY")
	switch args[0] {
	case "key":
		fmt.Println(xwire.NewKey())
		return nil
	case "seal":
		var p xwire.Payload
		if len(args) == 3 && args[1] == "-ttl" {
			d, err := time.ParseDuration(args[2])
			if err != nil {
				return err
			}
			p.ExpiresAt = time.Now().Add(d).Unix()
		} else if len(args) != 1 {
			return errors.New("usage: xwire seal [-ttl 24h]")
		}
		in, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(in)) {
			switch f := strings.Fields(line); len(f) {
			case 0:
			case 1:
				p.Tokens = append(p.Tokens, xwire.Token{AuthToken: f[0]})
			case 2:
				p.Tokens = append(p.Tokens, xwire.Token{ID: f[0], AuthToken: f[1]})
			default:
				return errors.New(`each line must be "token" or "name token"`)
			}
		}
		if len(p.Tokens) == 0 {
			return errors.New("no tokens on stdin")
		}
		e, err := xwire.Seal(key, p)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(e)
	case "open":
		var e xwire.Envelope
		if err := json.NewDecoder(os.Stdin).Decode(&e); err != nil {
			return err
		}
		p, err := xwire.Open(key, &e)
		if err != nil {
			return err
		}
		fmt.Printf("OK, %d tokens\n", len(p.Tokens))
		return nil
	case "user":
		if len(args) != 2 {
			return errors.New("usage: xwire user <handle>")
		}
		sources := []xwire.Source{xwire.Static(os.Getenv("XWIRE_TOKENS"))}
		if u := os.Getenv("XWIRE_API_URL"); u != "" {
			sources = append(sources, &xwire.API{URL: u, Key: key, Bearer: os.Getenv("XWIRE_API_BEARER")})
		} else if os.Getenv("XWIRE_TOKENS") == "" {
			sources = append(sources, xwire.Guest())
		}
		c := xwire.New(xwire.Join(sources...), xwire.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, nil))))
		u, err := c.User(ctx, strings.TrimPrefix(args[1], "@"))
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(u)
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}
