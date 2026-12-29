package xwire

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestTxHelpers(t *testing.T) {
	for in, want := range map[float64]string{0: "", 1: "1", 0.5: ".8", 0.25: ".4", 255: "FF", 0.87: ".DEB851EB851EB8"} {
		if got := floatToHex(in); got != want {
			t.Errorf("floatToHex(%v) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[float64]float64{2.5: 3, 2.4: 2, -2.5: -2, -2.6: -3, 0: 0} {
		if got := jsRound(in); got != want {
			t.Errorf("jsRound(%v) = %v", in, got)
		}
	}
	linear := []float64{0, 0, 1, 1}
	if got := cubicValue(linear, 0.5); got < 0.49 || got > 0.51 {
		t.Errorf("linear ease at 0.5 = %v", got)
	}
}

func TestTransactionID(t *testing.T) {
	frame := func(d string) string {
		return `<svg id="loading-x-anim-0"><g><path d="M0 0"/><path d="` + d + `"/></g></svg>`
	}
	// "M 10,30 " is cut (the first 9 bytes), then rows split at C.
	d := "M 10,30 C 10 20 30 40 50 60 70 80 90 100 110 C 255 0 0 0 0 255 128 10 200 30 220"
	frames := []string{frame(d), frame(d), frame(d), frame(d)}
	key := []byte{0, 1, 1, 3, 4, 8, 6, 7, 1, 3, 5, 7, 9, 11, 13, 15}
	animationKey, err := computeAnimationKey(key, 2, []int{9, 10, 11}, frames)
	if err != nil {
		t.Fatal(err)
	}
	if animationKey == "" || strings.ContainsAny(animationKey, ".-") {
		t.Errorf("animation key = %q", animationKey)
	}

	signer := &txSigner{keyBytes: key, animationKey: animationKey}
	now := time.Unix(txEpoch+1000, 0)
	id := signer.id("GET", "/i/api/graphql/x/UserMedia", now)
	raw, err := base64.RawStdEncoding.DecodeString(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1+len(key)+4+16+1 {
		t.Fatalf("length %d", len(raw))
	}
	r := raw[0]
	for i, b := range key {
		if raw[1+i]^r != b {
			t.Fatalf("key byte %d", i)
		}
	}
	elapsed := uint32(raw[1+len(key)]^r) | uint32(raw[2+len(key)]^r)<<8 | uint32(raw[3+len(key)]^r)<<16 | uint32(raw[4+len(key)]^r)<<24
	if elapsed != 1000 {
		t.Errorf("time = %d", elapsed)
	}
	if raw[len(raw)-1]^r != txExtraByte {
		t.Error("extra byte")
	}
}

func TestOndemandScriptURL(t *testing.T) {
	html := `...,20113:"ondemand.s",20114:"x"...{20113:"6f8f1d2c",20114:"aa"}`
	if got, _ := ondemandScriptURL(html); got != "https://abs.twimg.com/responsive-web/client-web/ondemand.s.6f8f1d2ca.js" {
		t.Errorf("chunk map: %q", got)
	}
	if got, _ := ondemandScriptURL(`{"ondemand.s":"abc123"}`); got != "https://abs.twimg.com/responsive-web/client-web/ondemand.s.abc123a.js" {
		t.Errorf("legacy: %q", got)
	}
	key, err := verificationKey(`<meta name="twitter-site-verification" content="AAEC"/>`)
	if err != nil || key != "AAEC" {
		t.Errorf("key = %q %v", key, err)
	}
}

// Only numbered ids are frames; X's page has others with the same prefix.
func TestAnimationFrames(t *testing.T) {
	page := `<style id="loading-x-anim-css">.a{}</style><svg><path d="M285.38 207"/></svg><div id="loading-x-anim-svgs">` +
		`<svg id="loading-x-anim-0"><path/><path/></svg><svg id="loading-x-anim-1"><path/><path/></svg></div>`
	got := reAnimFrame.FindAllString(page, -1)
	if len(got) != 2 || !strings.Contains(got[0], "anim-0") || !strings.Contains(got[1], "anim-1") {
		t.Errorf("%q", got)
	}
}
