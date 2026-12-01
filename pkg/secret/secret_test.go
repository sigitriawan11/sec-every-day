package secret

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const canary = "TOKEN-CANARY-0123456789"

// The obvious mistakes must not compile into leaks. fmt uses String() for %v,
// %s, %q, %x and %X, and GoString() for %#v.
func TestValueNeverFormatsItself(t *testing.T) {
	v := NewValue(canary)

	// The property that matters for every verb: the credential is absent.
	for _, verb := range []string{"%v", "%s", "%q", "%x", "%X", "%#v", "%+v"} {
		if out := fmt.Sprintf(verb, v); strings.Contains(out, canary) {
			t.Errorf("%s printed the credential: %s", verb, out)
		}
	}

	// For the verbs a person actually reads, the output should also say so.
	// %x and %X hex-encode the placeholder, which is still safe but not
	// legible, so they are checked for absence only.
	for _, verb := range []string{"%v", "%s", "%q", "%#v", "%+v"} {
		if out := fmt.Sprintf(verb, v); !strings.Contains(out, "redacted") {
			t.Errorf("%s produced %q, which does not say it was redacted", verb, out)
		}
	}

	// And the hex forms must encode the placeholder, not the credential.
	if out := fmt.Sprintf("%x", v); out != fmt.Sprintf("%x", "[redacted]") {
		t.Errorf("%%x encoded something other than the placeholder: %s", out)
	}
}

func TestValueNeverSerialises(t *testing.T) {
	v := NewValue(canary)

	j, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(j), canary) {
		t.Fatalf("json marshalling leaked the credential: %s", j)
	}

	y, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(y), canary) {
		t.Fatalf("yaml marshalling leaked the credential: %s", y)
	}

	// And inside a struct, which is how it will actually be reached.
	wrapper := struct {
		Name  string `json:"name"`
		Token Value  `json:"token"`
	}{Name: "telegram", Token: v}
	j, err = json.Marshal(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(j), canary) {
		t.Fatalf("the credential leaked through its containing struct: %s", j)
	}
}

func TestRevealIsTheOnlyWayOut(t *testing.T) {
	if got := NewValue(canary).Reveal(); got != canary {
		t.Fatalf("Reveal returned %q", got)
	}
}

// Enough to recognise which credential it is, not enough to use it.
func TestHint(t *testing.T) {
	cases := map[string]string{
		"":                 "(unset)",
		"ab":               "••",
		"1234":             "••••",
		"supersecrettoken": "…oken",
	}
	for in, want := range cases {
		if got := NewValue(in).Hint(); got != want {
			t.Errorf("Hint(%q) = %q, want %q", in, got, want)
		}
	}
	if got := NewValue(canary).Hint(); strings.Contains(canary, got) && len(got) > 6 {
		t.Fatalf("Hint exposed too much: %q", got)
	}
}

// --- references -----------------------------------------------------------

func TestParseRefAcceptsTheThreeForms(t *testing.T) {
	cases := map[string]Ref{
		"env:TELEGRAM_BOT_TOKEN":     {Scheme: SchemeEnv, Key: "TELEGRAM_BOT_TOKEN"},
		"file:/run/secrets/tg_token": {Scheme: SchemeFile, Key: "/run/secrets/tg_token"},
		"store:telegram.bot_token":   {Scheme: SchemeStore, Key: "telegram.bot_token"},
		"ENV:NAME":                   {Scheme: SchemeEnv, Key: "NAME"},
		"  env: NAME  ":              {Scheme: SchemeEnv, Key: "NAME"},
	}
	for in, want := range cases {
		got, err := ParseRef(in)
		if err != nil {
			t.Errorf("ParseRef(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ParseRef(%q) = %+v, want %+v", in, got, want)
		}
	}
}

// The rule the whole package exists for.
func TestParseRefRefusesLiterals(t *testing.T) {
	for _, in := range []string{
		"1234567890:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", // a plausible bot token
		"hunter2",
		"sk_live_abcdef",
		"env:",
		"file:",
		"store:",
		"nonsense:value",
	} {
		if _, err := ParseRef(in); err == nil {
			t.Errorf("ParseRef(%q) was accepted", in)
		}
	}
}

// If the value really was a credential, echoing it into the error would
// complete the leak the check exists to prevent — errors reach CI logs.
func TestRefusalDoesNotEchoTheValue(t *testing.T) {
	_, err := ParseRef(canary)
	if err == nil {
		t.Fatal("a literal was accepted")
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("the error repeated the credential: %v", err)
	}
	if !strings.Contains(err.Error(), "env:NAME") {
		t.Fatalf("the error does not say what to do instead: %v", err)
	}
}

// Making the refusal structural means whoever adds the next notifier cannot
// forget it.
func TestYAMLFieldRejectsALiteral(t *testing.T) {
	var cfg struct {
		Token Ref `yaml:"token"`
	}

	if err := yaml.Unmarshal([]byte("token: "+canary+"\n"), &cfg); err == nil {
		t.Fatal("a literal credential loaded from yaml")
	}
	if err := yaml.Unmarshal([]byte("token: env:TG_TOKEN\n"), &cfg); err != nil {
		t.Fatalf("a valid reference was refused: %v", err)
	}
	if cfg.Token.Key != "TG_TOKEN" {
		t.Fatalf("parsed %+v", cfg.Token)
	}
}

func TestRefRoundTripsThroughYAML(t *testing.T) {
	in := Ref{Scheme: SchemeFile, Key: "/run/secrets/x"}
	out, err := yaml.Marshal(map[string]Ref{"token": in})
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]Ref
	if err := yaml.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if back["token"] != in {
		t.Fatalf("round trip gave %+v", back["token"])
	}
}

// --- resolution -----------------------------------------------------------

func TestResolveEnv(t *testing.T) {
	r := &Resolver{Env: func(k string) (string, bool) {
		if k == "TG" {
			return canary, true
		}
		return "", false
	}}

	v, err := r.Resolve(context.Background(), Ref{Scheme: SchemeEnv, Key: "TG"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Reveal() != canary {
		t.Fatal("wrong value")
	}

	if _, err := r.Resolve(context.Background(), Ref{Scheme: SchemeEnv, Key: "MISSING"}); err == nil {
		t.Fatal("an unset variable resolved successfully")
	}
}

// A credential that silently resolves to nothing sends nothing, and an estate
// that reports no problems because nobody is listening looks exactly like an
// estate with no problems.
func TestEmptyNeverResolvesSuccessfully(t *testing.T) {
	r := &Resolver{Env: func(string) (string, bool) { return "   ", true }}
	if _, err := r.Resolve(context.Background(), Ref{Scheme: SchemeEnv, Key: "TG"}); err == nil {
		t.Fatal("a blank environment variable resolved successfully")
	}

	if _, err := (&Resolver{}).Resolve(context.Background(), Ref{}); err == nil {
		t.Fatal("an unset reference resolved successfully")
	}
}

// Mounted secret files end with a newline, and a credential sent with one
// produces an authentication failure that takes far too long to diagnose.
func TestResolveFileTrimsTheTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte(canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	v, err := (&Resolver{}).Resolve(context.Background(), Ref{Scheme: SchemeFile, Key: path})
	if err != nil {
		t.Fatal(err)
	}
	if v.Reveal() != canary {
		t.Fatalf("got %q, want the value without its newline", v.Reveal())
	}

	missing := filepath.Join(dir, "absent")
	if _, err := (&Resolver{}).Resolve(context.Background(), Ref{Scheme: SchemeFile, Key: missing}); err == nil {
		t.Fatal("a missing file resolved successfully")
	}
}

type fakeStore struct {
	val string
	err error
}

func (f fakeStore) Lookup(context.Context, string) (string, error) { return f.val, f.err }

func TestStoreReferenceFailsUsefullyWithoutAServer(t *testing.T) {
	ref := Ref{Scheme: SchemeStore, Key: "telegram.bot_token"}

	_, err := (&Resolver{}).Resolve(context.Background(), ref)
	if err == nil {
		t.Fatal("a store reference resolved with no store attached")
	}
	// The message has to name the alternative, or the operator is stuck.
	for _, want := range []string{"telegram.bot_token", "secday serve", "env:NAME"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not mention %q: %v", want, err)
		}
	}

	if err := (&Resolver{}).Available(ref); err == nil {
		t.Fatal("Available accepted a store reference with no store")
	}
	if err := (&Resolver{Store: fakeStore{val: canary}}).Available(ref); err != nil {
		t.Fatalf("Available rejected a usable store reference: %v", err)
	}
}

func TestResolveStore(t *testing.T) {
	ref := Ref{Scheme: SchemeStore, Key: "telegram.bot_token"}

	v, err := (&Resolver{Store: fakeStore{val: canary}}).Resolve(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if v.Reveal() != canary {
		t.Fatal("wrong value")
	}

	_, err = (&Resolver{Store: fakeStore{err: errors.New("sealed")}}).Resolve(context.Background(), ref)
	if err == nil {
		t.Fatal("a store error resolved successfully")
	}
}

// env: and file: are exactly what CI and container runtimes provide, so the
// CLI keeps working with no server.
func TestCLISchemesNeedNoServer(t *testing.T) {
	r := &Resolver{}
	for _, ref := range []Ref{
		{Scheme: SchemeEnv, Key: "ANY"},
		{Scheme: SchemeFile, Key: "/any"},
	} {
		if err := r.Available(ref); err != nil {
			t.Errorf("%s is unavailable without a server: %v", ref, err)
		}
	}
}
