package secret

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Scheme is where a credential actually lives.
type Scheme string

const (
	// SchemeEnv is the native form in CI, systemd, and a shell.
	SchemeEnv Scheme = "env"
	// SchemeFile covers Docker and Kubernetes mounted secrets.
	SchemeFile Scheme = "file"
	// SchemeStore is the server's encrypted store, written through the UI.
	// It is unavailable to the CLI, which says so rather than resolving to
	// nothing.
	SchemeStore Scheme = "store"
)

// Ref points at a credential. It is not itself sensitive: "env:TG_TOKEN" is
// safe to print, log, and commit, which is the whole point.
type Ref struct {
	Scheme Scheme
	Key    string
}

// String renders the reference in its config form.
func (r Ref) String() string {
	if r.Scheme == "" {
		return ""
	}
	return string(r.Scheme) + ":" + r.Key
}

// IsZero reports whether the reference is unset.
func (r Ref) IsZero() bool { return r.Scheme == "" && r.Key == "" }

const acceptedForms = `accepted forms are "env:NAME", "file:/path/to/secret", or "store:key"`

// ParseRef reads a reference and refuses anything else.
//
// Refusing a literal is the point. The most common way a credential reaches a
// repository is not malice: it is someone pasting a token to test something
// and forgetting it is there. A loader that accepts the paste makes that
// outcome the default.
func ParseRef(s string) (Ref, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return Ref{}, nil
	}

	scheme, key, found := strings.Cut(trimmed, ":")
	if !found {
		return Ref{}, fmt.Errorf(
			"credential must be a reference, not a value: %s", acceptedForms)
	}

	key = strings.TrimSpace(key)
	switch Scheme(strings.ToLower(strings.TrimSpace(scheme))) {
	case SchemeEnv:
		if key == "" {
			return Ref{}, fmt.Errorf(`"env:" needs a variable name, as in "env:TELEGRAM_BOT_TOKEN"`)
		}
		return Ref{Scheme: SchemeEnv, Key: key}, nil
	case SchemeFile:
		if key == "" {
			return Ref{}, fmt.Errorf(`"file:" needs a path, as in "file:/run/secrets/token"`)
		}
		return Ref{Scheme: SchemeFile, Key: key}, nil
	case SchemeStore:
		if key == "" {
			return Ref{}, fmt.Errorf(`"store:" needs a key, as in "store:telegram.bot_token"`)
		}
		return Ref{Scheme: SchemeStore, Key: key}, nil
	default:
		// A credential that happens to contain a colon lands here, which is
		// the right answer: it is still a literal.
		return Ref{}, fmt.Errorf(
			"credential must be a reference, not a value: %s", acceptedForms)
	}
}

// UnmarshalYAML makes the refusal structural.
//
// Any config field typed Ref rejects a literal at load time, so the rule
// cannot be forgotten by whoever adds the next notifier.
func (r *Ref) UnmarshalYAML(node *yaml.Node) error {
	var raw string
	if err := node.Decode(&raw); err != nil {
		return fmt.Errorf("credential must be a string reference: %s", acceptedForms)
	}
	parsed, err := ParseRef(raw)
	if err != nil {
		// The offending value is deliberately not echoed: if it really was a
		// credential, repeating it into a log or a CI transcript would
		// complete the leak this check exists to prevent.
		return fmt.Errorf("line %d: %w", node.Line, err)
	}
	*r = parsed
	return nil
}

// MarshalYAML writes the reference back in its config form.
func (r Ref) MarshalYAML() (any, error) { return r.String(), nil }
