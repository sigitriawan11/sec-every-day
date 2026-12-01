// Package secret resolves credential references without ever putting the
// credential itself somewhere it can be read back by accident.
//
// See docs/adr/0003-configuration-and-credentials.md. The short version: a
// config file refers to a credential and never contains one, because this tool
// reports committed credentials as findings and cannot coherently recommend
// what it reports.
package secret

import "strings"

// Value holds a resolved credential.
//
// It is a struct rather than a string so that the obvious mistakes stop
// compiling into leaks. Printing it with any verb, or marshalling it to JSON,
// yields a placeholder; reading the actual credential takes an explicit call
// to Reveal, which is greppable in review.
type Value struct {
	v string
}

// NewValue wraps a resolved credential.
func NewValue(s string) Value { return Value{v: s} }

// String satisfies fmt.Stringer, which fmt uses for %v, %s, %q, %x and %X.
func (v Value) String() string { return "[redacted]" }

// GoString satisfies fmt.GoStringer, which fmt uses for %#v.
func (v Value) GoString() string { return "[redacted]" }

// MarshalJSON keeps a credential out of any structure that gets serialised,
// including logs and API responses.
func (v Value) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// MarshalYAML does the same for YAML output.
func (v Value) MarshalYAML() (any, error) { return "[redacted]", nil }

// Reveal returns the credential. Call it at the point of use — when building a
// request — and never store the result in a struct that might be logged.
func (v Value) Reveal() string { return v.v }

// Empty reports whether anything was resolved.
func (v Value) Empty() bool { return v.v == "" }

// Hint renders enough of the credential for a human to recognise which one it
// is, and not enough to use it. This is the same discipline applied to secret
// findings, and it is why nothing ever needs to read a credential back.
func (v Value) Hint() string {
	const keep = 4
	if v.v == "" {
		return "(unset)"
	}
	if len(v.v) <= keep {
		return strings.Repeat("•", len(v.v))
	}
	return "…" + v.v[len(v.v)-keep:]
}
