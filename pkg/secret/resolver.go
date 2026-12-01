package secret

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// StoreLookup is the server's encrypted store. The CLI leaves it nil.
type StoreLookup interface {
	Lookup(ctx context.Context, key string) (string, error)
}

// Resolver turns a Ref into a Value.
//
// The function fields exist so tests do not have to mutate process state, and
// so a server can supply its own file access policy later.
type Resolver struct {
	// Env defaults to os.LookupEnv.
	Env func(string) (string, bool)
	// ReadFile defaults to os.ReadFile.
	ReadFile func(string) ([]byte, error)
	// Store is nil outside the server.
	Store StoreLookup
}

// Resolve reads the credential a reference points at.
//
// An unset reference is an error, never an empty Value. A notifier configured
// with a credential that silently resolves to nothing sends nothing, and an
// estate that reports no problems because nobody is listening looks exactly
// like an estate with no problems.
func (r *Resolver) Resolve(ctx context.Context, ref Ref) (Value, error) {
	if ref.IsZero() {
		return Value{}, fmt.Errorf("secret: no credential configured")
	}

	switch ref.Scheme {
	case SchemeEnv:
		lookup := r.Env
		if lookup == nil {
			lookup = os.LookupEnv
		}
		v, ok := lookup(ref.Key)
		if !ok {
			return Value{}, fmt.Errorf("secret: %s is not set in the environment", ref.Key)
		}
		if strings.TrimSpace(v) == "" {
			return Value{}, fmt.Errorf("secret: %s is set but empty", ref.Key)
		}
		return NewValue(v), nil

	case SchemeFile:
		read := r.ReadFile
		if read == nil {
			read = os.ReadFile
		}
		b, err := read(ref.Key)
		if err != nil {
			return Value{}, fmt.Errorf("secret: reading %s: %w", ref.Key, err)
		}
		// Mounted secret files almost always end with a newline, and sending
		// a credential with a trailing newline produces an authentication
		// failure that takes an unreasonable amount of time to diagnose.
		s := strings.TrimRight(string(b), "\r\n")
		if strings.TrimSpace(s) == "" {
			return Value{}, fmt.Errorf("secret: %s is empty", ref.Key)
		}
		return NewValue(s), nil

	case SchemeStore:
		if r.Store == nil {
			return Value{}, fmt.Errorf(
				"secret: %q lives in the server's encrypted store, which is not available here. "+
					"Run this through `secday serve`, or set the credential in the environment "+
					"and use \"env:NAME\" instead", ref.Key)
		}
		v, err := r.Store.Lookup(ctx, ref.Key)
		if err != nil {
			return Value{}, fmt.Errorf("secret: store lookup for %q: %w", ref.Key, err)
		}
		if strings.TrimSpace(v) == "" {
			return Value{}, fmt.Errorf("secret: %q is empty in the store", ref.Key)
		}
		return NewValue(v), nil
	}

	return Value{}, fmt.Errorf("secret: unknown scheme %q", ref.Scheme)
}

// Available reports whether a reference can be resolved here at all, without
// reading it. It lets the CLI fail at startup with a useful message rather
// than at the moment it first tries to send something.
func (r *Resolver) Available(ref Ref) error {
	if ref.Scheme == SchemeStore && r.Store == nil {
		return fmt.Errorf(
			"secret: %q requires the server's encrypted store; use \"env:NAME\" with the CLI", ref.Key)
	}
	return nil
}
