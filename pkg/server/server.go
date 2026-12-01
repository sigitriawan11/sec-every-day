// Package server exposes the store over HTTP.
//
// # It refuses to leave loopback unauthenticated
//
// This process holds credentials for every host it watches and a database
// that is an organised map of their weaknesses. An unauthenticated instance
// on a public address hands both to anybody who finds it.
//
// So binding anywhere but loopback without a token is a startup failure, not
// a warning. Warnings are read after the incident, and this is not a mistake
// anybody should be able to make by leaving a field blank. See
// docs/adr/0004-the-server.md.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/halt"
	"github.com/sigitriawan11/sec-every-day/pkg/secret"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
)

// DefaultListen keeps the server on loopback unless somebody says otherwise.
const DefaultListen = "127.0.0.1:7777"

// Config is the server section of the project file.
type Config struct {
	Listen string     `yaml:"listen"`
	Token  secret.Ref `yaml:"token"`
}

// Options carry what the server needs from the rest of the configuration.
type Options struct {
	// StaleAfter mirrors the project's stale_after, so the dashboard can say
	// which targets stopped reporting. Zero disables the banner.
	StaleAfter time.Duration
}

// Server serves the API.
type Server struct {
	cfg      Config
	db       *store.DB
	haltPath string
	token    secret.Value
	limiter  *limiter
	mux      *http.ServeMux
	http     *http.Server

	staleAfter time.Duration
}

// New builds a server, refusing a configuration that would expose it.
//
// token may be empty only when the listen address is loopback.
func New(cfg Config, db *store.DB, haltPath string, token secret.Value, opts Options) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	loopback, err := isLoopback(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("server: listen %q: %w", cfg.Listen, err)
	}
	if !loopback && token.Empty() {
		return nil, fmt.Errorf(
			"server: refusing to listen on %s without a token: this process holds credentials "+
				"for every host it watches and a map of their weaknesses. Set server.token, or "+
				"bind to %s and put a reverse proxy or an SSH tunnel in front",
			cfg.Listen, DefaultListen)
	}

	s := &Server{
		cfg: cfg, db: db, haltPath: haltPath, token: token,
		staleAfter: opts.StaleAfter,
		limiter:    newLimiter(60, time.Minute),
		mux:        http.NewServeMux(),
	}
	s.routes()
	s.uiRoutes()
	s.http = &http.Server{
		Handler: s.mux,
		// A client that opens a connection and says nothing must not be able
		// to hold a slot open indefinitely.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	return s, nil
}

// Addr returns the configured listen address.
func (s *Server) Addr() string { return s.cfg.Listen }

// Serve listens until the context is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	return s.serveOn(ctx, ln)
}

// serveOn is separated so tests can supply their own listener.
func (s *Server) serveOn(ctx context.Context, ln net.Listener) error {
	errs := make(chan error, 1)
	go func() { errs <- s.http.Serve(ln) }()

	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.http.Shutdown(shutdown)
		return ctx.Err()
	case err := <-errs:
		if err == http.ErrServerClosed {
			return nil
		}
		return fmt.Errorf("server: %w", err)
	}
}

// isLoopback reports whether an address keeps the server off the network.
//
// An empty host, 0.0.0.0 and :: all mean every interface, which is the case
// this check exists for.
func isLoopback(addr string) (bool, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false, fmt.Errorf("want host:port")
	}
	host = strings.TrimSpace(host)
	switch host {
	case "":
		return false, nil // every interface
	case "localhost":
		return true, nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// A hostname that is not "localhost" could resolve anywhere, and
		// guessing in this direction is the expensive mistake.
		return false, nil
	}
	if ip.IsUnspecified() {
		return false, nil
	}
	return ip.IsLoopback(), nil
}

// --- authentication -------------------------------------------------------

// authed wraps a handler so it cannot be reached without the token.
//
// When no token is configured the server is on loopback, which New has
// already enforced.
func (s *Server) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.allow(clientIP(r)) {
			writeError(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		if s.token.Empty() {
			h(w, r)
			return
		}

		supplied := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		// Constant time, so the comparison does not leak the token one byte
		// at a time to somebody measuring.
		if subtle.ConstantTimeCompare([]byte(supplied), []byte(s.token.Reveal())) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="secday"`)
			writeError(w, http.StatusUnauthorized, "a bearer token is required")
			return
		}
		h(w, r)
	}
}

func clientIP(r *http.Request) string {
	// Deliberately not reading X-Forwarded-For: anybody can send it, and
	// trusting it would let one client exhaust everybody else's budget.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limiter is a fixed-window counter per client.
type limiter struct {
	mu     sync.Mutex
	counts map[string]int
	window time.Duration
	limit  int
	resets time.Time
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{counts: map[string]int{}, window: window, limit: limit, resets: time.Now().Add(window)}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if time.Now().After(l.resets) {
		l.counts = map[string]int{}
		l.resets = time.Now().Add(l.window)
	}
	l.counts[key]++
	return l.counts[key] <= l.limit
}

// --- responses ------------------------------------------------------------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	// The API answers with data, never with a document a browser should
	// interpret.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

var _ = halt.FileName
