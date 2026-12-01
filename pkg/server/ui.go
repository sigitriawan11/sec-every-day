package server

import (
	"embed"
	"html/template"
	"net/http"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/halt"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
)

// Assets are embedded, so the binary stays one file and the page works on a
// host with no outbound access. htmx is vendored for the same reason: a tool
// that promises never to phone home cannot fetch its own script from a CDN.
//
//go:embed assets
var assets embed.FS

var pages = template.Must(template.ParseFS(assets, "assets/index.html", "assets/dashboard.html"))

// dashboard is everything the page renders.
type dashboard struct {
	Now         time.Time
	Halt        halt.Status
	Findings    []finding.Finding
	Outcomes    []finding.ScanOutcome
	FailedScans []finding.ScanOutcome
	Stale       []string
	EverScanned bool
	LastScan    time.Time
}

func (s *Server) uiRoutes() {
	s.mux.HandleFunc("GET /ui/style.css", s.serveAsset("assets/style.css", "text/css; charset=utf-8"))
	s.mux.HandleFunc("GET /ui/htmx.min.js", s.serveAsset("assets/htmx.min.js", "text/javascript; charset=utf-8"))
	s.mux.HandleFunc("GET /ui/dashboard", s.authed(s.handleDashboardFragment))
	s.mux.HandleFunc("GET /", s.authed(s.handleIndex))
}

// serveAsset returns one embedded file. Assets carry no data about the
// estate, so they are not behind the token — a stylesheet that needs a
// credential breaks the page for the person who has one in a cookie-less
// client, and protects nothing.
func (s *Server) serveAsset(name, contentType string) http.HandlerFunc {
	body, err := assets.ReadFile(name)
	return func(w http.ResponseWriter, r *http.Request) {
		if err != nil {
			writeError(w, http.StatusInternalServerError, "asset missing")
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(body)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	s.render(w, "index.html")
}

func (s *Server) handleDashboardFragment(w http.ResponseWriter, r *http.Request) {
	s.render(w, "dashboard")
}

func (s *Server) render(w http.ResponseWriter, name string) {
	data, err := s.gather()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// Everything is served from this origin. A dashboard that lists somebody's
	// weaknesses should not be able to send them anywhere else.
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")

	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		// The status is already written by now; log-worthy, not recoverable.
		return
	}
}

// gather reads what the page shows.
func (s *Server) gather() (dashboard, error) {
	d := dashboard{Now: time.Now(), Halt: halt.Check(s.haltPath)}

	open, err := s.db.Findings(store.FindingFilter{State: finding.StateOpen, Limit: 100})
	if err != nil {
		return d, err
	}
	regressed, err := s.db.Findings(store.FindingFilter{State: finding.StateRegressed, Limit: 100})
	if err != nil {
		return d, err
	}
	// Regressions first: something that was fixed and came back means a
	// control failed, which is a stronger signal than a new finding.
	d.Findings = append(regressed, open...)

	outcomes, err := s.db.RecentOutcomes(20)
	if err != nil {
		return d, err
	}
	d.Outcomes = outcomes
	for _, o := range outcomes {
		if !o.OK {
			d.FailedScans = append(d.FailedScans, o)
		}
	}

	st, err := s.db.State()
	if err != nil {
		return d, err
	}
	for _, t := range st.Targets {
		if t.LastSuccess != nil {
			d.EverScanned = true
			if t.LastSuccess.After(d.LastScan) {
				d.LastScan = *t.LastSuccess
			}
		}
	}
	// An empty list means nothing was found only when something looked.
	for _, s := range st.Stale(s.staleAfter, time.Now()) {
		d.Stale = append(d.Stale, s.Describe())
	}
	return d, nil
}
