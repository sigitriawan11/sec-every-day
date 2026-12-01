package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
	"github.com/sigitriawan11/sec-every-day/pkg/halt"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
)

func (s *Server) routes() {
	// Unauthenticated on purpose: a liveness probe that needs a credential
	// is a liveness probe that fails for the wrong reason. It reports nothing
	// about the estate.
	s.mux.HandleFunc("GET /healthz", s.handleHealth)

	s.mux.HandleFunc("GET /api/findings", s.authed(s.handleFindings))
	s.mux.HandleFunc("GET /api/outcomes", s.authed(s.handleOutcomes))
	s.mux.HandleFunc("GET /api/halt", s.authed(s.handleHaltStatus))
	s.mux.HandleFunc("POST /api/halt", s.authed(s.handleHaltEngage))
	s.mux.HandleFunc("DELETE /api/halt", s.authed(s.handleHaltRelease))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"schema_version": store.SchemaVersion(),
	})
}

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	f := store.FindingFilter{
		TargetID: r.URL.Query().Get("target"),
		Limit:    200,
	}
	if v := r.URL.Query().Get("state"); v != "" {
		st := finding.State(v)
		if !st.Valid() {
			writeError(w, http.StatusBadRequest, "unknown state "+v)
			return
		}
		f.State = st
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 1000")
			return
		}
		f.Limit = n
	}

	found, err := s.db.Findings(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if found == nil {
		found = []finding.Finding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": found, "count": len(found)})
}

func (s *Server) handleOutcomes(w http.ResponseWriter, r *http.Request) {
	outcomes, err := s.db.RecentOutcomes(200)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if outcomes == nil {
		outcomes = []finding.ScanOutcome{}
	}

	// Failures are counted separately rather than left to be noticed in a
	// list: a run with no findings and three failed scans is not a clean run.
	var failed int
	for _, o := range outcomes {
		if !o.OK {
			failed++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"outcomes": outcomes,
		"count":    len(outcomes),
		"failed":   failed,
	})
}

func (s *Server) handleHaltStatus(w http.ResponseWriter, r *http.Request) {
	st := halt.Check(s.haltPath)
	writeJSON(w, http.StatusOK, haltBody(st))
}

func (s *Server) handleHaltEngage(w http.ResponseWriter, r *http.Request) {
	reason := r.URL.Query().Get("reason")
	if err := halt.Engage(s.haltPath, reason); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Stopping and starting scanning is exactly the kind of act that should
	// be answerable for afterwards.
	_ = s.db.Audit(time.Now(), s.actor(), "halt", s.haltPath, reason)
	writeJSON(w, http.StatusOK, haltBody(halt.Check(s.haltPath)))
}

func (s *Server) handleHaltRelease(w http.ResponseWriter, r *http.Request) {
	if err := halt.Release(s.haltPath); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.db.Audit(time.Now(), s.actor(), "resume", s.haltPath, "")
	writeJSON(w, http.StatusOK, haltBody(halt.Check(s.haltPath)))
}

func haltBody(st halt.Status) map[string]any {
	body := map[string]any{
		"engaged":   st.Engaged,
		"describes": st.Describe(),
	}
	if st.Reason != "" {
		body["reason"] = st.Reason
	}
	if !st.Since.IsZero() {
		body["since"] = st.Since.UTC().Format(time.RFC3339)
	}
	return body
}

// actor names who did something.
//
// A shared token cannot say which person held it, and the audit trail says so
// rather than inventing a name. Per-user accounts are v1.0; until then this
// is the honest answer.
func (s *Server) actor() string {
	if s.token.Empty() {
		return "local"
	}
	return "token-holder"
}
