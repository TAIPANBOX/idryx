package server

import (
	"bytes"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

// Evidence is what the served graph was read from, which a level goes by beside
// the findings. A graph served without it has none, and no agent of it is
// baseline.
type Evidence struct {
	// At is when the reading began.
	At time.Time
	// Loads, DeclaredOut and Quiet are those of risk.Input, as they were At.
	Loads       []risk.Load
	DeclaredOut []risk.Plane
	Quiet       []string
}

// levelsFor is how long a computed document is served. A graph that is read again
// brings a new one before that.
const levelsFor = time.Minute

// levels are the risk levels of the graph being served, computed by the first
// question about them and kept for levelsFor: the API has no authentication, so a
// request must not cost a walk over everybody. They are replaced with the graph.
type levels struct {
	read Evidence
	now  func() time.Time

	mu     sync.Mutex
	report risk.Report
	body   []byte
	made   time.Time
}

// SetClock sets the clock the levels hold for, before anything is served.
func (s *Server) SetClock(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
	s.levels = &levels{read: s.levels.read, now: now}
}

// Risk gives the level of every agent of the graph being served, as `idryx risk`
// does. A graph that was not read again ages: what it was read from is as old as
// the time since, so it stops being evidence after risk.StaleAfter.
func (s *Server) Risk() (risk.Report, error) {
	r, _, err := s.risk()
	return r, err
}

func (s *Server) risk() (risk.Report, []byte, error) {
	s.mu.RLock()
	g, alerts, l := s.graph, s.alerts, s.levels
	s.mu.RUnlock()
	return l.of(g, alerts)
}

func (l *levels) of(g graph.Reader, alerts []model.Alert) (risk.Report, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if old := now.Sub(l.made); l.body != nil && old >= 0 && old < levelsFor {
		return l.report, l.body, nil
	}
	loads := slices.Clone(l.read.Loads)
	for i := range loads {
		loads[i].Age += elapsed(l.read.At, now)
	}
	r := risk.Assess(risk.Input{
		Identities: g.Identities(), Alerts: alerts, Loads: loads,
		DeclaredOut: l.read.DeclaredOut, Quiet: l.read.Quiet, At: now,
	})
	var b bytes.Buffer
	if err := risk.JSON(&b, r); err != nil {
		return risk.Report{}, nil, err
	}
	l.report, l.body, l.made = r, b.Bytes(), now
	return r, l.body, nil
}

// elapsed is the time since at by the clock on the wall or by the monotonic one,
// whichever is longer: the first can be set back and the second stops while the
// machine sleeps.
func elapsed(at, now time.Time) time.Duration {
	return max(now.Sub(at), now.Round(0).Sub(at.Round(0)), 0)
}

// handleRisk answers with the document of `idryx risk --format json`.
func (s *Server) handleRisk(w http.ResponseWriter, _ *http.Request) {
	_, body, err := s.risk()
	if err != nil {
		http.Error(w, "the risk levels could not be computed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
