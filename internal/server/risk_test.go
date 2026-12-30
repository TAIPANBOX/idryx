package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

var riskNow = time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)

const (
	calm    = "agent://acme.example/calm"
	biller  = "agent://acme.example/biller"
	stray   = "agent://acme.example/stray"
	someone = "j.doe@corp.example"
)

// riskEstate is three agents and a person. Every plane saw calm, the egress plane
// did not see stray, and biller has two findings.
func riskEstate() (*graph.Store, []model.Alert, Evidence) {
	g := graph.New(nil)
	for _, id := range []string{calm, biller, stray} {
		g.AddIdentity(model.Identity{ID: id, Type: model.IdentityAgent, Source: "agents",
			Skills: []model.Skill{{ID: "deploy", State: model.SkillPinned, Complete: true, RunComplete: true, ScannedAt: riskNow.Add(-time.Hour)}}})
		g.AddEvent(model.Event{IdentityID: id, Time: riskNow.Add(-time.Hour), Type: "tool_call", Source: "tokenfuse"})
		if id != stray {
			g.AddEvent(model.Event{IdentityID: id, Time: riskNow.Add(-time.Hour), Type: model.EventEgress})
		}
	}
	g.AddIdentity(model.Identity{ID: someone, Type: model.IdentityHuman, Source: "okta"})
	alerts := []model.Alert{
		{Detector: "tainted_agent", IdentityID: biller, Severity: model.SeverityHigh, Until: riskNow.Add(24 * time.Hour), Summary: "tainted by " + someone},
		{Detector: "bom_incomplete", IdentityID: biller, Severity: model.SeverityMedium},
		{Detector: "mfa_fatigue", IdentityID: someone, Severity: model.SeverityHigh},
	}
	all := []string{calm, biller, stray}
	return g, alerts, Evidence{At: riskNow, Loads: []risk.Load{
		{Source: "agents", File: "/e/agents.json", Records: 3, Identities: all},
		{Source: "mcp", File: "/e/mcp.json", Records: 1},
		{Source: "tokenfuse", File: "/e/tokenfuse.ndjson", Records: 3, Newest: riskNow.Add(-time.Hour)},
		{Source: "egress", File: "/e/egress.json", Records: 2, Newest: riskNow.Add(-time.Hour)},
		{Source: "skills", File: "/e/skills", Records: 3, Identities: all},
	}}
}

func riskServer(now *time.Time) *Server {
	g, alerts, read := riskEstate()
	s := New(graph.New(nil), nil)
	s.SetClock(func() time.Time { return *now })
	s.ReplaceRead(g, alerts, read)
	return s
}

func riskReport(t *testing.T, s *Server) (risk.Report, map[string]risk.Row) {
	t.Helper()
	rr := get(t, s.Handler(), "/api/risk")
	if rr.Code != http.StatusOK || rr.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("GET /api/risk: status %d, content type %q, want 200 and JSON", rr.Code, rr.Header().Get("Content-Type"))
	}
	var r risk.Report
	if err := json.Unmarshal(rr.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	rows := map[string]risk.Row{}
	for _, a := range r.Agents {
		rows[a.Agent] = a
	}
	return r, rows
}

func TestRiskRouteReturnsOneRowPerAgentWithItsReasons(t *testing.T) {
	now := riskNow
	r, rows := riskReport(t, riskServer(&now))
	if len(r.Agents) != 3 || len(rows) != 3 {
		t.Fatalf("%d rows, want one for each of three agents", len(r.Agents))
	}
	b := rows[biller]
	if b.Level != risk.High || len(b.Reasons) != 2 || b.Reasons[0].Detector != "tainted_agent" || b.Reasons[1].Detector != "bom_incomplete" {
		t.Errorf("biller: %+v, want high with its two findings", b)
	}
	if rows[calm].Level != risk.Baseline {
		t.Errorf("calm: %q, want baseline: every plane was read and saw it", rows[calm].Level)
	}
	if s := rows[stray]; s.Level != risk.Unknown || !slices.Equal(s.NotObserved, []risk.Plane{risk.Egress}) {
		t.Errorf("stray: %+v, want unknown, not observed in egress", s)
	}
	if len(r.NoLevel) != 1 || r.NoLevel[0].Subject != someone {
		t.Errorf("no_level: %+v, want the person whose finding is in /api/alerts too", r.NoLevel)
	}
	if body := get(t, riskServer(&now).Handler(), "/api/risk").Body.String(); strings.Contains(body, "tainted by") {
		t.Error("the summary of a finding is in the document")
	}
}

// A graph nobody said the sources of has no evidence behind it.
func TestAGraphWithNoEvidenceGivesNoBaseline(t *testing.T) {
	now := riskNow
	s := riskServer(&now)
	if _, rows := riskReport(t, s); rows[calm].Level != risk.Baseline {
		t.Fatalf("calm: %q, want baseline to begin with", rows[calm].Level)
	}
	g, alerts, _ := riskEstate()
	s.Replace(g, alerts)
	if _, rows := riskReport(t, s); rows[calm].Level != risk.Unknown {
		t.Errorf("calm: %q after a graph with no evidence, want unknown", rows[calm].Level)
	}
}

// serve keeps the last good graph when a source cannot be read again, and reads a
// database once. Neither may go on vouching for an agent.
func TestAGraphThatIsNotReadAgainStopsBeingEvidence(t *testing.T) {
	now := riskNow
	g, alerts, read := riskEstate()
	// Only the age of the read itself is under test: a journal ages by its own
	// newest record whoever reads it.
	read.DeclaredOut = []risk.Plane{risk.SpendFirewall, risk.Egress}
	s := riskServer(&now)
	s.ReplaceRead(g, alerts, read)
	for _, c := range []struct {
		after time.Duration
		want  risk.Level
	}{{0, risk.Baseline}, {risk.StaleAfter - time.Hour, risk.Baseline}, {risk.StaleAfter + time.Minute, risk.Unknown}} {
		now = riskNow.Add(c.after)
		r, rows := riskReport(t, s)
		if rows[calm].Level != c.want {
			t.Errorf("%v after the read calm is %q, want %q", c.after, rows[calm].Level, c.want)
		}
		if got := r.ComputedAt; got != now.Format(time.RFC3339) {
			t.Errorf("computed_at %s, want %s", got, now.Format(time.RFC3339))
		}
	}
}

// A finding whose window ends while the graph stands still ends with it.
func TestAReasonEndsOnTheServerToo(t *testing.T) {
	now := riskNow
	s := riskServer(&now)
	riskReport(t, s)
	now = riskNow.Add(25 * time.Hour)
	if _, rows := riskReport(t, s); rows[biller].Level != risk.Elevated {
		t.Errorf("biller: %q a day later, want elevated: its high finding has ended", rows[biller].Level)
	}
}

// The API has no authentication, so a request must not cost a walk over the graph.
func TestTheLevelsAreNotComputedForEveryRequest(t *testing.T) {
	now := riskNow
	s := riskServer(&now)
	first, _ := riskReport(t, s)
	now = now.Add(levelsFor - time.Second)
	if r, _ := riskReport(t, s); r.ComputedAt != first.ComputedAt {
		t.Errorf("computed again at %s, %v after %s", r.ComputedAt, levelsFor-time.Second, first.ComputedAt)
	}
	now = now.Add(time.Second)
	if r, _ := riskReport(t, s); r.ComputedAt == first.ComputedAt {
		t.Errorf("still the levels of %s after %v", r.ComputedAt, levelsFor)
	}
	// A clock set back must not hold an old document for as long as it was set back.
	now = riskNow.Add(-time.Hour)
	if r, _ := riskReport(t, s); r.ComputedAt != now.Format(time.RFC3339) {
		t.Errorf("computed_at %s after the clock was set back to %s", r.ComputedAt, now.Format(time.RFC3339))
	}
}
