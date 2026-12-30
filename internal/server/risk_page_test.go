package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

// drawn is what the dashboard drew: the list and the details of each identity
// that was opened.
type drawn struct {
	List    string            `json:"list"`
	Details map[string]string `json:"details"`
}

// draw runs the script of the page in node over the answers of s, those in replace
// taken instead; an empty one is a request that failed. CI has node, so there a
// missing one fails: a page nobody ran is not a page that passed.
func draw(t *testing.T, s *Server, replace map[string]string, open ...string) drawn {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is not on the PATH, so the dashboard was not run")
		}
		t.Skip("node is not on the PATH")
	}
	answers := map[string]string{}
	for _, path := range []string{"/api/alerts", "/api/identities", "/api/risk"} {
		answers[path[1:]] = get(t, s.Handler(), path).Body.String()
	}
	for path, body := range replace {
		answers[path] = body
		if body == "" {
			delete(answers, path)
		}
	}
	input, err := json.Marshal(map[string]any{"page": get(t, s.Handler(), "/").Body.String(), "answers": answers, "open": open})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "testdata/page.js")
	cmd.Stdin = bytes.NewReader(input)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the page's script failed: %v\n%s", err, stderr.String())
	}
	var d drawn
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return d
}

// badge is the risk badge in the row of the list that names id: its classes and
// its text, or nothing.
func badge(t *testing.T, d drawn, id string) (class, text string) {
	t.Helper()
	for _, row := range strings.Split(d.List, `<div class="identity-row `)[1:] {
		if !strings.Contains(row, `<span class="identity-id">`+id+`</span>`) {
			continue
		}
		if m := regexp.MustCompile(`<span class="risk (risk-[a-z]+)">([^<]*)</span>`).FindStringSubmatch(row); m != nil {
			return m[1], m[2]
		}
		return "", ""
	}
	t.Fatalf("the list has no row for %s:\n%s", id, d.List)
	return "", ""
}

func TestTheDashboardShowsTheLevelAndWhatItStandsOn(t *testing.T) {
	now := riskNow
	d := draw(t, riskServer(&now), nil, biller, stray, calm, someone)
	for _, c := range []struct{ id, class, text string }{
		{biller, "risk-high", "high"},
		{calm, "risk-baseline", "baseline"},
		{stray, "risk-unknown", "unknown"},
		{someone, "", ""}, // a person has findings and no level
	} {
		if class, text := badge(t, d, c.id); class != c.class || text != c.text {
			t.Errorf("%s: badge %q %q, want %q %q", c.id, class, text, c.class, c.text)
		}
	}
	for id, wants := range map[string][]string{
		biller: {"tainted_agent", "bom_incomplete", "until 2026-12-31 09:00:00 UTC", "until the record changes"},
		stray:  {"Did not see this agent", "egress", "not an all-clear"},
		calm:   {"No rule fired", "does not say the agent is safe"},
	} {
		for _, want := range wants {
			if !strings.Contains(d.Details[id], want) {
				t.Errorf("the details of %s do not say %q:\n%s", id, want, d.Details[id])
			}
		}
	}
	if strings.Contains(d.Details[someone], "Risk level") {
		t.Error("a person is shown a risk level")
	}
}

// A lower bound says so, with what was not read and why.
func TestTheDashboardSaysWhatWasNotRead(t *testing.T) {
	now := riskNow
	s := riskServer(&now)
	g, alerts, read := riskEstate()
	read.Loads = slices.Delete(read.Loads, 3, 4) // no egress source
	read.DeclaredOut = []risk.Plane{risk.MCP}
	s.ReplaceRead(g, alerts, read)
	d := draw(t, s, nil, biller, calm)
	if class, text := badge(t, d, biller); class != "risk-high" || text != "high or above" {
		t.Errorf("biller: badge %q %q, want a high that says it is a lower bound", class, text)
	}
	if class, _ := badge(t, d, calm); class != "risk-unknown" {
		t.Errorf("calm: badge %q, want unknown", class)
	}
	for _, want := range []string{"Not read", "egress", "no source of it was loaded", "beaconing", "Declared out", "mcp"} {
		if !strings.Contains(d.Details[calm], want) {
			t.Errorf("the details do not say %q:\n%s", want, d.Details[calm])
		}
	}
}

// What did not come, came without this agent or says a word this page does not
// know is shown as that, and never as a level.
func TestTheDashboardNeverDrawsAMissingLevelAsBaseline(t *testing.T) {
	now := riskNow
	s := riskServer(&now)
	doc := get(t, s.Handler(), "/api/risk").Body.String()
	for name, c := range map[string]struct{ answer, text, detail string }{
		"the request failed":        {"", "level not reported", "could not be read"},
		"not a document":            {`{"error":"x"}`, "level not reported", "could not be read"},
		"the agent is not in it":    {strings.ReplaceAll(doc, calm, "agent://acme.example/other"), "level not reported", "names no level for this agent"},
		"a word from a later idryx": {strings.ReplaceAll(doc, `"baseline"`, `"serene"`), "serene", "does not know"},
	} {
		d := draw(t, s, map[string]string{"api/risk": c.answer}, calm)
		if class, text := badge(t, d, calm); class != "risk-other" || text != c.text {
			t.Errorf("%s: badge %q %q, want risk-other %q", name, class, text, c.text)
		}
		if !strings.Contains(d.Details[calm], c.detail) {
			t.Errorf("%s: the details do not say %q:\n%s", name, c.detail, d.Details[calm])
		}
	}
}

// unknown has a look of its own: no colour of baseline and no green.
func TestUnknownLooksLikeNeitherBaselineNorGreen(t *testing.T) {
	now := riskNow
	page := get(t, riskServer(&now).Handler(), "/").Body.String()
	style := map[string]string{}
	for _, m := range regexp.MustCompile(`\.risk-([a-z]+) \{([^}]*)\}`).FindAllStringSubmatch(page, -1) {
		style[m[1]] = m[2]
	}
	colours := regexp.MustCompile(`#[0-9a-f]{6}`)
	for _, name := range []string{"critical", "high", "elevated", "unknown", "baseline", "other"} {
		if len(colours.FindAllString(style[name], -1)) == 0 {
			t.Fatalf("the style of risk-%s names no colour: %q", name, style[name])
		}
	}
	for _, name := range []string{"unknown", "other"} {
		if !strings.Contains(style[name], "dashed") {
			t.Errorf("risk-%s has no dashed border, so only its colour tells it apart: %q", name, style[name])
		}
		for _, c := range colours.FindAllString(style[name], -1) {
			if slices.Contains(colours.FindAllString(style["baseline"], -1), c) {
				t.Errorf("risk-%s and risk-baseline share %s", name, c)
			}
			if r, g, b := c[1:3], c[3:5], c[5:7]; g > r && g > b {
				t.Errorf("risk-%s is green: %s", name, c)
			}
		}
	}
}

// Every string in the document is somebody else's: a name on the bus, a file.
func TestTheDashboardDrawsHostileStringsOfALevelAsText(t *testing.T) {
	const evil = `x"><img src=x onerror=alert(1)>'`
	now := riskNow
	g := graph.New(nil)
	id := "agent:" + evil
	g.AddIdentity(model.Identity{ID: id, Type: model.IdentityAgent})
	s := riskServer(&now)
	s.ReplaceRead(g, []model.Alert{{Detector: evil, IdentityID: id, Severity: model.SeverityHigh}, {Detector: evil, IdentityID: id, Severity: model.SeverityLow}},
		Evidence{At: now, Loads: []risk.Load{{Source: "tokenfuse", File: "/e/" + evil + ".ndjson", Refused: 1}}})
	doc := get(t, s.Handler(), "/api/risk").Body.String()
	var r risk.Report
	if err := json.Unmarshal([]byte(doc), &r); err != nil {
		t.Fatal(err)
	}
	row := &r.Agents[0]
	for _, set := range []struct {
		what string
		do   func()
	}{
		{"as served", func() {}},
		{"every field hostile", func() {
			bad := risk.Reason{Detector: evil, Severity: evil, Class: evil, Until: evil, Findings: 2}
			row.Level, row.Compound = evil, []string{evil, evil}
			row.Reasons, row.Notes, row.Claimed = []risk.Reason{bad}, []risk.Reason{bad}, []risk.Reason{bad}
			row.NotRead, row.NotObserved, row.DeclaredOut = []risk.Plane{evil}, []risk.Plane{evil}, []risk.Plane{evil}
			row.Context.Attestation = evil
			r.ComputedAt = evil
			r.Planes = []risk.PlaneReport{{Plane: evil, State: evil, Why: []string{evil}, Silent: []string{evil}}}
		}},
	} {
		set.do()
		body, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		d := draw(t, s, map[string]string{"api/risk": string(body)}, id)
		drawn := d.List + d.Details[id]
		if !strings.Contains(drawn, "&lt;img src=x onerror=alert(1)&gt;") {
			t.Fatalf("%s: the string is not drawn at all, so this measures nothing", set.what)
		}
		if strings.Contains(drawn, "<img") {
			t.Errorf("%s: markup from the document reached the page:\n%s", set.what, drawn)
		}
		if set.what != "as served" {
			_, box, _ := strings.Cut(d.Details[id], "Risk level")
			box, _, _ = strings.Cut(box, "</section>")
			if n := strings.Count(box, "&lt;img"); n < 16 {
				t.Errorf("only %d hostile strings were drawn, so a field is not covered:\n%s", n, box)
			}
		}
	}
}
