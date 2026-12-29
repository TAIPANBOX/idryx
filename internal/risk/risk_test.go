package risk

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

var t0 = time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

const who = "agent://acme.example/a"

// seen is an agent every plane saw, and the loads that saw it.
func seen(id string) (*model.Identity, []Load) {
	i := &model.Identity{ID: id, Type: model.IdentityAgent, Source: "agents", Events: []model.Event{
		{IdentityID: id, Time: t0.Add(-time.Hour), Type: model.EventTaintBlock, Source: "tokenfuse"},
		{IdentityID: id, Time: t0.Add(-time.Hour), Type: model.EventEgress},
	}}
	return i, []Load{
		{Source: "agents", File: "agents.json", Records: 1, Identities: []string{id}},
		{Source: "tokenfuse", File: "tokenfuse.ndjson", Records: 1},
		{Source: "egress", File: "egress.json", Records: 1},
		{Source: "mcp", File: "mcp.json", Records: 1, Identities: []string{"mcp:x@y"}},
	}
}

func alert(detector string, sev model.Severity) model.Alert {
	return model.Alert{Detector: detector, IdentityID: who, Severity: sev, Time: t0, Summary: "summary of " + detector + " naming user://ann"}
}

func assess(t *testing.T, ids []*model.Identity, loads []Load, alerts ...model.Alert) Row {
	t.Helper()
	r := Assess(Input{Identities: ids, Loads: loads, Alerts: alerts, At: t0})
	for _, row := range r.Agents {
		if row.Agent == who {
			return row
		}
	}
	t.Fatalf("no row for %s: %+v", who, r.Agents)
	return Row{}
}

func reasons(rs []Reason) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Detector+":"+r.Severity)
	}
	return out
}

func TestAnAgentSeenByEveryPlaneWithNoFindingIsBaseline(t *testing.T) {
	i, loads := seen(who)
	row := assess(t, []*model.Identity{i}, loads)
	if row.Level != Baseline || row.AtLeast || len(row.Reasons) != 0 {
		t.Errorf("row = %+v, want baseline with nothing behind it", row)
	}
}

func TestAnAgentNoPlaneObservedIsUnknownNeverBaseline(t *testing.T) {
	i := &model.Identity{ID: who, Type: model.IdentityAgent}
	row := assess(t, []*model.Identity{i}, nil)
	if row.Level != Unknown {
		t.Fatalf("level = %q, want unknown: nothing at all was read", row.Level)
	}
	want := []Plane{Registry, Permissions, SpendFirewall, Egress, MCP}
	if !slices.Equal(row.NotRead, want) {
		t.Errorf("not_read = %v, want %v", row.NotRead, want)
	}
}

// Each way a plane can be less than read. None of them may leave baseline.
func TestAPlaneLessThanReadIsUnknownNeverBaseline(t *testing.T) {
	cases := map[string]struct {
		change  func(*model.Identity, []Load) []Load
		notRead []Plane
		unseen  []Plane
	}{
		"the agent inventory gave no record": {func(_ *model.Identity, l []Load) []Load {
			l[0].Records, l[0].Identities = 0, nil
			return l
		}, []Plane{Registry, Permissions}, nil},
		"the mcp inventory gave no record": {func(_ *model.Identity, l []Load) []Load {
			l[3].Records, l[3].Identities = 0, nil
			return l
		}, []Plane{MCP}, nil},
		"an inventory lists other agents only": {func(_ *model.Identity, l []Load) []Load {
			l[0].Identities = []string{"agent://acme.example/other"}
			return l
		}, nil, []Plane{Registry, Permissions}},
		"the journal is stale": {func(_ *model.Identity, l []Load) []Load {
			l[1].Age = StaleAfter + time.Second
			return l
		}, []Plane{SpendFirewall}, nil},
		"the inventory is stale": {func(_ *model.Identity, l []Load) []Load {
			l[0].Age = StaleAfter + time.Second
			return l
		}, []Plane{Registry, Permissions}, nil},
		"one load refused records": {func(_ *model.Identity, l []Load) []Load {
			l[1].Refused = 1
			return l
		}, []Plane{SpendFirewall}, nil},
		"a second source of a plane is stale": {func(_ *model.Identity, l []Load) []Load {
			return append(l, Load{Source: "aws_iam", File: "iam.json", Age: 72 * time.Hour, Records: 3, Identities: []string{"arn:x"}})
		}, []Plane{Permissions}, nil},
		"a second source of a plane gave no record": {func(_ *model.Identity, l []Load) []Load {
			return append(l, Load{Source: "scopyx", File: "scopyx.ndjson"})
		}, []Plane{Egress}, nil},
		"the journal holds nothing of this agent": {func(i *model.Identity, l []Load) []Load {
			i.Events = i.Events[1:]
			return l
		}, nil, []Plane{SpendFirewall}},
		"its spend events are older than thirty days": {func(i *model.Identity, l []Load) []Load {
			i.Events[0].Time = t0.Add(-SeenWithin - time.Second)
			return l
		}, nil, []Plane{SpendFirewall}},
		"its spend events are dated in the future": {func(i *model.Identity, l []Load) []Load {
			i.Events[0].Time = t0.Add(48 * time.Hour)
			return l
		}, nil, []Plane{SpendFirewall}},
		"another producer's events in its name": {func(i *model.Identity, l []Load) []Load {
			i.Events[0].Source = "wardryx"
			return l
		}, nil, []Plane{SpendFirewall}},
		"a bus line typed egress is not the sensor's": {func(i *model.Identity, l []Load) []Load {
			i.Events[1].Source = "wardryx"
			return l
		}, nil, []Plane{Egress}},
	}
	for name, c := range cases {
		i, loads := seen(who)
		loads = c.change(i, loads)
		row := assess(t, []*model.Identity{i}, loads)
		if row.Level != Unknown || !slices.Equal(row.NotRead, c.notRead) || !slices.Equal(row.NotObserved, c.unseen) {
			t.Errorf("%s: level %q, not_read %v, not_observed %v; want unknown, %v, %v",
				name, row.Level, row.NotRead, row.NotObserved, c.notRead, c.unseen)
		}
	}
}

func TestSeveralFilesOfOneSourceAreOneRead(t *testing.T) {
	i, loads := seen(who)
	// A quiet file beside a busy one, and a file nobody loaded for a week
	// beside a fresh one, take nothing from the source.
	loads = append(loads,
		Load{Source: "tokenfuse", File: "tokenfuse-cloud.ndjson"},
		Load{Source: "tokenfuse", File: "old.ndjson", Age: 240 * time.Hour, Records: 2})
	if row := assess(t, []*model.Identity{i}, loads); row.Level != Baseline {
		t.Errorf("row = %+v, want baseline", row)
	}
}

func TestTheLevelIsTheHighestFinding(t *testing.T) {
	for _, c := range []struct {
		sev  []model.Severity
		want Level
	}{
		{[]model.Severity{model.SeverityInfo, model.SeverityLow}, Baseline},
		{[]model.Severity{model.SeverityLow, model.SeverityMedium}, Elevated},
		{[]model.Severity{model.SeverityMedium, model.SeverityHigh}, High},
		{[]model.Severity{model.SeverityHigh, model.SeverityCritical, model.SeverityMedium}, Critical},
	} {
		i, loads := seen(who)
		var alerts []model.Alert
		for _, s := range c.sev {
			alerts = append(alerts, alert("over_privileged_nhi", s))
		}
		if row := assess(t, []*model.Identity{i}, loads, alerts...); row.Level != c.want {
			t.Errorf("%v: level = %q, want %q", c.sev, row.Level, c.want)
		}
	}
}

func TestBehaviourPlusAnotherClassAtHighIsCriticalAndPostureAloneIsNot(t *testing.T) {
	high := model.SeverityHigh
	for _, c := range []struct {
		name     string
		alerts   []model.Alert
		want     Level
		compound []string
	}{
		{"behaviour and reach", []model.Alert{alert("tainted_agent", high), alert("excessive_agency", high)}, Critical, []string{"tainted_agent", "excessive_agency"}},
		{"behaviour and binding", []model.Alert{alert("attestation_missing", high), alert("shadow_ai", high)}, Critical, []string{"shadow_ai", "attestation_missing"}},
		{"behaviour and supply", []model.Alert{alert("mcp_drift", high), alert("tainted_agent", high), alert("agent_shadow_tool", high)}, Critical, []string{"tainted_agent", "agent_shadow_tool", "mcp_drift"}},
		{"behaviour alone", []model.Alert{alert("tainted_agent", high), alert("shadow_ai", high)}, High, nil},
		{"posture alone", []model.Alert{alert("excessive_agency", high), alert("attestation_missing", high), alert("shadow_mcp", high)}, High, nil},
		{"behaviour below high", []model.Alert{alert("tainted_agent", model.SeverityMedium), alert("excessive_agency", high)}, High, nil},
		{"posture below high", []model.Alert{alert("tainted_agent", high), alert("excessive_agency", model.SeverityMedium)}, High, nil},
		{"a critical finding needs no rule", []model.Alert{alert("tainted_agent", model.SeverityCritical), alert("excessive_agency", high)}, Critical, nil},
	} {
		i, loads := seen(who)
		row := assess(t, []*model.Identity{i}, loads, c.alerts...)
		if row.Level != c.want || !slices.Equal(row.Compound, c.compound) {
			t.Errorf("%s: level %q compound %v, want %q %v", c.name, row.Level, row.Compound, c.want, c.compound)
		}
	}
}

func TestAReasonEndsWhenItsWindowDoes(t *testing.T) {
	i, loads := seen(who)
	a := alert("tainted_agent", model.SeverityHigh)
	a.Until = t0.Add(time.Hour)
	row := assess(t, []*model.Identity{i}, loads, a)
	if row.Level != High || len(row.Reasons) != 1 || row.Reasons[0].Until != "2026-06-15T13:00:00Z" {
		t.Fatalf("row = %+v, want high until 13:00", row)
	}
	a.Until = t0.Add(-time.Second)
	if row := assess(t, []*model.Identity{i}, loads, a); row.Level != Baseline || len(row.Reasons) != 0 {
		t.Errorf("row = %+v, want baseline: the window has ended", row)
	}
	// A posture finding lasts as long as the record, and outlasts a window of the
	// same detector at the same severity.
	b := alert("tainted_agent", model.SeverityHigh)
	a.Until = t0.Add(time.Hour)
	if row := assess(t, []*model.Identity{i}, loads, a, b); row.Reasons[0].Until != "record" || row.Reasons[0].Findings != 2 {
		t.Errorf("reasons = %+v, want one until record of two findings", row.Reasons)
	}
}

func TestAGapMakesAHigherLevelALowerBound(t *testing.T) {
	i, loads := seen(who)
	loads = loads[:3] // no mcp inventory
	row := assess(t, []*model.Identity{i}, loads, alert("tainted_agent", model.SeverityHigh))
	if row.Level != High || !row.AtLeast || !slices.Equal(row.NotRead, []Plane{MCP}) {
		t.Errorf("row = %+v, want high, at least, mcp not read", row)
	}
	i, loads = seen(who)
	if row := assess(t, []*model.Identity{i}, loads, alert("tainted_agent", model.SeverityHigh)); row.AtLeast {
		t.Errorf("row = %+v, want no lower bound on a full read", row)
	}
	// Seen by no journal: the gap is the agent's own.
	i, loads = seen(who)
	i.Events = nil
	if row := assess(t, []*model.Identity{i}, loads, alert("excessive_agency", model.SeverityMedium)); row.Level != Elevated || !row.AtLeast {
		t.Errorf("row = %+v, want elevated, at least", row)
	}
}

func TestADeclaredOutPlaneIsPrintedAndDoesNotMakeUnknown(t *testing.T) {
	out, err := ParsePlanes("registry, permissions,spend_firewall")
	if err != nil || !slices.Equal(out, []Plane{Egress, MCP}) {
		t.Fatalf("ParsePlanes = %v, %v", out, err)
	}
	i, loads := seen(who)
	i.Events = i.Events[:1]
	loads = loads[:2]
	in := Input{Identities: []*model.Identity{i}, Loads: loads, At: t0, DeclaredOut: out}
	r := Assess(in)
	row := r.Agents[0]
	if row.Level != Baseline || !slices.Equal(row.DeclaredOut, out) || !slices.Equal(r.DeclaredOut, out) || len(row.NotRead)+len(row.NotObserved) != 0 {
		t.Errorf("row = %+v, want baseline with egress and mcp declared out", row)
	}
	var b bytes.Buffer
	Human(&b, r)
	if !strings.Contains(b.String(), "egress          declared_out") {
		t.Errorf("the declared out plane is not printed:\n%s", b.String())
	}
	in.DeclaredOut = nil
	if row := Assess(in).Agents[0]; row.Level != Unknown {
		t.Errorf("level = %q without the flag, want unknown", row.Level)
	}
	for _, bad := range []string{"egres", "sign_in", ",", "registry,,mcp "} {
		if _, err := ParsePlanes(bad); (err == nil) != (bad == "registry,,mcp ") {
			t.Errorf("ParsePlanes(%q) error = %v", bad, err)
		}
	}
	if out, err := ParsePlanes(""); err != nil || out != nil {
		t.Errorf(`ParsePlanes("") = %v, %v, want every plane counted`, out, err)
	}
}

func TestAClaimedSubjectHasNoLevelAndMovesNone(t *testing.T) {
	i, loads := seen(who)
	claim := &model.Identity{ID: "claimed:" + who, Type: model.IdentityAgent}
	a := alert("claimed_agent_drift", model.SeverityHigh)
	a.IdentityID = claim.ID
	r := Assess(Input{Identities: []*model.Identity{i, claim}, Loads: loads, Alerts: []model.Alert{a}, At: t0})
	if len(r.Agents) != 1 || r.Agents[0].Level != Baseline {
		t.Fatalf("agents = %+v, want the established one alone, at baseline", r.Agents)
	}
	if got := reasons(r.Agents[0].Claimed); !slices.Equal(got, []string{"claimed_agent_drift:high"}) {
		t.Errorf("claimed = %v, want the finding about the claim shown", got)
	}
}

// Reasons are detector names and severities, in one order: the worst first, then
// the name. No summary, and no person.
func TestReasonsAreExactAndOrdered(t *testing.T) {
	i, loads := seen(who)
	row := assess(t, []*model.Identity{i}, loads,
		alert("shadow_ai", model.SeverityMedium), alert("tainted_agent", model.SeverityHigh),
		alert("bom_incomplete", model.SeverityMedium), alert("excessive_agency", model.SeverityHigh),
		alert("beaconing", model.SeverityLow), alert("shadow_ai", model.SeverityMedium))
	want := []string{"excessive_agency:high", "tainted_agent:high", "bom_incomplete:medium", "shadow_ai:medium"}
	if got := reasons(row.Reasons); !slices.Equal(got, want) {
		t.Errorf("reasons = %v, want %v", got, want)
	}
	if got := reasons(row.Notes); !slices.Equal(got, []string{"beaconing:low"}) {
		t.Errorf("notes = %v", got)
	}
	out, err := json.Marshal(row)
	if err != nil || strings.Contains(string(out), "ann") {
		t.Errorf("a summary is in the row: %s %v", out, err)
	}
}

func TestTheRowsAreOrderedByLevelThenName(t *testing.T) {
	var ids []*model.Identity
	var loads []Load
	var alerts []model.Alert
	for _, c := range []struct {
		id  string
		sev model.Severity
	}{{"b", model.SeverityNone}, {"d", model.SeverityHigh}, {"c", model.SeverityCritical}, {"a", model.SeverityMedium}, {"e", model.SeverityHigh}, {"f", model.SeverityNone}} {
		i, l := seen(c.id)
		if c.id == "f" {
			i.Events = nil
		}
		ids, loads = append(ids, i), append(loads, l...)
		if c.sev != model.SeverityNone {
			alerts = append(alerts, model.Alert{Detector: "tainted_agent", IdentityID: c.id, Severity: c.sev})
		}
	}
	for i := range loads {
		loads[i].File += loads[i].Source + string(rune('a'+i)) // each a file of its own
	}
	var got []string
	for _, r := range Assess(Input{Identities: ids, Loads: loads, Alerts: alerts, At: t0}).Agents {
		got = append(got, r.Agent+" "+string(r.Level))
	}
	want := []string{"c critical", "d high", "e high", "a elevated", "f unknown", "b baseline"}
	if !slices.Equal(got, want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
}

// A level above baseline with nothing to explain it cannot be written.
func TestALevelNeverStandsWithoutItsReason(t *testing.T) {
	i, loads := seen(who)
	r := Assess(Input{Identities: []*model.Identity{i}, Loads: loads, Alerts: []model.Alert{alert("tainted_agent", model.SeverityCritical)}, At: t0})
	var b bytes.Buffer
	if err := JSON(&b, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"schema": "idryx.risk/v1"`, `"level": "critical"`, `"detector": "tainted_agent"`, `"compound": []`, `"not_read": []`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%s is not in the document:\n%s", want, b.String())
		}
	}
}

func TestEveryPlaneNamesTheDetectorsThatCouldNotAnswer(t *testing.T) {
	r := Assess(Input{At: t0})
	got := map[Plane][]string{}
	for _, p := range r.Planes {
		if p.State != NotRead {
			t.Errorf("%s = %s with nothing loaded", p.Plane, p.State)
		}
		got[p.Plane] = p.Silent
	}
	if !slices.Equal(got[SpendFirewall], []string{"data_exfiltration", "mcp_drift", "runaway_agent", "tainted_agent"}) {
		t.Errorf("silent without the spend firewall = %v", got[SpendFirewall])
	}
	if !slices.Equal(got[MCP], []string{"agent_shadow_tool", "shadow_mcp"}) {
		t.Errorf("silent without mcp = %v", got[MCP])
	}
}
