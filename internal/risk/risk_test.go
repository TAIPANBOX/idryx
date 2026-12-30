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
	}, Skills: []model.Skill{{ID: "deploy", State: model.SkillPinned, Complete: true, RunComplete: true, ScannedAt: t0.Add(-time.Hour)}}}
	return i, []Load{
		{Source: "agents", File: "agents.json", Records: 1, Identities: []string{id}},
		{Source: "tokenfuse", File: "/data/tokenfuse.ndjson", Records: 1, Newest: t0.Add(-time.Hour)},
		{Source: "egress", File: "/data/egress.json", Records: 1, Newest: t0.Add(-time.Hour)},
		{Source: "mcp", File: "mcp.json", Records: 1, Identities: []string{"mcp:x@y"}},
		{Source: "skills", File: "skills.json", Records: 1, Identities: []string{id}},
	}
}

// journal is a sound one, with a record an hour old.
func journal(source, file string) Load {
	return Load{Source: source, File: file, Records: 1, Newest: t0.Add(-time.Hour)}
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
	want := []Plane{Registry, Permissions, SpendFirewall, Egress, MCP, Skills}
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
		"a journal of refusals and no flow": {func(i *model.Identity, l []Load) []Load {
			i.Events[1] = model.Event{IdentityID: i.ID, Time: t0.Add(-time.Hour), Type: model.EventWebFetch, Source: "scopyx"}
			l[2] = journal("scopyx", "scopyx.ndjson")
			return l
		}, []Plane{Egress}, nil},
		"a fetch is not a flow": {func(i *model.Identity, l []Load) []Load {
			i.Events[1] = model.Event{IdentityID: i.ID, Time: t0.Add(-time.Hour), Type: model.EventWebFetch, Source: "scopyx"}
			return append(l, journal("scopyx", "scopyx.ndjson"))
		}, nil, []Plane{Egress}},
		"the broker's journal and not the gateway's": {func(_ *model.Identity, l []Load) []Load {
			l[1] = journal("tokenfuse", "tokenfuse-mcp.ndjson")
			return l
		}, []Plane{SpendFirewall}, nil},
		"the control plane's journal and not the gateway's": {func(_ *model.Identity, l []Load) []Load {
			l[1] = journal("tokenfuse", "tokenfuse-cloud.ndjson")
			return l
		}, []Plane{SpendFirewall}, nil},
		"an empty file beside a full one": {func(_ *model.Identity, l []Load) []Load {
			return append(l, Load{Source: "tokenfuse", File: "tokenfuse-openai.ndjson"})
		}, []Plane{SpendFirewall}, nil},
		"an empty inventory beside a full one": {func(_ *model.Identity, l []Load) []Load {
			return append(l, Load{Source: "agents", File: "empty.json"})
		}, []Plane{Registry, Permissions}, nil},
		"an old file beside a fresh one": {func(_ *model.Identity, l []Load) []Load {
			old := journal("tokenfuse", "tokenfuse-openai.ndjson")
			old.Age = StaleAfter + time.Second
			return append(l, old)
		}, []Plane{SpendFirewall}, nil},
		"a load stamped ahead of the clock": {func(_ *model.Identity, l []Load) []Load {
			l[1].Age = -time.Second
			return l
		}, []Plane{SpendFirewall}, nil},
		"the newest record is old": {func(_ *model.Identity, l []Load) []Load {
			l[1].Newest = t0.Add(-StaleAfter - time.Second)
			return l
		}, []Plane{SpendFirewall}, nil},
		"nothing says how old the records are": {func(_ *model.Identity, l []Load) []Load {
			l[2].Newest = time.Time{}
			return l
		}, []Plane{Egress}, nil},
		"its spend events are an hour and a second ahead": {func(i *model.Identity, l []Load) []Load {
			i.Events[0].Time = t0.Add(time.Hour + time.Second)
			return l
		}, nil, []Plane{SpendFirewall}},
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

func TestAJournalDeclaredQuietMayBeEmptyOrOld(t *testing.T) {
	old := journal("tokenfuse", "/data/tokenfuse-mcp.ndjson")
	old.Newest = t0.Add(-100 * time.Hour)
	for name, second := range map[string]Load{"empty": {Source: "tokenfuse", File: "/data/tokenfuse-mcp.ndjson"}, "old": old} {
		i, loads := seen(who)
		loads = append(loads, second)
		in := Input{Identities: []*model.Identity{i}, Loads: loads, At: t0}
		r := Assess(in)
		if r.Agents[0].Level != Unknown || !strings.Contains(strings.Join(r.Planes[2].Why, ";"), "tokenfuse-mcp.ndjson") {
			t.Errorf("%s: %s, why %q; want unknown and the file named", name, r.Agents[0].Level, r.Planes[2].Why)
		}
		var err error
		if in.Quiet, err = ParseQuiet(" tokenfuse-mcp.ndjson ,", loads); err != nil {
			t.Fatal(err)
		}
		if r = Assess(in); r.Agents[0].Level != Baseline {
			t.Errorf("%s: %+v, want baseline: the journal is declared quiet", name, r.Planes[2])
		}
		var b bytes.Buffer
		Human(&b, r)
		if len(r.Planes[2].Streams) != 2 || !r.Planes[2].Streams[0].Quiet || !strings.Contains(b.String(), "tokenfuse-mcp.ndjson (declared quiet, ") {
			t.Errorf("%s: the quiet journal is not named: %+v\n%s", name, r.Planes[2].Streams, b.String())
		}
		// Refused lines are no quiet, and a load of days ago says nothing.
		for what, change := range map[string]func(*Load){"refused": func(l *Load) { l.Refused = 1 }, "stale": func(l *Load) { l.Age = 72 * time.Hour }} {
			in.Loads = slices.Clone(loads)
			change(&in.Loads[len(in.Loads)-1])
			if row := Assess(in).Agents[0]; row.Level != Unknown {
				t.Errorf("%s, %s: %s, want unknown", name, what, row.Level)
			}
		}
	}

	// It excuses one journal beside another, and never the last one.
	i, loads := seen(who)
	loads[1].Records, loads[1].Newest = 0, time.Time{}
	in := Input{Identities: []*model.Identity{i}, Loads: loads, At: t0, Quiet: []string{"tokenfuse.ndjson"}}
	if row := Assess(in).Agents[0]; row.Level != Unknown {
		t.Errorf("the only journal is quiet: %s, want unknown", row.Level)
	}
	// An inventory is not a journal, and a name nothing was read under is a
	// journal that is missing.
	for _, bad := range []string{"agents.json", "tokenfuse-mpc.ndjson", ","} {
		if _, err := ParseQuiet(bad, loads); err == nil {
			t.Errorf("ParseQuiet(%q): want an error", bad)
		}
	}
	if q, err := ParseQuiet("", loads); err != nil || q != nil {
		t.Errorf("ParseQuiet of nothing = %v, %v", q, err)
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
	loads = slices.Delete(loads, 3, 4) // no mcp inventory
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
	if err != nil || !slices.Equal(out, []Plane{Egress, MCP, Skills}) {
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

func about(subject, detector string, sev model.Severity) model.Alert {
	a := alert(detector, sev)
	a.IdentityID = subject
	return a
}

func TestAClaimedSubjectHasNoLevelAndRaisesNone(t *testing.T) {
	claim := &model.Identity{ID: "claimed:" + who, Type: model.IdentityAgent}
	for _, c := range []struct {
		own  []model.Alert
		want Level
	}{
		{[]model.Alert{alert("shadow_ai", model.SeverityMedium)}, Elevated},
		{[]model.Alert{alert("tainted_agent", model.SeverityHigh)}, High},
	} {
		i, loads := seen(who)
		alerts := append(c.own, about(claim.ID, "claimed_agent_unknown", model.SeverityCritical))
		r := Assess(Input{Identities: []*model.Identity{i, claim}, Loads: loads, Alerts: alerts, At: t0})
		if len(r.Agents) != 1 {
			t.Fatalf("agents = %+v, want the established one alone", r.Agents)
		}
		row := r.Agents[0]
		if row.Level != c.want || row.AtLeast || !slices.Equal(reasons(row.Reasons), reasons([]Reason{{Detector: c.own[0].Detector, Severity: c.own[0].Severity.String()}})) {
			t.Errorf("%s at_least=%v %v, want %s on its own finding alone", row.Level, row.AtLeast, reasons(row.Reasons), c.want)
		}
		if got := reasons(row.Claimed); !slices.Equal(got, []string{"claimed_agent_unknown:critical"}) {
			t.Errorf("claimed = %v, want the finding about the claim shown", got)
		}
	}
}

// Somebody using the agent's name in a way a detector reports is not "no rule
// fired": the row is unknown, with the finding about the claim as its reason.
func TestAFindingAboutAClaimTakesBaselineAway(t *testing.T) {
	claimed := "claimed:" + who
	for _, c := range []struct {
		alerts  []model.Alert
		unread  bool
		want    Level
		reasons []string
	}{
		{[]model.Alert{about(claimed, "unrouted_egress", model.SeverityHigh), about(claimed, "shadow_ai", model.SeverityMedium)}, false, Unknown,
			[]string{"claimed:unrouted_egress:high", "claimed:shadow_ai:medium"}},
		{[]model.Alert{about(claimed, "claimed_agent_unattested", model.SeverityMedium)}, true, Unknown, []string{"claimed:claimed_agent_unattested:medium"}},
		{[]model.Alert{about(claimed, "unrouted_egress", model.SeverityInfo), about(claimed, "beaconing", model.SeverityLow)}, false, Baseline, nil},
		{[]model.Alert{about("claimed:agent://acme.example/other", "unrouted_egress", model.SeverityHigh)}, false, Baseline, nil},
	} {
		i, loads := seen(who)
		if c.unread {
			loads = loads[:3]
		}
		row := assess(t, []*model.Identity{i}, loads, c.alerts...)
		if row.Level != c.want || row.AtLeast || !slices.Equal(reasons(row.Reasons), c.reasons) {
			t.Errorf("%v: %s at_least=%v %v, want %s %v", c.alerts, row.Level, row.AtLeast, reasons(row.Reasons), c.want, c.reasons)
		}
	}
}

// A subject with findings and no row is named, with detectors and severities.
func TestASubjectWithFindingsAndNoLevelIsNamed(t *testing.T) {
	i, loads := seen(who)
	r := Assess(Input{Identities: []*model.Identity{i}, Loads: loads, At: t0, Alerts: []model.Alert{
		alert("beaconing", model.SeverityLow),
		about("claimed:"+who, "shadow_ai", model.SeverityMedium),
		about("z\nBASELINE", "shadow_ai", model.SeverityMedium), about("z\nBASELINE", "shadow_ai", model.SeverityMedium),
		about("claimed:agent://acme.example/ghost", "shadow_ai", model.SeverityMedium),
		about("claimed:agent://acme.example/ghost", "claimed_agent_unknown", model.SeverityCritical),
		about("mcp:x@y", "shadow_mcp", model.SeverityInfo),
	}})
	want := []Subject{
		{"claimed:agent://acme.example/ghost", []Finding{{"claimed_agent_unknown", "critical"}, {"shadow_ai", "medium"}}},
		{"z\nBASELINE", []Finding{{"shadow_ai", "medium"}}},
		{"mcp:x@y", []Finding{{"shadow_mcp", "info"}}},
	}
	if !slices.EqualFunc(r.NoLevel, want, func(a, b Subject) bool { return a.Subject == b.Subject && slices.Equal(a.Findings, b.Findings) }) {
		t.Errorf("no_level = %+v, want %+v", r.NoLevel, want)
	}
	var b bytes.Buffer
	Human(&b, r)
	section := "\nsubjects with findings and no level\n" +
		"  claimed:agent://acme.example/ghost  claimed_agent_unknown:critical, shadow_ai:medium\n" +
		"  \"z\\nBASELINE\"  shadow_ai:medium\n  mcp:x@y  shadow_mcp:info\n"
	if !strings.HasSuffix(b.String(), section) {
		t.Errorf("the human output does not end with\n%s\nit is\n%s", section, b.String())
	}
	if r = Assess(Input{Identities: []*model.Identity{i}, Loads: loads, At: t0}); r.NoLevel == nil || len(r.NoLevel) != 0 {
		t.Errorf("no_level = %#v with no finding, want an empty list", r.NoLevel)
	}
}

// A finding that its detector could not judge the agent is a gap in its planes.
func TestAFindingOfAGapIsNotObserved(t *testing.T) {
	gap := alert("unrouted_egress", model.SeverityInfo)
	gap.Gap = true
	i, loads := seen(who)
	in := Input{Identities: []*model.Identity{i}, Loads: loads, Alerts: []model.Alert{gap}, At: t0}
	if row := Assess(in).Agents[0]; row.Level != Unknown || !slices.Equal(row.NotObserved, []Plane{Egress}) || len(row.Notes) != 1 {
		t.Errorf("row = %+v, want unknown, egress not observed, and the note", row)
	}
	in.Alerts = append(in.Alerts, alert("tainted_agent", model.SeverityHigh))
	if row := Assess(in).Agents[0]; row.Level != High || !row.AtLeast {
		t.Errorf("row = %+v, want high, at least", row)
	}
	in.Alerts, in.DeclaredOut = in.Alerts[:1], []Plane{Egress}
	if row := Assess(in).Agents[0]; row.Level != Baseline {
		t.Errorf("row = %+v, want baseline: the plane is declared out", row)
	}
	in.DeclaredOut, in.Loads = nil, append(slices.Clone(loads[:2]), loads[3:]...)
	if row := Assess(in).Agents[0]; !slices.Equal(row.NotRead, []Plane{Egress}) || len(row.NotObserved) != 0 {
		t.Errorf("row = %+v, want egress not read, and said once", row)
	}
}

// A detector the table does not know has no class to count in the compound rule.
func TestADetectorWithNoClassIsUnclassified(t *testing.T) {
	i, loads := seen(who)
	row := assess(t, []*model.Identity{i}, loads, alert("tainted_agent", model.SeverityHigh), alert("brand_new", model.SeverityHigh))
	if row.Level != High || row.Reasons[0].Class != "unclassified" {
		t.Errorf("row = %+v, want high with brand_new unclassified", row)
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

// The lists are typed by hand, so that a detector put on another plane, or a
// plane nothing waits for, is a difference here.
func TestEveryPlaneNamesTheDetectorsThatCouldNotAnswer(t *testing.T) {
	want := map[Plane]string{
		Registry:      "attestation_missing bom_incomplete claimed_agent_drift claimed_agent_unattested claimed_agent_unknown undeclared_llm",
		Permissions:   "excessive_agency least_privilege orphaned_nhi over_privileged_nhi privilege_escalation stale_nhi",
		SpendFirewall: "data_exfiltration mcp_drift runaway_agent tainted_agent",
		Egress:        "beaconing claimed_agent_drift claimed_agent_unattested claimed_agent_unknown shadow_ai undeclared_llm unmanaged_egress unrouted_egress",
		MCP:           "agent_shadow_tool shadow_mcp",
		Skills:        "skill_drift skill_unpinned",
		SignIn:        "behavior_anomaly impossible_travel mfa_fatigue new_device shared_credential",
	}
	order := []Plane{Registry, Permissions, SpendFirewall, Egress, MCP, Skills, SignIn}
	for _, out := range [][]Plane{nil, order[:6]} {
		var got []Plane
		var human bytes.Buffer
		r := Assess(Input{At: t0, DeclaredOut: out})
		Human(&human, r)
		for _, p := range r.Planes {
			got = append(got, p.Plane)
			state := NotRead
			if out != nil {
				state = Declared
			}
			if p.Plane == SignIn {
				state = NotWaited
			}
			if p.State != state {
				t.Errorf("%s = %s with nothing loaded, want %s", p.Plane, p.State, state)
			}
			if silent := strings.Join(p.Silent, " "); silent != want[p.Plane] {
				t.Errorf("silent without %s:\n%s\nwant\n%s", p.Plane, silent, want[p.Plane])
			}
			if line := "could not answer in full: " + strings.Join(p.Silent, ", ") + "\n"; !strings.Contains(human.String(), line) {
				t.Errorf("%s (%s): the human output has no line %q", p.Plane, p.State, line)
			}
		}
		if !slices.Equal(got, order) {
			t.Errorf("planes = %v, want %v", got, order)
		}
	}
}

// Every plane a detector stands on is one a level waits for, or is on this list
// of those it does not, and each has a source that can give it.
func TestEveryPlaneOfADetectorIsWaitedForOrListed(t *testing.T) {
	notWaited := []Plane{"sign_in"}
	if !slices.Equal(unwaited, notWaited) {
		t.Errorf("unwaited = %v, want %v", unwaited, notWaited)
	}
	for name, d := range Detectors {
		for _, p := range d.Planes {
			if !slices.Contains(required, p) && !slices.Contains(notWaited, p) {
				t.Errorf("%s stands on %s, which no level waits for and no list names", name, p)
			}
		}
	}
	for _, p := range slices.Concat(required, unwaited) {
		if len(planeSources[p]) == 0 {
			t.Errorf("%s has no source, so nothing can read it", p)
		}
	}
}

// A plane can be read and a detector still have had nothing to read: its events
// come in a journal of their own.
func TestADetectorWhoseJournalWasNotReadIsNamedOnAReadPlane(t *testing.T) {
	i, loads := seen(who)
	silent := func(l []Load) [2]string {
		r := Assess(Input{Identities: []*model.Identity{i}, Loads: l, At: t0})
		if r.Agents[0].Level != Baseline || r.Planes[2].State != Read || r.Planes[3].State != Read {
			t.Errorf("%s with %+v, want baseline and both planes read", r.Agents[0].Level, r.Planes)
		}
		return [2]string{strings.Join(r.Planes[2].Silent, " "), strings.Join(r.Planes[3].Silent, " ")}
	}
	if got := silent(loads); got != [2]string{"mcp_drift runaway_agent", "unrouted_egress"} {
		t.Errorf("silent = %q on the gateway's journal and the flow log alone", got)
	}
	loads = append(loads, journal("tokenfuse", "/data/tokenfuse-mcp.ndjson"), journal("scopyx", "/data/scopyx.ndjson"))
	if got := silent(loads); got != [2]string{"runaway_agent", ""} {
		t.Errorf("silent = %q with the broker's and scopyx's", got)
	}
	loads = append(loads, journal("tokenfuse", "/data/tokenfuse-cloud.ndjson"))
	if got := silent(loads); got != [2]string{"", ""} {
		t.Errorf("silent = %q with every journal", got)
	}
}

func TestSignInIsReadOnItsOwnAndMovesNoLevel(t *testing.T) {
	i, loads := seen(who)
	loads = append(loads, journal("okta", "okta.json"))
	r := Assess(Input{Identities: []*model.Identity{i}, Loads: loads, At: t0})
	if p := r.Planes[6]; p.State != Read || len(p.Silent) != 0 || r.Agents[0].Level != Baseline {
		t.Errorf("sign_in = %+v, level %s; want read, and baseline", p, r.Agents[0].Level)
	}
	loads[5].Refused = 1
	r = Assess(Input{Identities: []*model.Identity{i}, Loads: loads, At: t0})
	if p := r.Planes[6]; p.State != NotWaited || !slices.Equal(p.Why, []string{"okta.json (okta) refused 1 record(s)"}) || r.Agents[0].Level != Baseline {
		t.Errorf("sign_in = %+v, level %s; want not waited for with its reason, and baseline", p, r.Agents[0].Level)
	}
}

// An hour ahead is a clock that is a little off, and still shows the agent.
func TestAnEventAnHourAheadStillShowsItsAgent(t *testing.T) {
	i, loads := seen(who)
	i.Events[0].Time = t0.Add(time.Hour)
	if row := assess(t, []*model.Identity{i}, loads); row.Level != Baseline {
		t.Errorf("row = %+v, want baseline", row)
	}
}

func TestPlanesAllIsEveryPlane(t *testing.T) {
	if out, err := ParsePlanes(" all "); err != nil || out != nil {
		t.Errorf("ParsePlanes(all) = %v, %v, want every plane counted", out, err)
	}
	if _, err := ParsePlanes("all,mcp"); err == nil {
		t.Error("ParsePlanes(all,mcp): want an error")
	}
}

// The whole of the human output, once.
func TestHumanOutput(t *testing.T) {
	i, loads := seen("agent:bad\x1b[2J\nname")
	i.Attestation = "oidc\nCRITICAL  agent:fake"
	spaced := &model.Identity{ID: "agent:sp  BASELINE  agent:x", Type: model.IdentityAgent}
	empty := &model.Identity{ID: "", Type: model.IdentityAgent}
	loads[0].Age = 72 * time.Hour
	loads[1].Newest = t0.Add(-90 * time.Minute)
	first, second := about(i.ID, "tainted_agent", model.SeverityHigh), about(i.ID, "excessive_agency", model.SeverityHigh)
	first.Until = t0.Add(time.Hour)
	r := Assess(Input{Identities: []*model.Identity{i, spaced, empty}, Loads: loads, DeclaredOut: []Plane{MCP}, At: t0, Alerts: []model.Alert{
		first, second, second, about(i.ID, "beaconing", model.SeverityLow), about("claimed:"+i.ID, "shadow_ai", model.SeverityMedium),
		about("claimed:"+spaced.ID, "shadow_ai", model.SeverityMedium),
	}})
	var b bytes.Buffer
	Human(&b, r)
	want := `idryx risk: 3 agent(s), computed 2026-06-15T12:00:00Z

evidence
  registry        stale (agents.json (agents) was last read over 48 hours ago)
    could not answer in full: attestation_missing, bom_incomplete, claimed_agent_drift, claimed_agent_unattested, claimed_agent_unknown, undeclared_llm
  permissions     stale (agents.json (agents) was last read over 48 hours ago)
    could not answer in full: excessive_agency, least_privilege, orphaned_nhi, over_privileged_nhi, privilege_escalation, stale_nhi
  spend_firewall  read
    from: tokenfuse.ndjson (newest record 1h30m ago)
    could not answer in full: mcp_drift, runaway_agent
  egress          read
    from: egress.json (newest record 1h ago)
    could not answer in full: unrouted_egress
  mcp             declared_out
    could not answer in full: agent_shadow_tool, shadow_mcp
  skills          read
  sign_in         not_waited_for (no source of it was loaded)
    could not answer in full: behavior_anomaly, impossible_travel, mfa_fatigue, new_device, shared_credential

CRITICAL (at least)  "agent:bad\x1b[2J\nname"
  excessive_agency         high     reach     until record  x2
  tainted_agent            high     behaviour until 2026-06-15T13:00:00Z
  compound: tainted_agent + excessive_agency
  note: beaconing                low      behaviour until record
  about a claim of this name: shadow_ai                medium   behaviour until record
  not read: registry, permissions
  declared out: mcp
  context: blast radius 0, delegation depth 0, attestation "oidc\nCRITICAL  agent:fake", privileged false

UNKNOWN  ""
  not read: registry, permissions
  not observed: spend_firewall, egress, skills
  declared out: mcp
  context: blast radius 0, delegation depth 0, attestation none, privileged false

UNKNOWN  "agent:sp  BASELINE  agent:x"
  claimed:shadow_ai        medium   behaviour until record
  not read: registry, permissions
  not observed: spend_firewall, egress, skills
  declared out: mcp
  context: blast radius 0, delegation depth 0, attestation none, privileged false
`
	if b.String() != want {
		t.Errorf("human output:\n%s\nwant:\n%s", b.String(), want)
	}
}

// No report of the skills of an agent is no evidence on them, whatever else was
// read, and so are a report that left something open and one a month old. An
// operator who runs no scan names the other planes, as for any plane.
func TestWithoutASkillsReportThePlaneIsNotReadAndTheAgentIsNotBaseline(t *testing.T) {
	five, err := ParsePlanes("registry,permissions,spend_firewall,egress,mcp")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name        string
		change      func(*model.Identity, *Load) (loaded bool)
		out         []Plane
		level       Level
		notRead     []Plane
		notObserved []Plane
	}{
		{"read", func(*model.Identity, *Load) bool { return true }, nil, Baseline, []Plane{}, []Plane{}},
		{"no report", func(i *model.Identity, _ *Load) bool { i.Skills = nil; return false }, nil, Unknown, []Plane{Skills}, []Plane{}},
		{"no report, and the plane is declared out", func(i *model.Identity, _ *Load) bool { i.Skills = nil; return false }, five, Baseline, []Plane{}, []Plane{}},
		{"a report of others", func(i *model.Identity, l *Load) bool {
			i.Skills = nil
			l.Identities = []string{"agent://acme.example/b"}
			return true
		}, nil, Unknown, []Plane{}, []Plane{Skills}},
		{"skills of an earlier load, and the latest names others", func(_ *model.Identity, l *Load) bool { l.Identities = nil; return true }, nil, Unknown, []Plane{}, []Plane{Skills}},
		{"a scan that did not look at everything", func(i *model.Identity, _ *Load) bool { i.Skills[0].RunComplete = false; return true }, nil, Unknown, []Plane{}, []Plane{Skills}},
		{"a skill not read whole", func(i *model.Identity, _ *Load) bool { i.Skills[0].Complete = false; return true }, nil, Unknown, []Plane{}, []Plane{Skills}},
		{"one report was refused", func(_ *model.Identity, l *Load) bool { l.Refused = 1; return true }, nil, Unknown, []Plane{Skills}, []Plane{}},
		{"a scan of last month", func(i *model.Identity, _ *Load) bool {
			i.Skills = append(i.Skills, model.Skill{ID: "old", State: model.SkillPinned, Complete: true, RunComplete: true, ScannedAt: t0.Add(-SeenWithin - time.Hour)})
			return true
		}, nil, Unknown, []Plane{}, []Plane{Skills}},
	} {
		id, loads := seen(who)
		last := len(loads) - 1
		if !c.change(id, &loads[last]) {
			loads = loads[:last]
		}
		row := Assess(Input{Identities: []*model.Identity{id}, Loads: loads, DeclaredOut: c.out, At: t0}).Agents[0]
		if row.Level != c.level || !slices.Equal(row.NotRead, c.notRead) || !slices.Equal(row.NotObserved, c.notObserved) {
			t.Errorf("%s: %s, not read %v, not observed %v; want %s, %v, %v", c.name, row.Level, row.NotRead, row.NotObserved, c.level, c.notRead, c.notObserved)
		}
	}
}
