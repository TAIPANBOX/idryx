package risk

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// The reference model: a level decided a second time, by rules written out here
// on their own, from the words of the registered contract. It shares nothing
// with the package but the input. Its class table is a copy typed by hand, so
// that a detector moved to another class is a difference, and what each journal
// carries is typed from its producer and not from the package.

var refClass = map[string]string{}

func init() {
	for class, names := range map[string]string{
		"behaviour": "runaway_agent data_exfiltration tainted_agent undeclared_llm unrouted_egress shadow_ai unmanaged_egress beaconing behavior_anomaly impossible_travel mfa_fatigue new_device shared_credential claimed_agent_drift",
		"reach":     "excessive_agency over_privileged_nhi privilege_escalation least_privilege",
		"binding":   "attestation_missing bom_incomplete claimed_agent_unknown claimed_agent_unattested orphaned_nhi stale_nhi",
		"supply":    "mcp_drift shadow_mcp agent_shadow_tool skill_unpinned skill_drift",
	} {
		for _, n := range strings.Fields(names) {
			refClass[n] = class
		}
	}
}

// refJournals is what each journal can hold, by its file or else its source: the
// event types of the producers, and "sign_in" for the identity logs. A flow is an
// egress event of the flow log. refNeeds is the type each detector of an event
// plane reads. A detector is answered only if a file that carries its type was
// loaded: that rule is the model's own, and no table of planes stands behind it.
var refJournals = map[string]string{
	"tokenfuse.ndjson":        "breaker_tripped dlp_block taint_block",
	"tokenfuse-openai.ndjson": "breaker_tripped dlp_block taint_block",
	"tokenfuse-mcp.ndjson":    "mcp_drift tool_call",
	"tokenfuse-cloud.ndjson":  "spend_spike sustained_loop budget_exhausted fanout_explosion",
	"scopyx.ndjson":           "web_fetch web_blocked",
	"host-1.json":             "egress",
	"host-2.json":             "egress",
}

var refNeeds = map[string][]string{
	"spend_firewall": {"dlp_block", "taint_block"},
	"egress":         {"egress"},
}

var refInventories = map[string][]string{
	"registry":    {"agents", "passport"},
	"permissions": {"agents", "aws_iam", "gcp_iam", "azure"},
	"mcp":         {"mcp"},
	"skills":      {"skills"},
}

var refEventSources = map[string][]string{
	"spend_firewall": {"tokenfuse"},
	"egress":         {"egress", "scopyx"},
}

// refGap says whether a plane leaves the agent without an answer.
func refGap(in Input, id *model.Identity, plane string) bool {
	const hour = time.Hour
	files, held, described := 0, "", false
	for _, l := range in.Loads {
		inventory := slices.Contains(refInventories[plane], l.Source)
		if !inventory && !slices.Contains(refEventSources[plane], l.Source) {
			continue
		}
		files++
		if l.Age > 48*hour || l.Age < 0 || l.Refused > 0 {
			return true
		}
		if inventory {
			if l.Records == 0 {
				return true
			}
			described = described || slices.Contains(l.Identities, id.ID)
			continue
		}
		if l.Records == 0 || in.At.Sub(l.Newest) > 48*hour {
			if !slices.Contains(in.Quiet, l.File) {
				return true
			}
			continue
		}
		held += " " + refJournals[l.File]
	}
	if files == 0 {
		return true
	}
	for _, kind := range refNeeds[plane] {
		if !slices.Contains(strings.Fields(held), kind) {
			return true
		}
	}
	for _, a := range in.Alerts {
		if a.Gap && a.IdentityID == id.ID && plane == "egress" {
			return true
		}
	}
	switch plane {
	case "registry", "permissions":
		return !described
	case "mcp":
		return false
	case "skills": // whose every scan is of the last thirty days
		for _, s := range id.Skills {
			if s.ScannedAt.Before(in.At.Add(-30*24*hour)) || s.ScannedAt.After(in.At.Add(hour)) || !s.Complete || !s.RunComplete {
				return true
			}
		}
		return !described || len(id.Skills) == 0
	}
	return !slices.ContainsFunc(id.Events, func(e model.Event) bool {
		if e.Time.Before(in.At.Add(-30*24*hour)) || e.Time.After(in.At.Add(hour)) {
			return false
		}
		return plane == "spend_firewall" && e.Source == "tokenfuse" || plane == "egress" && e.Source == "" && e.Type == "egress"
	})
}

func refLevel(in Input, id *model.Identity) (level string, atLeast bool, compound bool) {
	worst := model.SeverityNone
	behaviour, other, claimed := false, false, false
	for _, a := range in.Alerts {
		if a.IdentityID == "claimed:"+id.ID && a.Severity >= model.SeverityMedium && (a.Until.IsZero() || !a.Until.Before(in.At)) {
			claimed = true
		}
		if a.IdentityID != id.ID || (!a.Until.IsZero() && a.Until.Before(in.At)) {
			continue
		}
		worst = max(worst, a.Severity)
		if a.Severity == model.SeverityHigh {
			if refClass[a.Detector] == "behaviour" {
				behaviour = true
			} else {
				other = true
			}
		}
	}

	gap := false
	for _, plane := range []string{"registry", "permissions", "spend_firewall", "egress", "mcp", "skills"} {
		gap = gap || !slices.Contains(in.DeclaredOut, Plane(plane)) && refGap(in, id, plane)
	}

	switch {
	case worst == model.SeverityCritical:
		level = "critical"
	case worst == model.SeverityHigh && behaviour && other:
		level, compound = "critical", true
	case worst == model.SeverityHigh:
		level = "high"
	case worst == model.SeverityMedium:
		level = "elevated"
	case gap || claimed:
		return "unknown", false, false
	default:
		return "baseline", false, false
	}
	return level, gap, compound
}

// scenario draws one agent, its findings and what was read. Most draws read
// everything, so that baseline is reached as often as it has to be.
func scenario(r *rand.Rand) (Input, *model.Identity) {
	chance := func(percent int) bool { return r.Intn(100) < percent }
	id := &model.Identity{ID: who, Type: model.IdentityAgent}
	in := Input{At: t0, Identities: []*model.Identity{id}}
	calm := chance(50)
	rarely := func(percent int) bool {
		if calm {
			percent /= 8
		}
		return chance(percent)
	}

	for _, plane := range []string{"registry", "permissions", "spend_firewall", "egress", "mcp", "skills"} {
		if chance(3) {
			in.DeclaredOut = append(in.DeclaredOut, Plane(plane))
		}
	}
	for _, f := range []struct {
		source  string
		files   []string
		percent int // of the draws that load it
	}{
		{"agents", []string{"a.json", "b.json"}, 90}, {"mcp", []string{"m.json", "n.json"}, 90}, {"skills", []string{"s.json", "t.json"}, 90},
		{"passport", []string{"p"}, 15}, {"aws_iam", []string{"i.json"}, 15}, {"gcp_iam", []string{"g.json"}, 10}, {"azure", []string{"z.json"}, 10},
		{"tokenfuse", []string{"tokenfuse.ndjson", "tokenfuse-openai.ndjson"}, 90}, {"tokenfuse", []string{"tokenfuse-mcp.ndjson", "tokenfuse-cloud.ndjson"}, 25},
		{"egress", []string{"host-1.json", "host-2.json"}, 90}, {"scopyx", []string{"scopyx.ndjson"}, 25},
	} {
		if needed := f.percent == 90; needed && rarely(12) || !needed && !chance(f.percent) {
			continue
		}
		first := r.Intn(len(f.files))
		for _, file := range f.files[first : first+1+r.Intn(len(f.files)-first)] {
			l := Load{Source: f.source, File: file, Records: 1 + r.Intn(3)}
			if refJournals[file] != "" {
				l.Newest = t0.Add(-time.Duration(r.Intn(49)) * time.Hour)
			}
			switch {
			case rarely(8):
				l.Records, l.Newest = 0, time.Time{}
			case rarely(8):
				l.Age = time.Duration(49+r.Intn(50)) * time.Hour
			case rarely(6):
				l.Refused = 1
			case rarely(4):
				l.Age = -time.Hour
			case refJournals[file] != "" && rarely(10):
				l.Newest = t0.Add(-time.Duration(49+r.Intn(500)) * time.Hour)
			case chance(20):
				l.Age = 48 * time.Hour
			}
			if refJournals[file] == "" && l.Records > 0 {
				l.Identities = []string{"agent://acme.example/other"}
				if !rarely(15) {
					l.Identities = append(l.Identities, id.ID)
				}
			} else if refJournals[file] != "" && chance(15) {
				in.Quiet = append(in.Quiet, file)
			}
			in.Loads = append(in.Loads, l)
		}
	}
	for range 2 {
		if !rarely(8) {
			age := time.Duration(r.Intn(29*24)) * time.Hour
			if rarely(10) {
				age = []time.Duration{31 * 24 * time.Hour, -48 * time.Hour}[r.Intn(2)]
			}
			id.Skills = append(id.Skills, model.Skill{ID: "s", State: model.SkillPinned, Complete: !rarely(12), RunComplete: !rarely(12), ScannedAt: t0.Add(-age)})
		}
	}
	event := func(source string, kind model.EventType) {
		if rarely(20) {
			return
		}
		age := time.Duration(r.Intn(20*24)) * time.Hour
		if rarely(20) {
			age = []time.Duration{31 * 24 * time.Hour, -48 * time.Hour}[r.Intn(2)]
		}
		if rarely(8) {
			source = "wardryx"
		}
		id.Events = append(id.Events, model.Event{IdentityID: id.ID, Time: t0.Add(-age), Type: kind, Source: source})
	}
	event("tokenfuse", model.EventTaintBlock)
	if chance(30) {
		event("scopyx", model.EventWebFetch)
	}
	event("", model.EventEgress)

	names := make([]string, 0, len(refClass))
	for n := range refClass {
		names = append(names, n)
	}
	slices.Sort(names)
	count := 0
	if !chance(45) {
		count = 1 + r.Intn(3)
	}
	sevs := []model.Severity{model.SeverityInfo, model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityHigh, model.SeverityHigh, model.SeverityCritical}
	for range count {
		a := model.Alert{Detector: names[r.Intn(len(names))], IdentityID: id.ID, Severity: sevs[r.Intn(len(sevs))]}
		if chance(20) {
			a.Until = t0.Add(time.Duration(r.Intn(5)-1) * time.Hour)
		}
		if chance(20) {
			a.IdentityID = "claimed:" + id.ID
		}
		in.Alerts = append(in.Alerts, a)
	}
	if chance(5) {
		in.Alerts = append(in.Alerts, model.Alert{Detector: "unrouted_egress", IdentityID: id.ID, Severity: model.SeverityInfo, Gap: true})
	}
	return in, id
}

func TestTheLevelAgreesWithTheReferenceModel(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	outcomes := map[string]int{}
	differences := 0
	for n := range 40000 {
		in, id := scenario(r)
		want, atLeast, compound := refLevel(in, id)
		row := Assess(in).Agents[0]
		if string(row.Level) != want || row.AtLeast != atLeast || (len(row.Compound) > 0) != compound {
			differences++
			t.Errorf("scenario %d: got %s at_least=%v compound=%v, the model says %s %v %v\nloads %+v\nalerts %+v\nevents %+v\nout %v",
				n, row.Level, row.AtLeast, row.Compound, want, atLeast, compound, in.Loads, in.Alerts, id.Events, in.DeclaredOut)
			if differences > 4 {
				t.FailNow()
			}
		}
		if row.Level == Unknown && len(row.NotRead)+len(row.NotObserved)+len(row.Reasons) == 0 || row.Level != Unknown && row.Level != Baseline && len(row.Reasons) == 0 {
			t.Fatalf("scenario %d: a level with nothing to explain it: %+v", n, row)
		}
		outcomes[want]++
		if want == "unknown" && len(row.NotRead)+len(row.NotObserved) == 0 {
			outcomes["unknown for a claim alone"]++
		}
		if atLeast {
			outcomes["at_least "+want]++
		}
		if compound {
			outcomes["compound"]++
		}
	}
	for outcome, least := range map[string]int{
		"critical": 2000, "high": 2000, "elevated": 1000, "unknown": 2000, "baseline": 1500, "unknown for a claim alone": 150,
		"at_least critical": 800, "at_least high": 800, "at_least elevated": 400, "compound": 300,
	} {
		if outcomes[outcome] < least {
			t.Errorf("%q came out %d times, want at least %d: the model measured too little of it", outcome, outcomes[outcome], least)
		}
	}
	t.Log(outcomes)
}
