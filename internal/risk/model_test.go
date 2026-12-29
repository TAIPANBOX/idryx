package risk

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// The reference model: a level decided a second time, by rules written out here
// on their own, from the words of the registered contract. It shares nothing
// with the package but the input. Its class and source tables are copies typed
// by hand, so that a detector moved to another class is a difference.

var refClass = map[string]string{}

func init() {
	for class, names := range map[string]string{
		"behaviour": "runaway_agent data_exfiltration tainted_agent undeclared_llm unrouted_egress shadow_ai unmanaged_egress beaconing behavior_anomaly impossible_travel mfa_fatigue new_device shared_credential claimed_agent_drift",
		"reach":     "excessive_agency over_privileged_nhi privilege_escalation least_privilege",
		"binding":   "attestation_missing bom_incomplete claimed_agent_unknown claimed_agent_unattested orphaned_nhi stale_nhi",
		"supply":    "mcp_drift shadow_mcp agent_shadow_tool",
	} {
		for _, n := range strings.Fields(names) {
			refClass[n] = class
		}
	}
}

var refSources = map[string][]string{
	"registry":       {"agents", "passport"},
	"permissions":    {"agents", "aws_iam", "gcp_iam", "azure"},
	"spend_firewall": {"tokenfuse"},
	"egress":         {"egress", "scopyx"},
	"mcp":            {"mcp"},
}

func refLevel(in Input, id *model.Identity) (level string, atLeast bool, compound bool) {
	worst := model.SeverityNone
	behaviour, other := false, false
	for _, a := range in.Alerts {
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

	out := map[string]bool{}
	for _, p := range in.DeclaredOut {
		out[string(p)] = true
	}
	gap := false
	for plane, sources := range refSources {
		if out[plane] {
			continue
		}
		loaded, bad := 0, false
		described := false
		for _, s := range sources {
			var fresh, records, refused, rows int
			for _, l := range in.Loads {
				if l.Source != s {
					continue
				}
				rows++
				if l.Age <= 48*time.Hour {
					fresh++
					records += l.Records
					refused += l.Refused
					described = described || slices.Contains(l.Identities, id.ID)
				}
			}
			if rows == 0 {
				continue
			}
			loaded++
			bad = bad || fresh == 0 || records == 0 || refused > 0
		}
		if loaded == 0 || bad {
			gap = true
			continue
		}
		observed := false
		switch plane {
		case "registry", "permissions":
			observed = described
		case "mcp":
			observed = true
		default:
			for _, e := range id.Events {
				ofPlane := plane == "spend_firewall" && e.Source == "tokenfuse" ||
					plane == "egress" && (e.Source == "scopyx" || e.Source == "" && e.Type == model.EventEgress)
				age := in.At.Sub(e.Time)
				observed = observed || ofPlane && age <= 30*24*time.Hour && age >= -time.Hour
			}
		}
		gap = gap || !observed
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
	case gap:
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

	for _, plane := range []string{"registry", "permissions", "spend_firewall", "egress", "mcp"} {
		if chance(3) {
			in.DeclaredOut = append(in.DeclaredOut, Plane(plane))
		}
	}
	for _, s := range []string{"agents", "passport", "aws_iam", "gcp_iam", "azure", "tokenfuse", "egress", "scopyx", "mcp"} {
		needed := s == "agents" || s == "tokenfuse" || s == "egress" || s == "mcp"
		if needed && rarely(12) || !needed && !chance(15) {
			continue
		}
		for n := 0; n <= r.Intn(2); n++ {
			l := Load{Source: s, File: fmt.Sprintf("%s-%d", s, n), Records: 1 + r.Intn(3)}
			switch {
			case rarely(8):
				l.Records = 0
			case rarely(8):
				l.Age = time.Duration(49+r.Intn(50)) * time.Hour
			case rarely(6):
				l.Refused = 1
			case chance(20):
				l.Age = 48 * time.Hour
			}
			if s != "tokenfuse" && s != "egress" && s != "scopyx" && l.Records > 0 {
				l.Identities = []string{"agent://acme.example/other"}
				if !rarely(15) {
					l.Identities = append(l.Identities, id.ID)
				}
			}
			in.Loads = append(in.Loads, l)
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
	} else {
		event("", model.EventEgress)
	}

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
		in.Alerts = append(in.Alerts, a)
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
		if row.Level == Unknown && len(row.NotRead)+len(row.NotObserved) == 0 || row.Level != Unknown && row.Level != Baseline && len(row.Reasons) == 0 {
			t.Fatalf("scenario %d: a level with nothing to explain it: %+v", n, row)
		}
		outcomes[want]++
		if atLeast {
			outcomes["at_least "+want]++
		}
		if compound {
			outcomes["compound"]++
		}
	}
	for outcome, least := range map[string]int{
		"critical": 2000, "high": 2000, "elevated": 1000, "unknown": 2000, "baseline": 1500,
		"at_least critical": 800, "at_least high": 800, "at_least elevated": 400, "compound": 300,
	} {
		if outcomes[outcome] < least {
			t.Errorf("%q came out %d times, want at least %d: the model measured too little of it", outcome, outcomes[outcome], least)
		}
	}
	t.Log(outcomes)
}
