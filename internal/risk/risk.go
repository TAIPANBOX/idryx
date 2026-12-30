// Package risk gives each agent one level: a summary of what the detectors
// found about it and of what could be read to find it.
//
// It judges nothing of its own. The floor is the worst severity among the
// agent's findings, one compound rule may raise high to critical, and an agent
// with no reason is baseline only where every needed source plane was read and
// saw it. No data is unknown, never baseline. AGENTS.md invariants 26 and 27.
package risk

import (
	"cmp"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/TAIPANBOX/idryx/internal/ebpfcapture"
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// Schema names the document Assess returns.
const Schema = "idryx.risk/v1"

// Level is one of five.
type Level string

// The levels, the worst first.
const (
	Critical Level = "critical"
	High     Level = "high"
	Elevated Level = "elevated"
	Unknown  Level = "unknown"
	Baseline Level = "baseline"
)

// rank orders the levels: critical > high > elevated > unknown > baseline.
func (l Level) rank() int {
	switch l {
	case Critical:
		return 4
	case High:
		return 3
	case Elevated:
		return 2
	case Unknown:
		return 1
	}
	return 0
}

// Input is what a level is made of, and nothing else is.
type Input struct {
	// Identities is the graph: who the agents are, what saw each, and the
	// context shown beside a level.
	Identities []*model.Identity
	// Alerts are the findings of this run, of every registered detector.
	Alerts []model.Alert
	// Loads are what was read, file by file.
	Loads []Load
	// DeclaredOut are the planes the operator said it does not run.
	DeclaredOut []Plane
	// Quiet are the file names of the journals the operator said may be quiet.
	Quiet []string
	// At is the moment the levels hold for.
	At time.Time
}

// Reason is one detector at one severity, about one agent.
type Reason struct {
	Detector string `json:"detector"`
	Severity string `json:"severity"`
	Class    Class  `json:"class"`
	// Until is when the finding ends if nothing new is seen, or "record" for one
	// that lasts as long as what the graph holds.
	Until    string `json:"until"`
	Findings int    `json:"findings"`
}

// Context is shown beside a level and decides nothing.
type Context struct {
	BlastRadius     int    `json:"blast_radius"`
	DelegationDepth int    `json:"delegation_depth"`
	Attestation     string `json:"attestation"`
	Privileged      bool   `json:"privileged"`
}

// Row is the level of one agent and everything that explains it.
type Row struct {
	Agent       string   `json:"agent"`
	Level       Level    `json:"level"`
	Reasons     []Reason `json:"reasons"`
	Compound    []string `json:"compound"`
	AtLeast     bool     `json:"at_least"`
	NotRead     []Plane  `json:"not_read"`
	DeclaredOut []Plane  `json:"declared_out"`
	NotObserved []Plane  `json:"not_observed"`
	// Notes are findings below medium: they move no level.
	Notes []Reason `json:"notes"`
	// Claimed are findings about the claim of this agent's name. A claim is not
	// the agent, so they raise no level. One at medium or above takes baseline
	// away: somebody using the name is not "no rule fired".
	Claimed []Reason `json:"claimed"`
	Context Context  `json:"context"`
}

// Report is the levels of one graph at one moment.
type Report struct {
	Schema      string        `json:"schema"`
	ComputedAt  string        `json:"computed_at"`
	Planes      []PlaneReport `json:"planes"`
	DeclaredOut []Plane       `json:"declared_out"`
	Agents      []Row         `json:"agents"`
	// NoLevel are the other subjects of this run's findings: a claim, a person, a
	// server, a name on no inventory. They have no level, and are not left out.
	NoLevel []Subject `json:"no_level"`
}

// Subject is one that has findings and no level.
type Subject struct {
	Subject  string    `json:"subject"`
	Findings []Finding `json:"findings"`
}

// Finding is one detector at one severity, about a subject with no level.
type Finding struct {
	Detector string `json:"detector"`
	Severity string `json:"severity"`
}

// ClaimedReason stands before the detector of a reason that is about a claim of
// the agent's name: claimed:<detector>:<severity> in the registered contract.
const ClaimedReason = "claimed:"

// Assess gives every established agent of the graph its level. A claimed:
// subject is what a process said of itself: it has findings and no level.
func Assess(in Input) Report {
	read := newEvidence(in)
	r := Report{
		Schema:      Schema,
		ComputedAt:  in.At.UTC().Format(time.RFC3339),
		Planes:      read.planes(in.DeclaredOut),
		DeclaredOut: append([]Plane{}, in.DeclaredOut...),
		Agents:      []Row{},
		NoLevel:     []Subject{},
	}
	found := map[string][]model.Alert{}
	for _, a := range in.Alerts {
		if !a.Until.IsZero() && a.Until.Before(in.At) {
			continue // its window has ended
		}
		found[a.IdentityID] = append(found[a.IdentityID], a)
	}
	delegations := graph.NewDelegations(in.Identities)
	for _, id := range in.Identities {
		if !id.IsAgent() || ebpfcapture.IsClaimed(id.ID) {
			continue
		}
		row := Row{Agent: id.ID, DeclaredOut: r.DeclaredOut, NotRead: []Plane{}, NotObserved: []Plane{}, Compound: []string{}}
		for _, p := range r.Planes {
			switch {
			case p.State == Declared || slices.Contains(unwaited, p.Plane):
			case p.State != Read:
				row.NotRead = append(row.NotRead, p.Plane)
			case !read.observed(p.Plane, id) || unjudged(p.Plane, found[id.ID]):
				row.NotObserved = append(row.NotObserved, p.Plane)
			}
		}
		claimed := ebpfcapture.ClaimedPrefix + id.ID
		level(&row, found[id.ID], found[claimed])
		delete(found, id.ID)
		delete(found, claimed)
		reach := delegations.From(id.ID)
		depth, _ := reach.Depth()
		attestation := id.Attestation
		if attestation == "" {
			attestation = "none"
		}
		row.Context = Context{
			BlastRadius: len(reach.Grants()), DelegationDepth: depth,
			Attestation: attestation, Privileged: id.Privileged || id.HasAdmin(),
		}
		r.Agents = append(r.Agents, row)
	}
	sort.Slice(r.Agents, func(i, j int) bool {
		a, b := r.Agents[i], r.Agents[j]
		if a.Level != b.Level {
			return a.Level.rank() > b.Level.rank()
		}
		return a.Agent < b.Agent
	})
	r.NoLevel = withNoLevel(r.NoLevel, found)
	return r
}

// unjudged reports whether a detector of the plane said it could not judge.
func unjudged(p Plane, alerts []model.Alert) bool {
	return slices.ContainsFunc(alerts, func(a model.Alert) bool {
		return a.Gap && slices.Contains(Detectors[a.Detector].Planes, p)
	})
}

// withNoLevel lists the subjects no row was made for, the worst first and then by
// name.
func withNoLevel(out []Subject, found map[string][]model.Alert) []Subject {
	worst := map[string]model.Severity{}
	for id, alerts := range found {
		s := Subject{Subject: id}
		reasons, notes := split(alerts)
		for _, x := range append(reasons, notes...) {
			s.Findings = append(s.Findings, Finding{x.Detector, x.Severity})
		}
		for _, a := range alerts {
			worst[id] = max(worst[id], a.Severity)
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Subject) int {
		return cmp.Or(cmp.Compare(worst[b.Subject], worst[a.Subject]), cmp.Compare(a.Subject, b.Subject))
	})
	return out
}

// level applies the rule, in its four steps, to the findings about one agent and
// about the claim of its name.
func level(row *Row, alerts, claims []model.Alert) {
	worst := model.SeverityNone
	for _, a := range alerts {
		worst = max(worst, a.Severity)
	}
	row.Reasons, row.Notes = split(alerts)
	about, below := split(claims)
	row.Claimed = append(about, below...)

	// 1. The floor is the worst finding.
	row.Level = Baseline
	switch worst {
	case model.SeverityCritical:
		row.Level = Critical
	case model.SeverityHigh:
		row.Level = High
	case model.SeverityMedium:
		row.Level = Elevated
	}

	// 2. One compound rule, one step: something the agent did and something
	// else, both high.
	if row.Level == High {
		var did, other []string
		for _, reason := range row.Reasons {
			switch {
			case reason.Severity != model.SeverityHigh.String():
			case reason.Class == Unclassified:
			case reason.Class == Behaviour:
				did = append(did, reason.Detector)
			default:
				other = append(other, reason.Detector)
			}
		}
		if len(did) > 0 && len(other) > 0 {
			row.Level = Critical
			row.Compound = append(did, other...)
		}
	}

	// 3. Coverage: with a gap there is no baseline, and a level above it is a
	// lower bound.
	gap := len(row.NotRead)+len(row.NotObserved) > 0
	row.AtLeast = gap && row.Level != Baseline
	// 4. A claim raises nothing, and takes baseline away.
	if row.Level == Baseline && (gap || len(about) > 0) {
		row.Level = Unknown
		for _, reason := range about {
			reason.Detector = ClaimedReason + reason.Detector
			row.Reasons = append(row.Reasons, reason)
		}
	}
}

// split puts findings into reasons (medium and above) and notes, one entry for
// each detector at each severity, the worst first and then by name.
func split(alerts []model.Alert) (reasons, notes []Reason) {
	type key struct {
		severity model.Severity
		detector string
	}
	count := map[key]int{}
	until := map[key]time.Time{}
	lasting := map[key]bool{}
	for _, a := range alerts {
		k := key{a.Severity, a.Detector}
		count[k]++
		if a.Until.IsZero() {
			lasting[k] = true
		} else if a.Until.After(until[k]) {
			until[k] = a.Until
		}
	}
	keys := slices.SortedFunc(maps.Keys(count), func(a, b key) int {
		return cmp.Or(cmp.Compare(b.severity, a.severity), cmp.Compare(a.detector, b.detector))
	})
	reasons, notes = []Reason{}, []Reason{}
	for _, k := range keys {
		class := cmp.Or(Detectors[k.detector].Class, Unclassified)
		reason := Reason{Detector: k.detector, Severity: k.severity.String(), Class: class, Until: "record", Findings: count[k]}
		if !lasting[k] {
			reason.Until = until[k].UTC().Format(time.RFC3339)
		}
		if k.severity >= model.SeverityMedium {
			reasons = append(reasons, reason)
		} else {
			notes = append(notes, reason)
		}
	}
	return reasons, notes
}
