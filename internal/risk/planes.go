package risk

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// Plane is one kind of evidence.
type Plane string

// The planes a level needs, in the order they are reported.
const (
	Registry      Plane = "registry"
	Permissions   Plane = "permissions"
	SpendFirewall Plane = "spend_firewall"
	Egress        Plane = "egress"
	MCP           Plane = "mcp"
	// SignIn is the identity logs of people and service accounts. No agent level
	// waits for it: an agent does not sign in at an identity provider.
	SignIn Plane = "sign_in"
)

// The states of a plane.
const (
	Read     = "read"
	NotRead  = "not_read"
	Stale    = "stale"
	Declared = "declared_out"
)

// StaleAfter is the age past which a load no longer vouches for a plane, and
// SeenWithin how recent an event has to be for its agent to be seen.
const (
	StaleAfter = 48 * time.Hour
	SeenWithin = 30 * 24 * time.Hour
)

// Load is what one file of one source gave.
type Load struct {
	Source, File string
	// Age is how long ago it was read.
	Age time.Duration
	// Records is how many records it gave and Refused how many it lost.
	Records, Refused int
	// Identities are those an inventory or a Passport described.
	Identities []string
}

// PlaneReport says what one plane's sources gave this run.
type PlaneReport struct {
	Plane Plane  `json:"plane"`
	State string `json:"state"`
	// Why says what keeps a plane from being read.
	Why []string `json:"why"`
	// Silent are the detectors that could not answer in full.
	Silent []string `json:"silent"`
}

// required are the planes a level waits for, in the order they are reported.
var required = []Plane{Registry, Permissions, SpendFirewall, Egress, MCP}

// planeSources are the sources that can give each plane.
var planeSources = map[Plane][]string{
	Registry:      {"agents", "passport"},
	Permissions:   {"agents", "aws_iam", "gcp_iam", "azure"},
	SpendFirewall: {"tokenfuse"},
	Egress:        {"egress", "scopyx"},
	MCP:           {"mcp"},
}

// ParsePlanes reads the comma-separated planes the operator counts and returns
// the others, which are declared out. An empty string counts every plane.
func ParsePlanes(s string) ([]Plane, error) {
	if s == "" {
		return nil, nil
	}
	counted := map[Plane]bool{}
	for _, name := range strings.Split(s, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		if !slices.Contains(required, Plane(name)) {
			return nil, fmt.Errorf("unknown plane %q: the planes are %s", name, planeList(required))
		}
		counted[Plane(name)] = true
	}
	if len(counted) == 0 {
		return nil, fmt.Errorf("%q names no plane: the planes are %s", s, planeList(required))
	}
	var out []Plane
	for _, p := range required {
		if !counted[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

func planeList(ps []Plane) string {
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = string(p)
	}
	return strings.Join(names, ", ")
}

// sourceState is every file of one source taken together.
type sourceState struct {
	stale            bool
	records, refused int
	described        map[string]bool
}

// bySource puts the files of each source together. Files read within StaleAfter
// speak for the source, and one older than that is ignored beside them; a source
// with no such file is stale.
func bySource(loads []Load) map[string]*sourceState {
	out := map[string]*sourceState{}
	for _, l := range loads {
		s := out[l.Source]
		if s == nil {
			s = &sourceState{stale: true, described: map[string]bool{}}
			out[l.Source] = s
		}
		if l.Age > StaleAfter {
			continue
		}
		s.stale = false
		s.records += l.Records
		s.refused += l.Refused
		for _, id := range l.Identities {
			s.described[id] = true
		}
	}
	return out
}

// planeState is read only where at least one source of the plane was loaded, and
// every one that was is fresh, gave a record and refused none. One source that is
// less than that leaves open what it would have said.
func planeState(p Plane, sources map[string]*sourceState) (string, []string) {
	var why []string
	loaded, stale := 0, false
	for _, name := range planeSources[p] {
		s := sources[name]
		if s == nil {
			continue
		}
		loaded++
		switch {
		case s.stale:
			stale = true
			why = append(why, fmt.Sprintf("%s was last read over %s ago", name, StaleAfter))
		case s.records == 0:
			why = append(why, name+" gave no record")
		}
		if !s.stale && s.refused > 0 {
			why = append(why, fmt.Sprintf("%s refused %d record(s)", name, s.refused))
		}
	}
	switch {
	case loaded == 0:
		return NotRead, []string{"no source of it was loaded"}
	case stale:
		return Stale, why
	case len(why) > 0:
		return NotRead, why
	}
	return Read, nil
}

// planeReports states every plane, with the detectors each gap leaves silent.
func planeReports(sources map[string]*sourceState, out []Plane) []PlaneReport {
	var reports []PlaneReport
	for _, p := range required {
		r := PlaneReport{Plane: p, Why: []string{}, Silent: []string{}}
		var why []string
		r.State, why = planeState(p, sources)
		if slices.Contains(out, p) {
			r.State, why = Declared, nil
		}
		r.Why = append(r.Why, why...)
		if r.State == Read {
			reports = append(reports, r)
			continue
		}
		for name, d := range Detectors {
			if slices.Contains(d.Planes, p) {
				r.Silent = append(r.Silent, name)
			}
		}
		sort.Strings(r.Silent)
		reports = append(reports, r)
	}
	return reports
}

// observed reports whether plane p saw this agent. The registry and permissions
// planes see an agent their inventory describes; the two event planes one with an
// event of theirs inside SeenWithin, and not dated more than an hour ahead. The
// mcp plane lists servers and has no word on any agent.
func observed(p Plane, id *model.Identity, sources map[string]*sourceState, at time.Time) bool {
	switch p {
	case Registry, Permissions:
		return slices.ContainsFunc(planeSources[p], func(name string) bool {
			return sources[name] != nil && sources[name].described[id.ID]
		})
	case MCP:
		return true
	}
	return slices.ContainsFunc(id.Events, func(e model.Event) bool {
		age := at.Sub(e.Time)
		if age > SeenWithin || age < -time.Hour {
			return false
		}
		if p == SpendFirewall {
			return e.Source == "tokenfuse"
		}
		// The egress log's loader and the sensor's stamp no source; a line on
		// the bus that types itself egress carries one, and is not the sensor's.
		return e.Source == "scopyx" || e.Source == "" && e.Type == model.EventEgress
	})
}
