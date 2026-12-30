package risk

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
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
	// Skills is the reports of what an agent's skills are and whether each is pinned.
	Skills Plane = "skills"
	// SignIn is the identity logs of people and service accounts. No agent level
	// waits for it: an agent does not sign in at an identity provider. It is still
	// reported, since an agent that is a role or a service account can be found
	// there.
	SignIn Plane = "sign_in"
)

// The states of a plane.
const (
	Read     = "read"
	NotRead  = "not_read"
	Stale    = "stale"
	Declared = "declared_out"
	// NotWaited is a plane no level waits for, where it was not read.
	NotWaited = "not_waited_for"
)

// StaleAfter is the age past which neither a load nor the newest record of a
// journal vouches for a plane, and SeenWithin how recent an event has to be for its agent to be seen.
const (
	StaleAfter = 48 * time.Hour
	SeenWithin = model.SeenWithin
)

// Load is what one file of one source gave.
type Load struct {
	Source, File string
	// Age is how long ago it was read. A negative one is a clock that stepped back,
	// and is no age.
	Age time.Duration
	// Records is how many records it gave and Refused how many it lost.
	Records, Refused int
	// Newest is the time of its newest record not dated ahead (model.MaxAhead), for
	// a journal.
	Newest time.Time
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
	// Streams are the journals an event plane was read from.
	Streams []Stream `json:"streams"`
}

// Stream is one journal, as it was read.
type Stream struct {
	Source  string `json:"source"`
	File    string `json:"file"`
	Records int    `json:"records"`
	// Newest is the time of its newest record, and empty where it gave none.
	Newest string `json:"newest"`
	// Quiet is set for one the operator declared to be quiet.
	Quiet bool `json:"declared_quiet"`
}

// required are the planes a level waits for, in the order they are reported.
var required = []Plane{Registry, Permissions, SpendFirewall, Egress, MCP, Skills}

// unwaited are the planes a detector stands on and no level waits for.
var unwaited = []Plane{SignIn}

// planeSources are the sources of each plane. Every one that was loaded counts.
var planeSources = map[Plane][]string{
	Registry:      {"agents", "passport"},
	Permissions:   {"agents", "aws_iam", "gcp_iam", "azure"},
	SpendFirewall: {"tokenfuse"},
	Egress:        {"egress", "scopyx"},
	MCP:           {"mcp"},
	Skills:        {"skills"},
	SignIn:        {"okta", "entra", "cloudtrail"},
}

// carries reports whether a file can give its plane on its own. The detectors of
// egress read flows, and scopyx's journal of fetches holds none: what never went
// through scopyx is what it cannot see. Of TokenFuse's journals, the broker's and
// the control plane's hold none of the blocks the gateway writes.
func carries(p Plane, l Load) bool {
	switch p {
	case Egress:
		return l.Source == "egress"
	case SpendFirewall:
		return !l.is("tokenfuse-mcp") && !l.is("tokenfuse-cloud")
	}
	return true
}

// journals are the detectors whose events come in a journal of their own, beside
// the one that carries the plane. Without it the plane is read and the detector
// is named as one that could not answer.
var journals = map[string]func(Load) bool{
	"mcp_drift":       func(l Load) bool { return l.is("tokenfuse-mcp") },
	"runaway_agent":   func(l Load) bool { return l.is("tokenfuse-cloud") },
	"unrouted_egress": func(l Load) bool { return l.Source == "scopyx" },
}

// inventories are the sources that describe identities. The others are journals.
var inventories = []string{"agents", "passport", "aws_iam", "gcp_iam", "azure", "mcp", "skills"}

// Journal reports whether a source is a journal of events, which has a newest
// record and may be quiet, and not an inventory.
func Journal(source string) bool { return !slices.Contains(inventories, source) }

// name is the file as it is shown: by its last element, which is what tells one
// stream of the bus from another.
func (l Load) name() string { return filepath.Base(l.File) }

// is reports whether the file is that stream of the bus.
func (l Load) is(stem string) bool { return stream.Stem(l.File) == stem }

// ParsePlanes reads the comma-separated planes the operator counts and returns
// the others, which are declared out. An empty string counts every plane, and so
// does "all", which is how a flag takes back what the environment declared.
func ParsePlanes(s string) ([]Plane, error) {
	if s = strings.TrimSpace(s); s == "" || s == "all" {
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

// ParseQuiet reads the comma-separated file names of the journals the operator
// knows to be quiet. A name no journal was read under is refused: that journal is
// missing, which is not the same as quiet.
func ParseQuiet(s string, loads []Load) ([]string, error) {
	names, err := QuietNames(s)
	if err != nil {
		return nil, err
	}
	if absent := NotAmong(names, loads); len(absent) > 0 {
		return nil, fmt.Errorf("no journal named %q was read", absent[0])
	}
	return names, nil
}

// QuietNames reads the names alone, for a process that reads its journals again
// and again and may start before one of them is there.
func QuietNames(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []string
	for _, name := range strings.Split(s, ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%q names no journal", s)
	}
	return out, nil
}

// NotAmong are the names no journal was read under.
func NotAmong(names []string, loads []Load) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		return slices.ContainsFunc(loads, func(l Load) bool { return Journal(l.Source) && l.name() == name })
	})
}

// PlaneNames are the planes a level waits for, as --planes takes them.
func PlaneNames() string {
	return strings.ReplaceAll(planeList(required), " ", "")
}

func planeList(ps []Plane) string {
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = string(p)
	}
	return strings.Join(names, ", ")
}

// fault is what keeps one file from vouching for its source, and whether that is
// its age. A journal declared quiet may be empty, or hold nothing new.
func fault(l Load, quiet bool, at time.Time) (why []string, stale bool) {
	name := fmt.Sprintf("%s (%s)", printable(l.name()), l.Source)
	switch {
	case l.Age < 0:
		why, stale = append(why, name+" was read at a time still to come"), true
	case l.Age > StaleAfter:
		why, stale = append(why, fmt.Sprintf("%s was last read over %d hours ago", name, StaleAfter/time.Hour)), true
	}
	if l.Refused > 0 {
		why = append(why, fmt.Sprintf("%s refused %d record(s)", name, l.Refused))
	}
	if quiet {
		return why, stale
	}
	switch {
	case l.Records <= 0:
		why = append(why, name+" gave no record")
	case Journal(l.Source) && l.Newest.IsZero():
		why, stale = append(why, name+" does not say when its newest record is of"), true
	case Journal(l.Source) && at.Sub(l.Newest) > StaleAfter:
		why, stale = append(why, fmt.Sprintf("the newest record of %s is %s old", name, age(at.Sub(l.Newest)))), true
	}
	return why, stale
}

// evidence is what was read, for the planes.
type evidence struct {
	loads []Load
	quiet []string
	at    time.Time
	// described are whom the inventories of a plane described.
	described map[Plane]map[string]bool
}

func newEvidence(in Input) evidence {
	e := evidence{loads: in.Loads, quiet: in.Quiet, at: in.At, described: map[Plane]map[string]bool{}}
	for _, p := range []Plane{Registry, Permissions, Skills} {
		e.described[p] = map[string]bool{}
		for _, l := range e.of(p) {
			for _, id := range l.Identities {
				e.described[p][id] = true
			}
		}
	}
	return e
}

func (e evidence) isQuiet(l Load) bool {
	return Journal(l.Source) && slices.Contains(e.quiet, l.name())
}

// of are the files of a plane, in the order of its sources and then by name.
func (e evidence) of(p Plane) []Load {
	var out []Load
	for _, source := range planeSources[p] {
		first := len(out)
		for _, l := range e.loads {
			if l.Source == source {
				out = append(out, l)
			}
		}
		slices.SortStableFunc(out[first:], func(a, b Load) int { return cmp.Compare(a.File, b.File) })
	}
	return out
}

// state is read only where every file of the plane that was loaded is fresh, gave
// a record and refused none, and at least one of them can give the plane. One file
// that is less than that leaves open what it would have said.
func (e evidence) state(p Plane) (string, []string) {
	files := e.of(p)
	if len(files) == 0 {
		return NotRead, []string{"no source of it was loaded"}
	}
	var why []string
	stale, carried := false, false
	for _, l := range files {
		quiet := e.isQuiet(l)
		w, old := fault(l, quiet, e.at)
		why, stale = append(why, w...), stale || old
		sound, _ := fault(l, false, e.at)
		carried = carried || carries(p, l) && len(sound) == 0
	}
	switch {
	case stale:
		return Stale, why
	case len(why) > 0:
		return NotRead, why
	case !carried:
		return NotRead, []string{"no file that was read can give it on its own"}
	}
	return Read, nil
}

// silent are the detectors of a plane that could not answer in full: all of them
// where it was not read, and otherwise those whose own journal was not.
func (e evidence) silent(p Plane, state string) []string {
	out := []string{}
	for name, d := range Detectors {
		if !slices.Contains(d.Planes, p) {
			continue
		}
		own := journals[name]
		if state != Read || own != nil && !slices.ContainsFunc(e.of(p), own) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// planes states every plane, with the detectors each gap leaves silent.
func (e evidence) planes(out []Plane) []PlaneReport {
	var reports []PlaneReport
	for _, p := range slices.Concat(required, unwaited) {
		r := PlaneReport{Plane: p, Why: []string{}, Streams: []Stream{}}
		var why []string
		r.State, why = e.state(p)
		switch {
		case slices.Contains(out, p):
			r.State, why = Declared, nil
		case r.State != Read && slices.Contains(unwaited, p):
			r.State = NotWaited
		}
		r.Why = append(r.Why, why...)
		r.Silent = e.silent(p, r.State)
		for _, l := range e.of(p) {
			if !Journal(l.Source) {
				continue
			}
			s := Stream{Source: l.Source, File: l.name(), Records: l.Records, Quiet: e.isQuiet(l)}
			if !l.Newest.IsZero() {
				s.Newest = l.Newest.UTC().Format(time.RFC3339)
			}
			r.Streams = append(r.Streams, s)
		}
		reports = append(reports, r)
	}
	return reports
}

// observed reports whether plane p saw this agent. The registry and permissions
// planes see an agent their inventory describes; the two event planes one with an
// event of theirs inside SeenWithin, and not dated further ahead than
// model.MaxAhead. The mcp plane lists servers and has no word on any agent. The
// skills plane sees one whose reports are in the latest load, if each of them
// looked at everything and none is older than SeenWithin: a report has a date, and
// loading an old one again does not make it new.
func (e evidence) observed(p Plane, id *model.Identity) bool {
	switch p {
	case Registry, Permissions:
		return e.described[p][id.ID]
	case MCP:
		return true
	case Skills:
		return e.described[p][id.ID] && len(id.Skills) > 0 && !slices.ContainsFunc(id.Skills, func(s model.Skill) bool {
			return !s.RunComplete || !s.Complete || !s.Current(e.at)
		})
	}
	return slices.ContainsFunc(id.Events, func(ev model.Event) bool {
		old := e.at.Sub(ev.Time)
		if old > SeenWithin || old < -model.MaxAhead {
			return false
		}
		if p == SpendFirewall {
			return ev.Source == "tokenfuse"
		}
		// A flow. The egress log's loader and the sensor's stamp no source; a line
		// on the bus that types itself egress carries one, and is not the sensor's.
		return ev.Source == "" && ev.Type == model.EventEgress
	})
}
