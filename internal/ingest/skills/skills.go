// Package skills reads the reports of `tokenfuse skill-scan`: which agent skills an
// agent has, and what became of the pin of each. Everything idryx knows of the
// format of a report is in this one file.
//
// idryx opens no skill folder and computes no digest (AGENTS.md invariant 30). What
// a report says of a skill is taken as said, and a report that cannot be placed or
// did not come to its end is counted, so that it never reads as "all pinned".
package skills

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	agentpassport "github.com/TAIPANBOX/agent-stack-go/v2/passport"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// Source is the name of the source on the command line and in the graph.
const Source = "skills"

// Schema is the one format this build reads, docs/schemas/skill-scan-report.v1.json
// of tokenfuse. Any other is refused by its name.
const Schema = "tokenfuse.skill-scan/v1"

// The bounds of one report. A file system gives a folder a name of at most 255
// characters, which is up to four bytes each. maxAgent is the bound of the producer.
const (
	maxBytes  = 32 << 20
	maxSkills = 10000
	maxID     = 1024
	maxAgent  = 255
)

// The members every report of Schema has, and every skill in it. One that is missing
// means that this is not that format, whatever the report calls itself: it would
// otherwise read as an empty one, no finding and nothing uncovered.
//
// A later report of v1 may say more, and is read. A member not known is passed over, and
// so is the kind of a finding, which counts by its severity. A word not known where one
// is read is taken for the worse: a state is SkillUnknown and no pin, a reason is
// something not read, a severity is high.
var (
	reportMembers = []string{"schema", "tool_version", "scanned_at", "agent_id", "fail_on",
		"require_pinned", "skills", "not_searched", "complete", "exit_code", "error"}
	skillMembers = []string{"id", "path", "digest", "state", "changed_paths", "uncovered", "findings",
		"acknowledged", "findings_omitted", "max_finding", "not_scanned", "declared_tools", "error", "complete"}
)

// members is an object as it was written. Text is asked for by the exact name: see exact.
type members map[string]json.RawMessage

func (m members) text(of, name string) (string, error) {
	var s *string
	if json.Unmarshal(m[name], &s) != nil || s == nil {
		return "", fmt.Errorf("%s has no %q that is a text", of, name)
	}
	return *s, nil
}

// document is what idryx reads of a report.
type document struct {
	ScannedAt   string            `json:"scanned_at"`
	AgentID     *string           `json:"agent_id"`
	Skills      []json.RawMessage `json:"skills"`
	NotSearched []members         `json:"not_searched"`
	Complete    bool              `json:"complete"`
	Error       *members          `json:"error"` // the run gave no answer
}

// entry is what idryx reads of one skill.
type entry struct {
	ID           string            `json:"id"`
	Digest       *string           `json:"digest"`
	State        string            `json:"state"`
	ChangedPaths []json.RawMessage `json:"changed_paths"`
	Uncovered    []json.RawMessage `json:"uncovered"`
	Findings     []members         `json:"findings"`
	NotScanned   []members         `json:"not_scanned"`
	MaxFinding   *string           `json:"max_finding"`
	Complete     bool              `json:"complete"`
}

// passedOver is the one reason of not_searched that leaves nothing open: a `.git`
// on the way to the skills. Behind a link that was not followed there may be a skill.
const passedOver = "git_directory"

// unscanned are the reasons of not_scanned a skill can have and still be whole, which is
// for its own complete to say.
var unscanned = []string{"not_text", "too_large", "over_total", "out_of_time", "left_out", "no_digest"}

var states = map[string]model.SkillState{
	"pinned": model.SkillPinned, "pinned_except": model.SkillPinnedExcept, "changed": model.SkillChanged,
	"unpinned": model.SkillUnpinned, "removed": model.SkillRemoved, "duplicate": model.SkillDuplicate,
	"not_comparable": model.SkillNotComparable, "unreadable": model.SkillUnreadable,
}

var severities = map[string]model.Severity{
	"info": model.SeverityInfo, "low": model.SeverityLow, "medium": model.SeverityMedium,
	"high": model.SeverityHigh, "critical": model.SeverityCritical,
}

var digestForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// errNoAgent is a report that says nothing on whose the skills are.
var errNoAgent = errors.New("it names no agent (agent_id), so its skills are attached to nobody: scan with --agent, or set AGENT_PASSPORT_ID")

// Report says what one Load read.
type Report struct {
	Files int
	// Refused were not read, NoAgent name no agent, and Incomplete are of a run that
	// did not look at everything. The skills of an incomplete report are in the graph.
	Refused, NoAgent, Incomplete int
	// Notes is one line for each of those, with everything a report wrote escaped.
	Notes []string
}

// Unplaced is how many of the reports speak of nobody known. Any agent may be the one
// meant, so they leave the source open for all. An incomplete one names its agent.
func (r Report) Unplaced() int { return r.Refused + r.NoAgent }

// Load reads every report of a directory (its *.json), of a glob, or the one file
// named. Several reports of one agent are one description of it. A report that
// cannot be used is counted and never ends the load; at is the moment of the run,
// which no report may be dated ahead of (model.MaxAhead).
func Load(path string, at time.Time) ([]model.Identity, Report, error) {
	files, err := matches(path)
	if err != nil {
		return nil, Report{}, err
	}
	rep := Report{Files: len(files)}
	agents := map[string]*model.Identity{}
	for _, file := range files {
		data, err := read(file)
		var id model.Identity
		if err == nil {
			id, err = Parse(data, at)
		}
		name := strconv.QuoteToASCII(filepath.Base(file))
		switch {
		case errors.Is(err, errNoAgent):
			rep.NoAgent++
			rep.Notes = append(rep.Notes, name+": "+err.Error())
			continue
		case err != nil:
			rep.Refused++
			rep.Notes = append(rep.Notes, name+": refused: "+err.Error())
			continue
		case !id.Skills[0].RunComplete:
			rep.Incomplete++
			rep.Notes = append(rep.Notes, name+": its scan did not look at everything: it answers for the skills it lists and for no others")
		}
		if have := agents[id.ID]; have != nil {
			have.Skills = append(have.Skills, id.Skills...)
		} else {
			agents[id.ID] = &id
		}
	}
	var out []model.Identity
	for _, id := range slices.Sorted(maps.Keys(agents)) {
		agents[id].Skills = model.SortSkills(agents[id].Skills)
		out = append(out, *agents[id])
	}
	return out, rep, nil
}

// matches are the files path names, in one order. A directory or a glob may have none,
// as between an old report taken away and a new one written.
func matches(path string) ([]string, error) {
	if info, err := os.Stat(path); err == nil {
		if !info.IsDir() {
			return []string{path}, nil
		}
		entries, err := os.ReadDir(path)
		var files []string
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
		return files, err
	}
	files, err := filepath.Glob(path)
	if err == nil && len(files) == 0 && !strings.ContainsAny(path, "*?[") {
		err = fmt.Errorf("no file matches %s", path)
	}
	return files, err
}

// read takes nothing but a regular file, asked of the one that is open, and no more than
// a report may hold. O_NONBLOCK is there because a pipe would wait for a writer.
func read(file string) ([]byte, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- the operator names the reports
	if err != nil {
		return nil, errors.New("it cannot be opened")
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("it is not a file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	switch {
	case err != nil:
		return nil, errors.New("it cannot be read")
	case len(data) > maxBytes:
		return nil, fmt.Errorf("it is over %d MiB", maxBytes>>20)
	}
	return data, nil
}

// Parse reads one report as the description of its agent. The error never holds
// text of the report that is not quoted and cut.
func Parse(data []byte, at time.Time) (model.Identity, error) {
	none := model.Identity{}
	var all members
	if err := json.Unmarshal(data, &all); err != nil {
		return none, errors.New("it is not a JSON object")
	}
	// The format first: what a later one means by any other member is not known here.
	var schema string
	if err := json.Unmarshal(all["schema"], &schema); err != nil || schema != Schema {
		return none, fmt.Errorf("its schema is %s, and this build reads %q only", shown(schema), Schema)
	}
	var doc document
	if err := exact(all, reportMembers, &doc); err != nil {
		return none, err
	}
	if doc.AgentID == nil || *doc.AgentID == "" {
		return none, errNoAgent
	}
	agent := *doc.AgentID
	if len(agent) > maxAgent || agentpassport.ValidateAgentURI(agent) != nil {
		return none, fmt.Errorf("agent_id %s is not an agent:// id", shown(agent))
	}
	scanned, err := time.Parse(time.RFC3339, doc.ScannedAt)
	switch {
	case err != nil:
		return none, fmt.Errorf("scanned_at %s is not a time", shown(doc.ScannedAt))
	case scanned.After(at.Add(model.MaxAhead)):
		return none, fmt.Errorf("it is dated more than %v ahead of this clock", model.MaxAhead)
	case len(doc.Skills) == 0 && doc.Error != nil:
		return none, errors.New("its run has no answer, and says why in its error")
	case len(doc.Skills) == 0:
		return none, errors.New("it lists no skill, which no finished scan does")
	case len(doc.Skills) > maxSkills:
		return none, fmt.Errorf("it lists more than %d skills", maxSkills)
	}
	whole := doc.Complete && doc.Error == nil
	for _, n := range doc.NotSearched {
		reason, err := n.text("not_searched", "reason")
		if err != nil {
			return none, err
		}
		whole = whole && reason == passedOver
	}
	id := model.Identity{ID: agent, Type: model.IdentityAgent, Source: Source}
	for i, raw := range doc.Skills {
		skill, err := parseSkill(raw)
		if err != nil {
			return none, fmt.Errorf("skill %d: %w", i+1, err)
		}
		whole = whole && skill.Complete
		// As Postgres keeps it, so that both stores hold one value.
		skill.ScannedAt = scanned.UTC().Truncate(time.Microsecond)
		id.Skills = append(id.Skills, skill)
	}
	for i := range id.Skills {
		id.Skills[i].RunComplete = whole
		if id.Skills[i].State == model.SkillUnreadable {
			id.Skills[i].Complete = false
		}
	}
	id.Skills = model.SortSkills(id.Skills)
	return id, nil
}

func parseSkill(raw json.RawMessage) (model.Skill, error) {
	none := model.Skill{}
	var all members
	var e entry
	if json.Unmarshal(raw, &all) != nil || all == nil {
		return none, errors.New("it is not an object")
	}
	if err := exact(all, skillMembers, &e); err != nil {
		return none, err
	}
	// Postgres holds no NUL in a text, and neither does the name of a folder.
	if e.ID == "" || len(e.ID) > maxID || strings.ContainsRune(e.ID, 0) {
		return none, fmt.Errorf("its id %s is no name of a folder", shown(e.ID))
	}
	state, known := states[e.State]
	if !known {
		state = model.SkillUnknown
	}
	s := model.Skill{ID: e.ID, State: state, Uncovered: len(e.Uncovered), Changed: len(e.ChangedPaths), Complete: e.Complete}
	switch {
	case e.Digest != nil && !digestForm.MatchString(*e.Digest):
		return none, errors.New("its digest is not 64 hex digits")
	case e.Digest != nil:
		s.Digest = *e.Digest
	case state == model.SkillPinned || state == model.SkillPinnedExcept || state == model.SkillChanged:
		return none, fmt.Errorf("it is %s and has no digest", state)
	}
	for _, n := range e.NotScanned {
		reason, err := n.text("not_scanned", "reason")
		if err != nil {
			return none, err
		}
		s.Complete = s.Complete && slices.Contains(unscanned, reason)
	}
	// A report that contradicts itself is read by its worse half.
	if state == model.SkillPinned && s.Uncovered > 0 {
		s.State = model.SkillPinnedExcept
	}
	if state == model.SkillPinned && s.Changed > 0 {
		s.State = model.SkillChanged
	}
	worst := make([]string, 0, len(e.Findings)+1)
	if e.MaxFinding != nil {
		worst = append(worst, *e.MaxFinding)
	}
	for _, f := range e.Findings {
		severity, err := f.text("a finding", "severity")
		if err != nil {
			return none, err
		}
		worst = append(worst, severity)
	}
	for _, name := range worst {
		sev, known := severities[name]
		if !known {
			sev = model.SeverityHigh
		}
		s.MaxFinding = max(s.MaxFinding, sev)
	}
	return s, nil
}

// exact reads into v the members of have that want names, each of which has to be there.
// Any other is left out before Go sees it, since encoding/json gives a field any member
// whose name folds to its own: a "Complete" would overwrite "complete".
func exact(have members, want []string, v any) error {
	known := members{}
	for _, name := range want {
		value, ok := have[name]
		if !ok {
			return fmt.Errorf("it has no %q, which %s requires", name, Schema)
		}
		known[name] = value
	}
	data, err := json.Marshal(known)
	if err == nil {
		err = json.Unmarshal(data, v)
	}
	if err != nil {
		return errors.New("a member is not of the type the schema gives it")
	}
	return nil
}

// shown is text of a report for a line a person reads.
func shown(s string) string { return model.Quoted(s) }
