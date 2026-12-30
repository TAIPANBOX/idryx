package skills

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

const fixture = "../../../testdata/skills/report.v1.json"

var at = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

// edited is the fixture with members changed: of the report, and of its last skill
// that is there, "pinned".
func edited(t *testing.T, change func(report, pinned map[string]any)) []byte {
	t.Helper()
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, s := range doc["skills"].([]any) {
		if s := s.(map[string]any); s["id"] == "pinned" {
			change(doc, s)
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func parsed(t *testing.T, data []byte) map[string]model.Skill {
	t.Helper()
	id, err := Parse(data, at)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out := map[string]model.Skill{}
	for _, s := range id.Skills {
		out[s.ID] = s
	}
	return out
}

func TestTheReportOfTokenfuseIsReadWhole(t *testing.T) {
	id, err := Parse(edited(t, func(_, _ map[string]any) {}), at)
	if err != nil {
		t.Fatal(err)
	}
	if id.ID != "agent://example.org/helper" || id.Type != model.IdentityAgent || id.Source != Source || len(id.Skills) != 4 {
		t.Fatalf("got %+v", id)
	}
	for _, s := range id.Skills {
		if !s.Complete || !s.RunComplete || !s.ScannedAt.Equal(time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%s: %+v", s.ID, s)
		}
		s.ScannedAt, s.Complete, s.RunComplete = time.Time{}, false, false
		if (s.Digest == "") != (s.State == model.SkillRemoved) {
			t.Errorf("%s: digest %q with state %s", s.ID, s.Digest, s.State)
		}
		s.Digest = ""
		want := map[string]model.Skill{
			"changed": {ID: "changed", State: model.SkillChanged, MaxFinding: model.SeverityMedium, Changed: 1},
			"gone":    {ID: "gone", State: model.SkillRemoved},
			"new":     {ID: "new", State: model.SkillUnpinned, MaxFinding: model.SeverityCritical, Uncovered: 1},
			"pinned":  {ID: "pinned", State: model.SkillPinned},
		}[s.ID]
		if s != want {
			t.Errorf("got %+v\nwant %+v", s, want)
		}
	}
}

// What a report leaves open is carried, whatever its other words are.
func TestAReportThatLeavesSomethingOpenIsNotAllPinned(t *testing.T) {
	for name, c := range map[string]struct {
		change func(report, pinned map[string]any)
		ok     func(model.Skill) bool
	}{
		"a run that did not end":            {func(r, _ map[string]any) { r["complete"] = false }, func(s model.Skill) bool { return !s.RunComplete && s.Complete }},
		"a link nobody looked behind":       {func(r, _ map[string]any) { r["not_searched"] = []any{map[string]any{"path": "a", "reason": "link"}} }, func(s model.Skill) bool { return !s.RunComplete }},
		"a reason this build does not know": {func(r, _ map[string]any) { r["not_searched"] = []any{map[string]any{"path": "a", "reason": "x"}} }, func(s model.Skill) bool { return !s.RunComplete }},
		"a skill that was not read whole":   {func(_, s map[string]any) { s["complete"] = false }, func(s model.Skill) bool { return !s.Complete && !s.RunComplete }},
		"pinned with a changed path":        {func(_, s map[string]any) { s["changed_paths"] = []any{map[string]any{"path": "a", "change": "added"}} }, func(s model.Skill) bool { return s.State == model.SkillChanged && s.Changed == 1 }},
		"a reason said twice, once in a letter Go folds": {func(r, _ map[string]any) {
			r["not_searched"] = []any{map[string]any{"path": "a", "reason": "dangling_link", "rea\u017fon": "git_directory"}}
		}, func(s model.Skill) bool { return !s.RunComplete }},
		"a severity said twice, once in a letter Go folds": {func(_, s map[string]any) {
			s["findings"] = []any{map[string]any{"severity": "critical", "\u017feverity": "low"}}
		}, func(s model.Skill) bool { return s.MaxFinding == model.SeverityCritical }},
		"pinned with something uncovered": {func(_, s map[string]any) {
			s["uncovered"] = []any{map[string]any{"path": ".git", "reason": "left_out"}}
		}, func(s model.Skill) bool { return s.State == model.SkillPinnedExcept && s.Uncovered == 1 }},
		"a finding worse than the worst it names": {func(_, s map[string]any) {
			s["findings"] = []any{map[string]any{"severity": "critical"}}
			s["max_finding"] = "low"
		}, func(s model.Skill) bool { return s.MaxFinding == model.SeverityCritical }},
		"a worst finding it does not list": {func(_, s map[string]any) { s["max_finding"] = "high" }, func(s model.Skill) bool { return s.MaxFinding == model.SeverityHigh }},
	} {
		if got := parsed(t, edited(t, c.change))["pinned"]; !c.ok(got) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestEveryStateOfTheSchemaIsCarried(t *testing.T) {
	for _, state := range []string{"pinned", "pinned_except", "changed", "unpinned", "removed", "duplicate", "not_comparable", "unreadable"} {
		got := parsed(t, edited(t, func(_, s map[string]any) { s["state"] = state }))["pinned"]
		if string(got.State) != state {
			t.Errorf("%s was read as %q", state, got.State)
		}
	}
}

func TestAReportThatCannotBeUsedIsRefusedAndSaysWhy(t *testing.T) {
	evil := "x\x1b[2J\u202e\n" + strings.Repeat("y", 5000)
	for name, c := range map[string]struct {
		change func(report, pinned map[string]any)
		want   string
	}{
		"a later schema":   {func(r, _ map[string]any) { r["schema"] = "tokenfuse.skill-scan/v2"; delete(r, "complete") }, `its schema is "tokenfuse.skill-scan/v2", and this build reads "tokenfuse.skill-scan/v1" only`},
		"a hostile schema": {func(r, _ map[string]any) { r["schema"] = evil }, `its schema is "x\x1b[2J\u202e\ny`},
		"a member renamed": {func(_, s map[string]any) { delete(s, "max_finding") }, `it has no "max_finding"`},
		"a run with no answer": {func(r, _ map[string]any) {
			r["skills"], r["complete"], r["error"] = []any{}, false, map[string]any{"code": "no_answer", "message": evil}
		}, "its run has no answer"},
		"no word on an error":   {func(r, _ map[string]any) { delete(r, "error") }, `it has no "error"`},
		"a member of a report":  {func(r, _ map[string]any) { delete(r, "complete") }, `it has no "complete"`},
		"a state of no text":    {func(_, s map[string]any) { s["state"] = 1 }, "not of the type"},
		"a severity of no text": {func(_, s map[string]any) { s["findings"] = []any{map[string]any{"severity": 3}} }, `a finding has no "severity" that is a text`},
		"no severity":           {func(_, s map[string]any) { s["findings"] = []any{map[string]any{"kind": "x"}} }, `a finding has no "severity" that is a text`},
		"no reason":             {func(r, _ map[string]any) { r["not_searched"] = []any{map[string]any{"path": "a"}} }, `not_searched has no "reason" that is a text`},
		"complete is no truth":  {func(_, s map[string]any) { s["complete"] = "yes" }, "not of the type"},
		"pinned with no digest": {func(_, s map[string]any) { s["digest"] = nil }, "it is pinned and has no digest"},
		"a digest of no form":   {func(_, s map[string]any) { s["digest"] = strings.Repeat("A", 64) }, "not 64 hex digits"},
		"no skill":              {func(r, _ map[string]any) { r["skills"] = []any{} }, "it lists no skill"},
		"no time":               {func(r, _ map[string]any) { r["scanned_at"] = evil }, `scanned_at "x\x1b[2J`},
		"a time to come":        {func(r, _ map[string]any) { r["scanned_at"] = "2026-12-30T14:00:00Z" }, "ahead of this clock"},
		"an id of no folder":    {func(_, s map[string]any) { s["id"] = "a\x00b" }, "is no name of a folder"},
		"a name too long":       {func(_, s map[string]any) { s["id"] = evil }, "is no name of a folder"},
		"another kind of agent": {func(r, _ map[string]any) { r["agent_id"] = "claimed:agent://a.example/b" }, "is not an agent:// id"},
		"no agent":              {func(r, _ map[string]any) { r["agent_id"] = nil }, "it names no agent"},
	} {
		_, err := Parse(edited(t, c.change), at)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q in it", name, err, c.want)
			continue
		}
		plain(t, name, err.Error(), 400)
	}
	for _, junk := range []string{"", "[]", "null", `"x"`, "{", strings.Repeat("[", 20000)} {
		if _, err := Parse([]byte(junk), at); err == nil {
			t.Errorf("%.10q was read as a report", junk)
		}
	}
}

// plain fails on a line that would not stay one line of ASCII, or is too long.
func plain(t *testing.T, what, line string, limit int) {
	t.Helper()
	if len(line) > limit || strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r > '~' }) {
		t.Errorf("%s: %d bytes, not all printable: %.300q", what, len(line), line)
	}
}

func write(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEveryReportOfALoadIsPlacedOrCounted(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", edited(t, func(_, _ map[string]any) {}))
	write(t, dir, "b.json", edited(t, func(r, s map[string]any) { r["skills"] = []any{s}; s["id"] = "user" }))
	write(t, dir, "c.json", edited(t, func(r, _ map[string]any) { r["agent_id"] = nil }))
	write(t, dir, "d.json", edited(t, func(r, _ map[string]any) { r["agent_id"] = "agent://example.org/other"; r["complete"] = false }))
	write(t, dir, "e\u202e.json", []byte("{}"))
	write(t, dir, "notes.txt", []byte("not a report"))
	for _, path := range []string{dir, filepath.Join(dir, "*.json")} {
		ids, rep, err := Load(path, at)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Files != 5 || rep.Refused != 1 || rep.NoAgent != 1 || rep.Incomplete != 1 || rep.Unplaced() != 2 || len(rep.Notes) != 3 {
			t.Errorf("%s: %+v", path, rep)
		}
		for _, note := range rep.Notes {
			plain(t, "a note", note, 400)
		}
		if len(ids) != 2 || ids[0].ID != "agent://example.org/helper" || len(ids[0].Skills) != 5 || len(ids[1].Skills) != 4 {
			t.Fatalf("%s: %+v", path, ids)
		}
		if !slices.IsSortedFunc(ids[0].Skills, func(a, b model.Skill) int { return strings.Compare(a.ID, b.ID) }) {
			t.Errorf("the skills are in no order: %+v", ids[0].Skills)
		}
	}
	for _, path := range []string{filepath.Join(dir, "none.json")} {
		if _, _, err := Load(path, at); err == nil {
			t.Errorf("%s: nothing was there to read, and nothing says so", path)
		}
	}
}

func TestAReportThatIsNoFileOrTooLargeIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "d.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "large.json"))
	if err == nil {
		err = f.Truncate(maxBytes + 1)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	ids, rep, err := Load(dir, at)
	if err != nil || len(ids) != 0 || rep.Refused != 2 || !strings.Contains(strings.Join(rep.Notes, "\n"), "over 32 MiB") || !strings.Contains(strings.Join(rep.Notes, "\n"), "not a file") {
		t.Errorf("%v %+v %v", ids, rep, err)
	}
}

// The two sides read one form of a digest: every one tokenfuse publishes in its
// vectors is carried as it is.
func TestTheDigestsOfThePublishedVectorsAreCarriedUnchanged(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/skills/skill-digest-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct{ Name, Digest string }
	}
	if err := json.Unmarshal(data, &doc); err != nil || len(doc.Vectors) < 20 {
		t.Fatalf("%d vectors, %v", len(doc.Vectors), err)
	}
	for _, v := range doc.Vectors {
		if got := parsed(t, edited(t, func(_, s map[string]any) { s["digest"] = v.Digest }))["pinned"].Digest; got != v.Digest || got == "" {
			t.Errorf("%s: %q became %q", v.Name, v.Digest, got)
		}
	}
}

// A copy of a report beside it is the same word, and not more skills.
func TestOneReportReadTwiceIsOneReport(t *testing.T) {
	dir := t.TempDir()
	report := edited(t, func(_, _ map[string]any) {})
	write(t, dir, "a.json", report)
	write(t, dir, "a (1).json", report)
	ids, _, err := Load(dir, at)
	if err != nil || len(ids) != 1 || len(ids[0].Skills) != 4 {
		t.Errorf("%+v %v, want one agent with its four skills", ids, err)
	}
}

// Between an old report taken away and a new one written there is none, which leaves
// the plane not read and does not end the run.
func TestAFolderWithNoReportGivesNoneAndIsNoError(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{dir, filepath.Join(dir, "*.json")} {
		if ids, rep, err := Load(path, at); err != nil || len(ids) != 0 || rep.Files != 0 {
			t.Errorf("%s: %+v %+v %v", path, ids, rep, err)
		}
	}
}

// Within v1 a report may grow. What this build does not know of it never makes an agent
// look better than it is.
func TestALaterReportOfV1IsReadAndNothingUnknownInItReadsAsClean(t *testing.T) {
	open := func(s model.Skill) bool { return s.Open() != "" }
	for _, c := range []struct {
		name   string
		change func(report, pinned map[string]any)
		ok     func(model.Skill) bool
	}{
		{"members not known are passed over", func(r, s map[string]any) {
			r["signature"], s["origin"] = "x", map[string]any{"a": 1}
			r["not_searched"] = []any{map[string]any{"path": ".git", "reason": "git_directory", "size": 4}}
		}, func(s model.Skill) bool {
			return !open(s) && s.State == model.SkillPinned && s.Complete && s.RunComplete
		}},
		{"and do not stand for a known one", func(_, s map[string]any) {
			s["complete"], s["Complete"] = false, true
			s["state"], s["\u017ftate"] = "duplicate", "pinned"
			s["max_finding"] = "high"
		}, func(s model.Skill) bool {
			return !s.Complete && s.State == model.SkillDuplicate && s.MaxFinding == model.SeverityHigh
		}},
		{"a kind not known counts by its severity", func(_, s map[string]any) {
			s["findings"] = []any{map[string]any{"kind": "telepathy", "severity": "critical"}}
		}, func(s model.Skill) bool { return open(s) && s.MaxFinding == model.SeverityCritical }},
		{"a state not known is not pinned", func(_, s map[string]any) { s["state"], s["digest"] = "blessed\x1b[2J", nil }, func(s model.Skill) bool {
			return open(s) && s.State == model.SkillUnknown
		}},
		{"a reason not known is a place not searched", func(r, _ map[string]any) {
			r["not_searched"] = []any{map[string]any{"path": "a", "reason": "tired"}}
		}, func(s model.Skill) bool { return open(s) && !s.RunComplete }},
		{"an error of the run beside its skills", func(r, _ map[string]any) { r["error"] = map[string]any{"code": "new", "message": "m"} }, func(s model.Skill) bool {
			return open(s) && !s.RunComplete
		}},
		{"a reason not known is a file not read", func(_, s map[string]any) {
			s["not_scanned"] = []any{map[string]any{"path": "a", "reason": "tired"}}
		}, func(s model.Skill) bool { return open(s) && !s.Complete && !s.RunComplete }},
		{"a severity not known is no small one", func(_, s map[string]any) {
			s["findings"] = []any{map[string]any{"severity": "apocalyptic"}}
		}, func(s model.Skill) bool { return open(s) && s.MaxFinding == model.SeverityHigh }},
		{"nor is one of max_finding", func(_, s map[string]any) { s["max_finding"] = "none" }, func(s model.Skill) bool {
			return open(s) && s.MaxFinding == model.SeverityHigh
		}},
		{"an unreadable skill is never whole", func(_, s map[string]any) { s["state"], s["complete"] = "unreadable", true }, func(s model.Skill) bool {
			return open(s) && !s.Complete && s.RunComplete
		}},
	} {
		id, err := Parse(edited(t, c.change), at)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		for _, s := range id.Skills {
			if s.ID == "pinned" && !c.ok(s) {
				t.Errorf("%s: %+v, open %q", c.name, s, s.Open())
			}
		}
	}
}
