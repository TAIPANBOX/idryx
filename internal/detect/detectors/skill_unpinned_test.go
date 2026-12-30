package detectors

import (
	"fmt"
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// sound is a skill with nothing against it.
func sound(id string) model.Skill {
	return model.Skill{ID: id, State: model.SkillPinned, Digest: strings.Repeat("a", 64), Complete: true, RunComplete: true}
}

func skill(state model.SkillState, change ...func(*model.Skill)) model.Skill {
	s := sound("deploy")
	s.State = state
	for _, c := range change {
		c(&s)
	}
	return s
}

func worst(sev model.Severity) func(*model.Skill) { return func(s *model.Skill) { s.MaxFinding = sev } }
func cut(s *model.Skill)                          { s.Complete = false }
func unfinished(s *model.Skill)                   { s.RunComplete = false }

func withSkills(privileged bool, skills ...model.Skill) *model.Identity {
	return &model.Identity{ID: "agent://acme.example/a", Type: model.IdentityAgent, Privileged: privileged, Skills: skills}
}

// severityOf is that of the one finding of d about the agent, or none.
func severityOf(t *testing.T, d interface {
	Detect(graphReader) []model.Alert
}, id *model.Identity) (model.Severity, model.Alert) {
	t.Helper()
	alerts := d.Detect(oneIdentity{id})
	switch {
	case len(alerts) == 0:
		return model.SeverityNone, model.Alert{}
	case len(alerts) > 1 || alerts[0].IdentityID != id.ID:
		t.Fatalf("got %+v, want one finding about %s", alerts, id.ID)
	}
	return alerts[0].Severity, alerts[0]
}

func TestAnAgentWithAnUnpinnedSkillGetsAFindingAndAPinnedOneDoesNot(t *testing.T) {
	none, medium, high := model.SeverityNone, model.SeverityMedium, model.SeverityHigh
	for _, c := range []struct {
		name  string
		skill model.Skill
		want  model.Severity // and for an agent that is privileged
		priv  model.Severity
		says  string
	}{
		{"pinned", skill(model.SkillPinned), none, none, ""},
		{"gone", skill(model.SkillRemoved), none, none, ""},
		{"changed is drift", skill(model.SkillChanged), none, none, ""},
		{"unpinned", skill(model.SkillUnpinned), medium, high, "not pinned"},
		{"unpinned with a high finding", skill(model.SkillUnpinned, worst(high)), high, high, "not pinned"},
		{"unpinned with a medium finding", skill(model.SkillUnpinned, worst(medium)), medium, high, "not pinned"},
		{"pinned in part", skill(model.SkillPinnedExcept), medium, high, "content no digest holds"},
		{"two of one name", skill(model.SkillDuplicate), medium, high, "two folders"},
		{"no digest", skill(model.SkillUnreadable), medium, high, "could not be read"},
		{"another lock", skill(model.SkillNotComparable), medium, high, "lock"},
		{"a state of a later release", skill("quarantined"), medium, high, "not known"},
		{"pinned, a finding no pin answers for", skill(model.SkillPinned, worst(model.SeverityCritical)), high, high, "critical finding no pin answers for"},
		{"pinned, a medium one", skill(model.SkillPinned, worst(medium)), medium, high, "medium finding no pin answers for"},
		{"pinned, a low one", skill(model.SkillPinned, worst(model.SeverityLow)), none, none, ""},
		{"pinned and not read whole", skill(model.SkillPinned, cut), medium, high, "not read whole"},
		{"pinned in a run that did not end", skill(model.SkillPinned, unfinished), medium, high, "did not look at everything"},
		{"gone, says a run that did not end", skill(model.SkillRemoved, unfinished), medium, high, "did not look at everything"},
	} {
		for _, privileged := range []bool{false, true} {
			want := c.want
			if privileged {
				want = c.priv
			}
			got, a := severityOf(t, NewSkillUnpinned(), withSkills(privileged, sound("calm"), c.skill))
			if got != want || want != none && (!strings.Contains(a.Summary, c.says) || !strings.Contains(a.Summary, `"deploy"`) || strings.Contains(a.Summary, "calm")) {
				t.Errorf("%s, privileged %t: %s %q, want %s and %q", c.name, privileged, got, a.Summary, want, c.says)
			}
		}
	}
	if got, _ := severityOf(t, NewSkillUnpinned(), withSkills(false)); got != none {
		t.Errorf("an agent no report names: %s", got)
	}
	admin := withSkills(false, skill(model.SkillUnpinned))
	admin.Permissions = []model.Permission{{Name: "all", Admin: true}}
	if got, _ := severityOf(t, NewSkillUnpinned(), admin); got != high {
		t.Errorf("an agent with an admin grant: %s, want high", got)
	}
}

// The name of a skill is written by whoever made the folder, and there can be
// thousands of them.
func TestTheNamesOfSkillsAreBoundedAndEscapedInAFinding(t *testing.T) {
	var many []model.Skill
	for i := range 3000 {
		s := sound(fmt.Sprintf("a\x1b[2J\u202e\n<!channel>%04d%s", i, strings.Repeat("z", 900)))
		s.State = model.SkillUnpinned
		many = append(many, s)
	}
	_, a := severityOf(t, NewSkillUnpinned(), withSkills(false, many...))
	for i := range many {
		many[i].State = model.SkillChanged
	}
	_, b := severityOf(t, NewSkillDrift(), withSkills(false, many...))
	for _, a := range []model.Alert{a, b} {
		for _, line := range []string{a.Summary, a.Same} {
			if line == "" || len(line) > 1000 || strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Errorf("%s: %d bytes, not all printable: %.300q", a.Detector, len(line), line)
			}
		}
		if !strings.Contains(a.Summary, "3000 skill(s)") || !strings.Contains(a.Summary, "and 2997 more") {
			t.Errorf("%s does not say how many: %s", a.Detector, a.Summary)
		}
	}
}

// `detect --every` tells findings apart by Same: another skill is another finding,
// also past the names the line has room for, and a scan of tomorrow is not.
func TestAnotherSkillIsAnotherFindingAndAnotherScanIsNot(t *testing.T) {
	for _, d := range []interface {
		Detect(graphReader) []model.Alert
	}{NewSkillUnpinned(), NewSkillDrift()} {
		state := model.SkillState(model.SkillUnpinned)
		if _, drift := d.(*SkillDrift); drift {
			state = model.SkillChanged
		}
		of := func(last string, changed int) string {
			var all []model.Skill
			for _, id := range []string{"a", "b", "c", "d", last} {
				s := sound(id)
				s.State, s.Changed = state, changed
				all = append(all, s)
			}
			_, a := severityOf(t, d, withSkills(false, all...))
			return a.Same
		}
		if of("e", 1) == "" || of("e", 1) != of("e", 2) {
			t.Errorf("%T: more changed paths make another finding", d)
		}
		if of("e", 1) == of("f", 1) {
			t.Errorf("%T: a skill past the names shown is not told from another", d)
		}
	}
}
