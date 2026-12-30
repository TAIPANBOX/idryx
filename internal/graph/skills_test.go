package graph

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

const skilled = "agent://acme.example/a"

func skillReport(agent string, skills ...model.Skill) model.Identity {
	for i := range skills {
		skills[i].ScannedAt = time.Date(2026, 12, 30, 0, 0, 0, 123456000, time.UTC)
	}
	return model.Identity{ID: agent, Type: model.IdentityAgent, Source: "skills", Skills: skills}
}

// agedReport is a report of the agent scanned that much later than the others.
func agedReport(by time.Duration, skills ...model.Skill) model.Identity {
	id := skillReport(skilled, skills...)
	for i := range id.Skills {
		id.Skills[i].ScannedAt = id.Skills[i].ScannedAt.Add(by)
	}
	return id
}

// skillLoads are loads in turn, and the skills of the agent after each: what both
// stores have to answer. See TestPgSkillsAsInMemory.
var skillLoads = []struct {
	name string
	load []model.Identity
	want []string
}{
	{"a report", []model.Identity{skillReport(skilled, model.Skill{ID: "b", State: "changed"}, model.Skill{ID: "a", State: "pinned"})}, []string{"a pinned", "b changed"}},
	{"an inventory, which has no word on skills", []model.Identity{{ID: skilled, Type: model.IdentityAgent, Source: "agents", Owner: "team"}}, []string{"a pinned", "b changed"}},
	{"a report of another agent", []model.Identity{skillReport("agent://acme.example/b", model.Skill{ID: "z", State: "changed"})}, []string{"a pinned", "b changed"}},
	{"two reports of one load, with one name in both", []model.Identity{
		skillReport(skilled, model.Skill{ID: "b", State: "unpinned"}), skillReport(skilled, model.Skill{ID: "b", State: "duplicate"}, model.Skill{ID: "b", State: "duplicate"}, model.Skill{ID: "b", State: "duplicate", Uncovered: 1}),
	}, []string{"b duplicate", "b duplicate", "b unpinned"}},
	{"the next report, with what is there now", []model.Identity{skillReport(skilled, model.Skill{ID: "a", State: "pinned", MaxFinding: model.SeverityHigh, Uncovered: 2, Changed: 3, Complete: true, RunComplete: true, Digest: strings.Repeat("d", 64)})}, []string{"a pinned"}},
	{"an older report, which takes nothing back", []model.Identity{agedReport(-time.Hour, model.Skill{ID: "a", State: "unpinned"})}, []string{"a pinned"}},
	{"an older report beside one as new as the last", []model.Identity{
		agedReport(-time.Hour, model.Skill{ID: "a", State: "unpinned"}), agedReport(0, model.Skill{ID: "c", State: "pinned"}),
	}, []string{"a unpinned", "c pinned"}},
	{"a newer report", []model.Identity{agedReport(time.Hour, model.Skill{ID: "e", State: "changed"})}, []string{"e changed"}},
}

func skillsOf(g Reader) (out []string) {
	for _, id := range g.Identities() {
		if id.ID == skilled {
			for _, s := range id.Skills {
				out = append(out, s.ID+" "+string(s.State))
			}
		}
	}
	return out
}

func TestALoadOfSkillReportsIsTheWholeWordOnTheAgentsItNames(t *testing.T) {
	g := New(nil)
	for _, l := range skillLoads {
		g.AddLoad(l.load, Lists{})
		if got := skillsOf(g); !slices.Equal(got, l.want) {
			t.Errorf("after %s: %v, want %v", l.name, got, l.want)
		}
	}
}

// The numbers are what agent_skills.max_finding holds, so none may move.
func TestTheNumbersOfTheSeveritiesAreStored(t *testing.T) {
	for i, want := range []model.Severity{model.SeverityNone, model.SeverityInfo, model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical} {
		if int(want) != i {
			t.Errorf("%s is %d, and the databases have it as %d", want, want, i)
		}
	}
}
