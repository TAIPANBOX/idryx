package detectors

import (
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

type graphReader = graph.Reader

type oneIdentity struct{ id *model.Identity }

func (g oneIdentity) Identities() []*model.Identity { return []*model.Identity{g.id} }

func TestAChangedSkillOnAPrivilegedAgentIsCritical(t *testing.T) {
	none, high, critical := model.SeverityNone, model.SeverityHigh, model.SeverityCritical
	for _, c := range []struct {
		name       string
		privileged bool
		skills     []model.Skill
		want       model.Severity
	}{
		{"pinned", true, []model.Skill{skill(model.SkillPinned)}, none},
		{"unpinned is not drift", true, []model.Skill{skill(model.SkillUnpinned)}, none},
		{"changed", false, []model.Skill{skill(model.SkillChanged)}, high},
		{"changed, privileged", true, []model.Skill{skill(model.SkillChanged)}, critical},
		{"changed, with a medium finding", false, []model.Skill{skill(model.SkillChanged, worst(model.SeverityMedium))}, high},
		{"changed, with a high finding", false, []model.Skill{skill(model.SkillChanged, worst(high))}, critical},
		{"changed, and another with a high finding", false, []model.Skill{skill(model.SkillChanged), skill(model.SkillUnpinned, worst(high))}, high},
		{"changed, in a run that did not end", false, []model.Skill{skill(model.SkillChanged, unfinished, cut)}, high},
	} {
		got, a := severityOf(t, NewSkillDrift(), withSkills(c.privileged, c.skills...))
		if got != c.want || c.want != none && !strings.Contains(a.Summary, `"deploy"`) {
			t.Errorf("%s: %s %q, want %s", c.name, got, a.Summary, c.want)
		}
	}
	admin := withSkills(false, skill(model.SkillChanged))
	admin.Permissions = []model.Permission{{Name: "all", Admin: true}}
	if got, _ := severityOf(t, NewSkillDrift(), admin); got != critical {
		t.Errorf("an agent with an admin grant: %s, want critical", got)
	}
	server := &model.Identity{ID: "mcp:x", Type: model.IdentityMCPServer, Skills: []model.Skill{skill(model.SkillChanged)}}
	if got, _ := severityOf(t, NewSkillDrift(), server); got != none {
		t.Errorf("not an agent: %s", got)
	}
}
