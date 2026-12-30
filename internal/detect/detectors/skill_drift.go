package detectors

import (
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// SkillDrift flags AI agents with a skill whose bytes are no longer the ones that
// were pinned: a reviewed folder that somebody changed after the review. One is
// enough, because the change itself is the anomaly. It is critical where the agent
// is privileged, or where the changed skill has a finding of high or above.
type SkillDrift struct{}

func NewSkillDrift() *SkillDrift { return &SkillDrift{} }

func (d *SkillDrift) Name() string { return "skill_drift" }

func (d *SkillDrift) Detect(g graph.Reader) []model.Alert {
	return skillFindings(g, d.Name(), "%d skill(s) changed after the review that pinned them: ", func(s model.Skill) string {
		if s.State != model.SkillChanged {
			return ""
		}
		return "the bytes are not the pinned ones"
	}, model.SeverityHigh, model.SeverityCritical)
}
