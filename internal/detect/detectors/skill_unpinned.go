package detectors

import (
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// SkillUnpinned flags AI agents with a skill nobody's review stands behind: one with
// no pin, one a pin covers in part, one that could not be read or compared, and a
// pinned one with a finding no pin answers for. A skill is a folder the agent reads
// and runs, so whoever can change it can change what the agent does. A scan that did
// not look at everything is a reason of its own, because the skills it lists as
// pinned are then not all of them.
//
// It reads what the scan report says (internal/ingest/skills) and nothing else. A
// changed skill is skill_drift's.
type SkillUnpinned struct{}

func NewSkillUnpinned() *SkillUnpinned { return &SkillUnpinned{} }

func (d *SkillUnpinned) Name() string { return "skill_unpinned" }

func (d *SkillUnpinned) Detect(g graph.Reader) []model.Alert {
	return skillFindings(g, d.Name(), "%d skill(s) no review stands behind: ", model.Skill.Open,
		model.SeverityMedium, model.SeverityHigh)
}

// skillsNamed is how many skills a finding names. It counts the others.
const skillsNamed = 3

// skillFindings makes one finding for each agent with a skill that because gives a
// reason for: at base, and at raised where the agent is privileged or one of those
// skills has a finding of high or above that no pin answers for.
func skillFindings(g graph.Reader, detector, head string, because func(model.Skill) string, base, raised model.Severity) []model.Alert {
	var alerts []model.Alert
	for _, id := range g.Identities() {
		if !id.IsAgent() {
			continue
		}
		var all []string
		var named text
		sev := base
		if id.Privileged || id.HasAdmin() {
			sev = raised
		}
		for _, s := range id.Skills {
			why := because(s)
			if why == "" {
				continue
			}
			if s.MaxFinding >= model.SeverityHigh {
				sev = raised
			}
			all = append(all, s.ID+"\x00"+why)
			if len(all) > skillsNamed {
				continue
			}
			if len(all) > 1 {
				named = named.add(say(", "))
			}
			named = named.add(say("%s (%s)", model.Quoted(s.ID), why))
		}
		if len(all) == 0 {
			continue
		}
		summary := say(head, len(all)).add(named)
		if more := len(all) - skillsNamed; more > 0 {
			summary = summary.add(say(" and %d more", members{more, all}))
		}
		alerts = append(alerts, summary.add(restsOn(id)).on(model.Alert{
			Detector:   detector,
			IdentityID: id.ID,
			Severity:   sev,
			Time:       now(),
		}))
	}
	return alerts
}
