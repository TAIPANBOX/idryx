package detectors

import (
	"testing"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// A scan names its agent by --agent or AGENT_PASSPORT_ID, the same word of the process
// the sensor brings as a claim, so the one does not confirm the other.
func TestASkillsReportDoesNotVouchForTheAgentItNames(t *testing.T) {
	const planner = "agent://acme.example/planner"
	report := model.Identity{ID: planner, Type: model.IdentityAgent, Source: "skills", Skills: []model.Skill{sound("deploy")}}
	bus := model.Identity{ID: planner, Type: model.IdentityAgent, Source: "tokenfuse", CalledAgentBy: []model.Word{{Source: "tokenfuse", Stream: "tokenfuse.ndjson"}}}
	for _, c := range []struct {
		name string
		more []model.Identity
		want int
	}{
		{"no report", nil, 1},
		{"a report", []model.Identity{report}, 1},
		{"a report and an inventory", []model.Identity{report, {ID: planner, Type: model.IdentityAgent, Source: "agents"}}, 0},
		{"an inventory and a report", []model.Identity{{ID: planner, Type: model.IdentityAgent, Source: "agents"}, report}, 0},
		{"a report and a declared stream", []model.Identity{report, bus}, 0},
	} {
		g := graph.New(nil)
		g.AddLoad([]model.Identity{{ID: "claimed:" + planner, Type: model.IdentityAgent}}, graph.Lists{})
		for _, id := range c.more {
			g.AddLoad([]model.Identity{id}, graph.Lists{})
		}
		if got := len(NewClaimedAgentUnknown().Detect(g)); got != c.want {
			t.Errorf("%s: %d finding(s), want %d", c.name, got, c.want)
		}
	}
}
