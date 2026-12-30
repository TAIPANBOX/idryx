// Package bom builds an Agent Bill of Materials (Agent-BOM): a defensive
// governance inventory of an operator's own AI agent identities, so the
// operator can see and prove what each agent is made of (owner, runtime,
// attestation, tools/permissions, delegation chain, blast radius). Build
// only inventories the graph; it never scores or flags anything itself,
// that is internal/detect's job. See detectors/bom_incomplete.go for the
// companion detector that flags agents an Agent-BOM can't yet fully prove.
package bom

import (
	"sort"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// now is overridable in tests for a deterministic BOM timestamp, mirroring
// the detectors package's own now var (internal/detect/detectors/nhi.go).
var now = time.Now

// ToolRef is one permission/tool grant on an agent, projected from
// model.Permission down to the fields an Agent-BOM records.
type ToolRef struct {
	Name  string
	Admin bool
	Used  bool
}

// AgentBOM is the bill-of-materials entry for one agent identity: every field
// an operator needs to see and prove what the agent is made of.
type AgentBOM struct {
	ID          string
	Owner       string
	Runtime     string
	Parent      string
	Attestation string
	Privileged  bool
	Tools       []ToolRef

	// DelegationChain is the agent's resolved delegation chain
	// (graph.Reach.Chain): the agent itself first, then each
	// principal it acts on behalf of, immediate principal first, up to the
	// ultimate root. A length-1 chain (just the agent) means it acts
	// autonomously, with no OnBehalfOf principal. It holds the principals every
	// source named, so its length is a count of them and not a depth.
	DelegationChain []string

	// DelegationDepth is the longest line of delegation (graph.Reach.Depth), and
	// DelegationSources names, sorted, whose word the chains are: what an
	// inventory declares and what the bus saw are told apart here.
	DelegationDepth   int
	DelegationSources []string
	// DelegationOrderLost names the sources that gave a chain whose order was not
	// kept: DelegationChain and BlastRadius are exact, and DelegationDepth is at
	// least what it says.
	DelegationOrderLost []string

	// BlastRadius is the sorted, de-duplicated set of permission names
	// reachable through DelegationChain (graph.Reach.Grants): everything this
	// agent can do, directly or via delegation.
	BlastRadius []string

	// Skills are the agent skills a scan report named, and SkillScan what those
	// reports amount to: no list of skills stands without it.
	Skills    []model.Skill
	SkillScan string
}

// The values of AgentBOM.SkillScan.
const (
	SkillsNoReport   = "no_report"  // nobody said which skills it has
	SkillsIncomplete = "incomplete" // a scan did not look at everything
	SkillsStale      = "stale"      // a scan is older than model.SeenWithin
	SkillsRead       = "read"
)

// BOM is the full Agent-BOM for a graph: one AgentBOM per agent-type
// identity, sorted by ID.
type BOM struct {
	GeneratedAt time.Time
	Agents      []AgentBOM
}

// Build assembles the Agent-BOM for every agent-type identity in g. Output is
// fully sorted (agents by ID, each agent's tools by name, each agent's blast
// radius by permission name), so Build is deterministic for a given graph
// regardless of ingestion or map-iteration order upstream.
func Build(g graph.Reader) BOM {
	ids := g.Identities()
	delegations := graph.NewDelegations(ids)

	var agents []AgentBOM
	for _, id := range ids {
		if !id.IsAgent() {
			continue
		}
		agents = append(agents, buildAgent(delegations, id))
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].ID < agents[j].ID })

	return BOM{GeneratedAt: now(), Agents: agents}
}

// skillsOf are the skills the agent has, and what the reports that named them amount
// to. One that is pinned and no longer there is no part of the agent.
func skillsOf(id *model.Identity) ([]model.Skill, string) {
	if len(id.Skills) == 0 {
		return nil, SkillsNoReport
	}
	scan := SkillsRead
	var there []model.Skill
	for _, s := range id.Skills {
		switch {
		case !s.Complete || !s.RunComplete:
			scan = SkillsIncomplete
		case scan == SkillsRead && !s.Current(now()):
			scan = SkillsStale
		}
		if s.State != model.SkillRemoved {
			there = append(there, s)
		}
	}
	return there, scan
}

// buildAgent assembles one agent's BOM entry, reusing the graph package's
// delegation-chain walker and blast-radius helpers, the same ones
// excessive_agency and runaway_agent already use, rather than re-deriving
// either from scratch.
func buildAgent(delegations *graph.Delegations, id *model.Identity) AgentBOM {
	tools := make([]ToolRef, 0, len(id.Permissions))
	for _, p := range id.Permissions {
		tools = append(tools, ToolRef{Name: p.Name, Admin: p.Admin, Used: p.Used})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })

	reach := delegations.From(id.ID)
	chain := reach.Chain()
	depth, _ := reach.Depth()

	blast := reach.Grants()
	radius := make([]string, 0, len(blast))
	for _, p := range blast {
		radius = append(radius, p.Name)
	}
	sort.Strings(radius)

	skills, scan := skillsOf(id)
	return AgentBOM{
		Skills:              skills,
		SkillScan:           scan,
		ID:                  id.ID,
		Owner:               id.Owner,
		Runtime:             id.Runtime,
		Parent:              id.Parent,
		Attestation:         id.Attestation,
		Privileged:          id.Privileged,
		Tools:               tools,
		DelegationChain:     chain,
		DelegationDepth:     depth,
		DelegationSources:   reach.Sources(),
		DelegationOrderLost: reach.OrderLost(),
		BlastRadius:         radius,
	}
}
