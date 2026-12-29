package detectors

import (
	"fmt"
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

func agentGraph() *graph.Store {
	g := graph.New(nil)
	// admin role at the top of two delegation chains
	g.AddIdentity(model.Identity{
		ID: "role:admin", Type: model.IdentityServiceAccount, Source: "aws_iam",
		Owner: "platform", Permissions: []model.Permission{{Name: "AdministratorAccess", Admin: true}},
	})
	// non-admin role
	g.AddIdentity(model.Identity{
		ID: "role:reader", Type: model.IdentityServiceAccount, Source: "aws_iam",
		Owner: "data", Permissions: []model.Permission{{Name: "ReadOnly"}},
	})
	// agent one hop from admin -> high
	g.AddIdentity(model.Identity{
		ID: "agent:direct", Type: model.IdentityAgent, Source: "agents",
		OnBehalfOf: model.ChainFrom("agents", "role:admin"), Owner: "x",
	})
	// agent two hops from admin via a sub-agent -> critical
	g.AddIdentity(model.Identity{
		ID: "agent:sub", Type: model.IdentityAgent, Source: "agents",
		OnBehalfOf: model.ChainFrom("agents", "role:admin"), Owner: "x",
	})
	g.AddIdentity(model.Identity{
		ID: "agent:deep", Type: model.IdentityAgent, Source: "agents",
		OnBehalfOf: model.ChainFrom("agents", "agent:sub"), Owner: "x",
	})
	// agent that only reaches a reader -> no alert
	g.AddIdentity(model.Identity{
		ID: "agent:safe", Type: model.IdentityAgent, Source: "agents",
		OnBehalfOf: model.ChainFrom("agents", "role:reader"), Owner: "x",
	})
	// agent whose OnBehalfOf already carries a full flattened chain (as an
	// event source that never truncates would produce, agent-passport SPEC
	// §5): root=role:admin, immediate principal=role:reader. Admin is still
	// reachable even though it isn't the last (immediate) hop.
	g.AddIdentity(model.Identity{
		ID: "agent:flat-chain", Type: model.IdentityAgent, Source: "tokenfuse",
		OnBehalfOf: model.ChainFrom("agents", "role:admin", "role:reader"), Owner: "x",
	})
	return g
}

func TestExcessiveAgency(t *testing.T) {
	withFixedNow(t)
	got := detect(NewExcessiveAgency(), agentGraph())

	if a, ok := got["agent:direct"]; !ok {
		t.Error("agent:direct should reach admin")
	} else if a.Severity != model.SeverityHigh {
		t.Errorf("agent:direct severity = %v, want high", a.Severity)
	}

	if a, ok := got["agent:deep"]; !ok {
		t.Error("agent:deep should reach admin transitively")
	} else if a.Severity != model.SeverityCritical {
		t.Errorf("agent:deep severity = %v, want critical (deep chain)", a.Severity)
	}

	if _, ok := got["agent:safe"]; ok {
		t.Error("agent:safe reaches only a reader; should not alert")
	}
	if _, ok := got["role:admin"]; ok {
		t.Error("non-agent identities must not be flagged by excessive_agency")
	}

	if a, ok := got["agent:flat-chain"]; !ok {
		t.Error("agent:flat-chain should reach admin via a non-immediate hop in its own chain array")
	} else if a.Severity != model.SeverityCritical {
		t.Errorf("agent:flat-chain severity = %v, want critical (chain depth 2)", a.Severity)
	}
}

func TestDelegationChainAndEffectivePerms(t *testing.T) {
	g := agentGraph()
	chain := g.DelegationChain("agent:deep")
	want := []string{"agent:deep", "agent:sub", "role:admin"}
	if len(chain) != len(want) {
		t.Fatalf("chain = %v, want %v", chain, want)
	}
	for i := range want {
		if chain[i] != want[i] {
			t.Errorf("chain[%d] = %q, want %q", i, chain[i], want[i])
		}
	}
	perms := g.EffectivePermissions("agent:deep")
	admin := false
	for _, p := range perms {
		if p.Admin {
			admin = true
		}
	}
	if !admin {
		t.Error("agent:deep effective permissions should include admin")
	}
}

func TestDelegationChainFlattenedArray(t *testing.T) {
	g := agentGraph()
	chain := g.DelegationChain("agent:flat-chain")
	want := []string{"agent:flat-chain", "role:reader", "role:admin"}
	if len(chain) != len(want) {
		t.Fatalf("chain = %v, want %v", chain, want)
	}
	for i := range want {
		if chain[i] != want[i] {
			t.Errorf("chain[%d] = %q, want %q", i, chain[i], want[i])
		}
	}

	perms := g.EffectivePermissions("agent:flat-chain")
	admin := false
	for _, p := range perms {
		if p.Admin {
			admin = true
		}
	}
	if !admin {
		t.Error("agent:flat-chain effective permissions should include admin from the root of its own chain")
	}
}

// acting is agentGraph with one more agent, acting for whoever each source says,
// loaded in the order given.
func acting(chains ...model.Chain) *graph.Store {
	g := agentGraph()
	for _, c := range chains {
		g.AddIdentity(model.Identity{ID: "agent:both", Type: model.IdentityAgent, Source: c.Source, OnBehalfOf: []model.Chain{c}})
	}
	return g
}

// TestAnAdminOneSourceNamesIsFoundWhateverAnotherSays: with one chain per agent
// the last source to name one hid the other's, so whether an agent that acts for
// an admin was found depended on which file was read last.
func TestAnAdminOneSourceNamesIsFoundWhateverAnotherSays(t *testing.T) {
	withFixedNow(t)
	admin := func(source string) model.Chain {
		return model.Chain{Source: source, Principals: []string{"role:admin"}}
	}
	ann := func(source string) model.Chain {
		return model.Chain{Source: source, Principals: []string{"user://ann"}}
	}
	far := model.Chain{Source: "wardryx", Principals: []string{"user://ann", "agent:safe"}}
	for _, c := range []struct {
		name    string
		chains  []model.Chain
		sev     model.Severity
		summary string
	}{
		{"the inventory names an admin and the bus somebody else", []model.Chain{admin("agents"), ann("wardryx")}, model.SeverityHigh,
			"agent reaches admin via role:admin (delegation depth 1), named by agents"},
		{"the bus names an admin and the inventory somebody else", []model.Chain{ann("agents"), admin("wardryx")}, model.SeverityHigh,
			"agent reaches admin via role:admin (delegation depth 1), named by wardryx"},
		{"both name the admin", []model.Chain{admin("agents"), admin("wardryx")}, model.SeverityHigh,
			"agent reaches admin via role:admin (delegation depth 1), named by agents, wardryx"},
		{"a longer chain that leads to no admin raises nothing", []model.Chain{admin("agents"), far}, model.SeverityHigh,
			"agent reaches admin via role:admin (delegation depth 1), named by agents"},
		{"the way there takes the word of two", []model.Chain{ann("agents"), {Source: "wardryx", Principals: []string{"agent:sub"}}}, model.SeverityCritical,
			"agent reaches admin via role:admin (delegation depth 2), named by agents, wardryx"},
		{"no source is recorded for it", []model.Chain{admin(""), ann("wardryx")}, model.SeverityHigh,
			"agent reaches admin via role:admin (delegation depth 1), named by a source not recorded"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, chains := range [][]model.Chain{c.chains, {c.chains[1], c.chains[0]}} {
				got := detect(NewExcessiveAgency(), acting(chains...))["agent:both"]
				if got.Severity != c.sev || got.Summary != c.summary {
					t.Errorf("loaded as %v:\n got %s %q\nwant %s %q", chains, got.Severity, got.Summary, c.sev, c.summary)
				}
			}
		})
	}
}

// TestTheSourceThatRaisedTheSeverityIsNamed: whoever the admin acts for makes
// the chain through it longer, which is what turns high into critical.
func TestTheSourceThatRaisedTheSeverityIsNamed(t *testing.T) {
	withFixedNow(t)
	g := acting(model.Chain{Source: "agents", Principals: []string{"role:admin"}})
	g.AddIdentity(model.Identity{ID: "role:admin", OnBehalfOf: model.ChainFrom("wardryx", "user://ann")})
	want := "agent reaches admin via role:admin (delegation depth 2 by agents, wardryx), named by agents"
	if got := detect(NewExcessiveAgency(), g)["agent:both"]; got.Summary != want || got.Severity != model.SeverityCritical {
		t.Errorf(" got %s %q\nwant critical %q", got.Severity, got.Summary, want)
	}
}

// TestEveryAdminReachedIsNamed: the nearest admin alone would let a source put
// its own in front of the one the inventory declares.
func TestEveryAdminReachedIsNamed(t *testing.T) {
	withFixedNow(t)
	g := acting(model.Chain{Source: "agents", Principals: []string{"role:admin"}}, model.Chain{Source: "a-plane", Principals: []string{"role:other"}})
	g.AddIdentity(model.Identity{ID: "role:other", Type: model.IdentityServiceAccount, Permissions: []model.Permission{{Name: "Owner", Admin: true}}})
	want := "agent reaches admin via role:other (delegation depth 1), named by a-plane; also via role:admin, named by agents"
	if got := detect(NewExcessiveAgency(), g)["agent:both"].Summary; got != want {
		t.Errorf(" got %q\nwant %q", got, want)
	}

	var many []string
	for i := 0; i < maxAdminsNamed+3; i++ {
		id := fmt.Sprintf("role:%02d", i)
		many = append(many, id)
		g.AddIdentity(model.Identity{ID: id, Type: model.IdentityServiceAccount, Permissions: []model.Permission{{Name: "Owner", Admin: true}}})
	}
	g.AddIdentity(model.Identity{ID: "agent:many", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("agents", many...)})
	got := detect(NewExcessiveAgency(), g)["agent:many"].Summary
	if strings.Count(got, "via role:") != maxAdminsNamed || !strings.HasSuffix(got, "; +3 more") {
		t.Errorf("%d admins are reported as %q, want %d named and the rest counted", len(many), got, maxAdminsNamed)
	}
}
