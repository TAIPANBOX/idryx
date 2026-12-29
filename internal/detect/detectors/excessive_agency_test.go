package detectors

import (
	"fmt"
	"strings"
	"testing"
	"time"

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

// TestEveryAdminReachedIsNamed, and by whom: one alone would let a source put its
// own in front of the one the inventory declares.
func TestEveryAdminReachedIsNamed(t *testing.T) {
	withFixedNow(t)
	g := acting(model.Chain{Source: "agents", Principals: []string{"role:admin"}}, model.Chain{Source: "a-plane", Principals: []string{"role:other"}})
	g.AddIdentity(model.Identity{ID: "role:other", Type: model.IdentityServiceAccount, Permissions: []model.Permission{{Name: "Owner", Admin: true}}})
	want := "agent reaches admin via role:admin (delegation depth 1), named by agents; also via role:other, named by a-plane"
	if got := detect(NewExcessiveAgency(), g)["agent:both"].Summary; got != want {
		t.Errorf(" got %q\nwant %q", got, want)
	}
}

// TestTheInventorysAdminIsNamedFirst: whoever names admins on the bus must not
// push the declared one into "more".
func TestTheInventorysAdminIsNamedFirst(t *testing.T) {
	withFixedNow(t)
	g := graph.New(nil)
	admins := func(prefix string, n int) (out []string) {
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("%s%02d", prefix, i)
			out = append(out, id)
			g.AddIdentity(model.Identity{ID: id, Type: model.IdentityServiceAccount, Permissions: []model.Permission{{Name: "Owner", Admin: true}}})
		}
		return out
	}
	bus := func(principals []string) model.Chain {
		return model.Chain{Source: "a-plane", Stream: "a-plane", Undeclared: true, Principals: principals}
	}
	for _, c := range []struct {
		agent          string
		listed, others int
		tail           string
	}{
		{"agent:one", 1, 10, "; +3 more on the word of the bus"},
		{"agent:ten", 10, 2, "; +2 more by an inventory; +2 more on the word of the bus"},
		{"agent:nine", 9, 0, "; +1 more by an inventory"},
		{"agent:bus", 0, 9, "; +1 more on the word of the bus"},
		{"agent:eight", 1, 7, "named by a-plane (undeclared stream)"},
	} {
		id := model.Identity{ID: c.agent, Type: model.IdentityAgent}
		if c.listed > 0 {
			id.OnBehalfOf = model.ChainFrom("agents", admins("listed:"+c.agent, c.listed)...)
		}
		if c.others > 0 {
			id.OnBehalfOf = append(id.OnBehalfOf, bus(admins("bus:"+c.agent, c.others)))
		}
		g.AddIdentity(id)
		got := detect(NewExcessiveAgency(), g)[c.agent].Summary
		if !strings.HasSuffix(got, c.tail) || strings.Count(got, "via ") != maxAdminsNamed {
			t.Errorf("%s: %q, want %d admins named and then %q", c.agent, got, maxAdminsNamed, c.tail)
		}
		if n := strings.Count(got, "via listed:"); n != min(c.listed, maxAdminsNamed) || c.listed > 0 && !strings.HasPrefix(got, "agent reaches admin via listed:") {
			t.Errorf("%s: %q names %d of the inventory's %d first", c.agent, got, n, c.listed)
		}
	}
}

// TestAFloodDoesNotSilenceTheFinding: past the bound on chains the one that leads
// to an admin may be among those not kept.
func TestAFloodDoesNotSilenceTheFinding(t *testing.T) {
	withFixedNow(t)
	flood := make([]model.Chain, model.MaxChains+1)
	for i := range flood {
		flood[i] = model.Chain{Source: "tokenfuse", Stream: "tokenfuse", Principals: []string{fmt.Sprint("user://u", i)}}
	}
	long := []model.Chain{{Source: "tokenfuse", Stream: "tokenfuse", Cut: true}}
	g := agentGraph()
	excessiveBefore := len(detect(NewExcessiveAgency(), g))
	g.AddIdentity(model.Identity{ID: "agent:flood", Type: model.IdentityAgent, OnBehalfOf: flood})
	g.AddIdentity(model.Identity{ID: "agent:both", Type: model.IdentityAgent, OnBehalfOf: append(model.ChainFrom("agents", "role:admin"), flood...)})
	g.AddEvent(spendEvent("agent:flood", model.EventBudgetExhausted, time.Hour))
	g.AddIdentity(model.Identity{ID: "agent:long", Type: model.IdentityAgent, OnBehalfOf: long})
	g.AddEvent(spendEvent("agent:long", model.EventBudgetExhausted, time.Hour))
	g.AddIdentity(model.Identity{ID: "agent:above", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("agents", "agent:long")})
	const why = "a delegation chain was not read (longer than 32, or one more than 64 in a file), named by tokenfuse"
	got := detect(NewExcessiveAgency(), g)
	if a := got["agent:flood"]; a.Severity != model.SeverityHigh || a.Summary != "agent may reach admin through delegation, which cannot be ruled out: "+why {
		t.Errorf("a flood alone: %s %q", a.Severity, a.Summary)
	}
	for _, id := range []string{"agent:long", "agent:above"} { // and whoever reaches it
		if a := got[id]; a.Severity != model.SeverityHigh || !strings.HasSuffix(a.Summary, why) {
			t.Errorf("%s: %s %q", id, a.Severity, a.Summary)
		}
	}
	if len(got) != 4+excessiveBefore {
		t.Errorf("%d findings, want those four and the %d the graph had", len(got), excessiveBefore)
	}
	if a := detect(NewRunawayAgent(), g)["agent:long"]; a.Severity != model.SeverityCritical || !strings.Contains(a.Summary, "INCOMPLETE: "+why) ||
		!strings.Contains(a.Summary, "corroborating: delegation not read in full, unattested, blast radius not known in full") {
		t.Errorf("runaway_agent over a chain that was not read: %s %q", a.Severity, a.Summary)
	}
	if a := got["agent:both"]; a.Severity != model.SeverityCritical || a.Summary != "agent reaches admin via role:admin (delegation depth 1), named by agents; this is INCOMPLETE: "+why {
		t.Errorf("a flood beside an admin: %s %q", a.Severity, a.Summary)
	}
	if a := detect(NewRunawayAgent(), g)["agent:flood"]; !strings.Contains(a.Summary, "INCOMPLETE: "+why) {
		t.Errorf("runaway_agent: %q", a.Summary)
	}
}

// TestSourcesNamedAreBoundedAndDeclaredOnesFirst: files of any name cannot push
// the inventory or a declared stream out of a finding.
func TestSourcesNamedAreBoundedAndDeclaredOnesFirst(t *testing.T) {
	g := agentGraph()
	bot := model.Identity{ID: "agent:named", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("agents", "role:admin")}
	bot.OnBehalfOf = append(bot.OnBehalfOf, model.Chain{Source: "wardryx", Stream: "wardryx", Principals: []string{"role:admin"}})
	for i := 0; i < maxSourcesNamed; i++ {
		name := fmt.Sprint("a", i)
		bot.OnBehalfOf = append(bot.OnBehalfOf, model.Chain{Source: name, Stream: name, Undeclared: true, Principals: []string{"role:admin"}})
	}
	g.AddIdentity(bot)
	_, got, _ := strings.Cut(detect(NewExcessiveAgency(), g)["agent:named"].Summary, "named by ")
	if !strings.HasPrefix(got, "agents, wardryx, a0 (undeclared stream), ") || !strings.HasSuffix(got, " +2 more") || strings.Count(got, ",") != maxSourcesNamed-1 {
		t.Errorf("named %q", got)
	}
}
