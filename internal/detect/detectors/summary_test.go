package detectors

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/ebpfcapture"
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// TestAFigureThatGrowsIsNotPartOfWhatTheFindingIs goes over every detector that
// counts how often something happened: with more of the same the summary moves and Same does not, or
// `detect --every` delivers the finding again each pass.
func TestAFigureThatGrowsIsNotPartOfWhatTheFindingIs(t *testing.T) {
	withFixedNow(t)
	const agent = "agent://acme.example/planner"
	events := func(id string, typ model.EventType, source string) func(g *graph.Store, n int) {
		return func(g *graph.Store, n int) {
			for i := range n {
				g.AddEvent(model.Event{IdentityID: id, Type: typ, Source: source, Time: fixedNow().Add(-time.Duration(i+1) * time.Minute)})
			}
		}
	}
	// The same three destinations, connected to more and more often.
	egress := func(id string) func(g *graph.Store, n int) {
		return func(g *graph.Store, n int) {
			for i := range 3 * n {
				host := []string{"203.0.113.1:443", "10.0.0.1:443", "api.openai.com:443"}[i%3]
				g.AddEvent(model.Event{IdentityID: id, Type: model.EventEgress, Resource: host, Time: fixedNow().Add(-time.Duration(i+1) * time.Minute)})
			}
		}
	}
	for _, c := range []struct {
		name string
		d    interface {
			Detect(graph.Reader) []model.Alert
		}
		build func(g *graph.Store, n int)
	}{
		{"claimed_agent_unattested", NewClaimedAgentUnattested(), func(g *graph.Store, n int) {
			busEvidence(g, "agent://acme.example/other")
			declaredAgent(g, agent, "spiffe-svid", false)
			sensorSawClaim(g, agent, n)
		}},
		{"runaway_agent", NewRunawayAgent(), func(g *graph.Store, n int) {
			g.AddIdentity(model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent})
			events(agent, model.EventBudgetExhausted, "tokenfuse")(g, n+50)
		}},
		{"data_exfiltration", NewDataExfiltration(), func(g *graph.Store, n int) {
			g.AddIdentity(model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent})
			events(agent, model.EventDLPBlock, "tokenfuse")(g, n)
		}},
		{"tainted_agent", NewTaintedAgent(), func(g *graph.Store, n int) {
			g.AddIdentity(model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent})
			events(agent, model.EventTaintBlock, "tokenfuse")(g, n)
		}},
		{"mcp_drift", NewMCPDrift(), func(g *graph.Store, n int) {
			g.AddIdentity(model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent})
			events(agent, model.EventMCPDrift, "tokenfuse")(g, n)
		}},
		{"stale_nhi", NewStaleNHI(), func(g *graph.Store, n int) {
			g.AddIdentity(model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent, Created: fixedNow().Add(-time.Duration(100+n) * 24 * time.Hour)})
		}},
		{"beaconing", NewBeaconing(), func(g *graph.Store, n int) {
			for i := range n + 20 {
				g.AddEvent(model.Event{IdentityID: "proc:x", Type: model.EventEgress, Resource: "beacon.example:443", Time: fixedNow().Add(-time.Duration(i*(60+n)+i%3) * time.Second)})
			}
		}},
		{"unrouted_egress", NewUnroutedEgress(), func(g *graph.Store, n int) {
			events(agent, "web_fetch", "scopyx")(g, n)
			egress("claimed:"+agent)(g, n)
		}},
		{"unrouted_egress after a refusal", NewUnroutedEgress(), func(g *graph.Store, n int) {
			events(agent, "web_blocked", "scopyx")(g, n)
			egress("claimed:"+agent)(g, n)
		}},
		{"unrouted_egress not judged", NewUnroutedEgress(), func(g *graph.Store, n int) {
			events(agent, "web_fetch", "scopyx")(g, n)
			egress("claimed:agent://acme.example/other")(g, 1)
		}},
	} {
		alert := func(n int) model.Alert {
			g := graph.New(nil)
			c.build(g, n)
			got := c.d.Detect(g)
			if len(got) != 1 {
				t.Fatalf("%s with %d: %d findings, want one", c.name, n, len(got))
			}
			return got[0]
		}
		few, more := alert(3), alert(6)
		if few.Summary == more.Summary {
			t.Errorf("%s: %q says nothing that grows, so nothing is measured", c.name, few.Summary)
		}
		if few.Same == "" || few.Same != more.Same {
			t.Errorf("%s: two findings, want one:\n%s\n%s", c.name, few.Same, more.Same)
		}
	}
}

// TestAnotherMemberOfWhatWasFoundIsAnotherFinding goes over every detector that
// counts what it found and does not name all of it: one more, or one in place of
// another with the count unchanged, is another finding, and the order of loading is
// not. The line a person reads has no trace of it but the count.
func TestAnotherMemberOfWhatWasFoundIsAnotherFinding(t *testing.T) {
	withFixedNow(t)
	const agent = "agent://acme.example/planner"
	event := func(g *graph.Store, e model.Event) {
		e.Time = fixedNow().Add(-time.Minute)
		g.AddEvent(e)
	}
	isAgent := func(g *graph.Store) {
		g.AddIdentity(model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent})
	}
	admin := func(g *graph.Store, name string) {
		g.AddIdentity(model.Identity{ID: name, Source: "aws_iam", Type: model.IdentityServiceAccount, Permissions: []model.Permission{{Name: "a", Admin: true}}})
	}
	// Eight admins that come first and are named, and then the member.
	reaches := func(source string) func(g *graph.Store, m string) {
		return func(g *graph.Store, m string) {
			name := "role:z" + m
			admin(g, name)
			g.AddIdentity(model.Identity{ID: agent, Source: source, Type: model.IdentityAgent, OnBehalfOf: []model.Chain{{Source: source, Stream: m, Principals: []string{name}}}})
			for i := range 8 {
				admin(g, fmt.Sprintf("role:%02d", i))
				g.AddIdentity(model.Identity{ID: agent, Source: source, Type: model.IdentityAgent, OnBehalfOf: []model.Chain{{Source: source, Stream: fmt.Sprint(i), Principals: []string{fmt.Sprintf("role:%02d", i)}}}})
			}
		}
	}
	claimed := func(g *graph.Store, host string) {
		event(g, model.Event{IdentityID: "claimed:" + agent, Type: model.EventEgress, Resource: host + ".example:443"})
	}
	for _, c := range []struct {
		name string
		d    interface {
			Detect(graph.Reader) []model.Alert
		}
		add func(g *graph.Store, member string)
	}{
		{"shared_credential, addresses", NewSharedCredential(), func(g *graph.Store, m string) {
			isAgent(g)
			event(g, model.Event{IdentityID: agent, IP: m})
		}},
		{"shared_credential, countries", NewSharedCredential(), func(g *graph.Store, m string) {
			isAgent(g)
			event(g, model.Event{IdentityID: agent, Country: m})
		}},
		{"shared_credential, devices", NewSharedCredential(), func(g *graph.Store, m string) {
			isAgent(g)
			event(g, model.Event{IdentityID: agent, Device: m})
		}},
		{"unmanaged_egress", NewUnmanagedEgress(), func(g *graph.Store, m string) {
			event(g, model.Event{IdentityID: ebpfcapture.IdentityPrefix + "x", Type: model.EventEgress, Resource: m + ".example:443"})
		}},
		{"unrouted_egress", NewUnroutedEgress(), func(g *graph.Store, m string) {
			event(g, model.Event{IdentityID: agent, Type: "web_fetch", Source: "scopyx"})
			claimed(g, m)
		}},
		{"unrouted_egress after a refusal", NewUnroutedEgress(), func(g *graph.Store, m string) {
			event(g, model.Event{IdentityID: agent, Type: model.EventWebBlocked, Source: "scopyx"})
			claimed(g, m)
		}},
		{"runaway_agent, blast radius", NewRunawayAgent(), func(g *graph.Store, m string) {
			isAgent(g)
			event(g, model.Event{IdentityID: agent, Type: model.EventBudgetExhausted, Source: "tokenfuse"})
			g.AddIdentity(model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent, Permissions: []model.Permission{{Name: "p" + m}}})
		}},
		{"excessive_agency by an inventory", NewExcessiveAgency(), func(g *graph.Store, m string) {
			// An inventory gives all its chains in one load, so the members gather here.
			admin(g, "role:z"+m)
			id := model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent}
			for _, have := range g.Identities() {
				if have.ID == agent {
					id.OnBehalfOf = slices.Clone(have.OnBehalfOf)
				}
			}
			for i := range 8 {
				admin(g, fmt.Sprintf("role:%02d", i))
				id.OnBehalfOf = append(id.OnBehalfOf, model.ChainFrom("agents", fmt.Sprintf("role:%02d", i))...)
			}
			id.OnBehalfOf = append(id.OnBehalfOf, model.ChainFrom("agents", "role:z"+m)...)
			g.AddLoad([]model.Identity{id}, graph.Lists{})
		}},
		{"excessive_agency by the bus", NewExcessiveAgency(), reaches("wardryx")},
		{"excessive_agency by many sources", NewExcessiveAgency(), func(g *graph.Store, m string) {
			admin(g, "role:a")
			for i := range 8 {
				s := fmt.Sprintf("s%02d", i)
				g.AddIdentity(model.Identity{ID: agent, Source: s, Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom(s, "role:a")})
			}
			g.AddIdentity(model.Identity{ID: agent, Source: "z" + m, Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("z"+m, "role:a")})
		}},
	} {
		found := func(of ...string) model.Alert {
			t.Helper()
			g := graph.New(nil)
			for _, m := range of {
				c.add(g, m)
			}
			got := c.d.Detect(g)
			if len(got) != 1 {
				t.Fatalf("%s with %v: %d findings, want one", c.name, of, len(got))
			}
			return got[0]
		}
		was := found("k", "l", "m", "n")
		if turned := found("n", "m", "k", "l"); turned.Same != was.Same || turned.Summary != was.Summary {
			t.Errorf("%s: another order of loading makes another finding:\n%s\n%s", c.name, was.Same, turned.Same)
		}
		if more := found("k", "l", "m", "n", "o"); more.Same == was.Same {
			t.Errorf("%s: one more makes the same finding: %s", c.name, was.Same)
		}
		if other := found("k", "l", "m", "o"); other.Same == was.Same || other.Summary != was.Summary {
			t.Errorf("%s: one in place of another, want one line for both and two findings:\n%s\n%s\n%s", c.name, was.Summary, other.Summary, was.Same)
		}
	}
	if a, b := say("%d", members{2, []string{"a", "bc"}}), say("%d", members{2, []string{"ab", "c"}}); a.same == b.same {
		t.Error("two sets whose names run together are one")
	}
	if a, b := say("%d", members{1, []string{"a"}}), say("%s", hashOf("a")); a.same == b.same {
		t.Error("a name passes for a set")
	}
}

// hashOf is what a set of one name prints as, spelled as a name.
func hashOf(name string) string { return fmt.Sprintf("%v", members{of: []string{name}}.hash()) }

// TestANameThatReadsLikeAFigureIsAName: the bus picks the names a summary repeats.
func TestANameThatReadsLikeAFigureIsAName(t *testing.T) {
	names := []string{"a=1", "a=2", "(e.g. x)", "(e.g. y)", "1 connections", "2 connections", "+1 more", "+2 more", "#", `\#`, `\\#`, "+# more"}
	seen := map[string]string{}
	for _, name := range names {
		got := say("%d of %s", grown{7}, name)
		if got.shown != "7 of "+name {
			t.Errorf("%q is shown as %q", name, got.shown)
		}
		if other, ok := seen[got.same]; ok {
			t.Errorf("%q and %q are one finding", other, name)
		}
		seen[got.same] = name
	}
	if a, b := say("%s", "#"), say("%d", grown{1}); a.same == b.same {
		t.Errorf("a name passes for a figure: %q", a.same)
	}

	withFixedNow(t)
	reaches := func(admin string) string {
		g := graph.New(nil)
		g.AddIdentity(model.Identity{ID: admin, Source: "aws_iam", Type: model.IdentityServiceAccount, Permissions: []model.Permission{{Name: "a", Admin: true}}})
		g.AddIdentity(model.Identity{ID: "x", Source: "agents", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("agents", admin)})
		a := detect(NewExcessiveAgency(), g)["x"]
		if !strings.Contains(a.Summary, admin) {
			t.Fatalf("%q does not name %q", a.Summary, admin)
		}
		return a.Same
	}
	if a, b := reaches("role; +1 more by an inventory"), reaches("role; +2 more by an inventory"); a == b {
		t.Errorf("two admins make one finding: %q", a)
	}
}
