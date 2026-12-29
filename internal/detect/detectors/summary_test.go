package detectors

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/ebpfcapture"
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// TestAFigureThatGrowsIsNotPartOfWhatTheFindingIs goes over every detector that
// counts: with more of the same the summary moves and Same does not, or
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
	egress := func(id string) func(g *graph.Store, n int) {
		return func(g *graph.Store, n int) {
			for i := range n {
				for _, host := range []string{"203.0.113.%d:443", "10.0.0.%d:443", "api.openai.com:%d"} {
					g.AddEvent(model.Event{IdentityID: id, Type: model.EventEgress, Resource: fmt.Sprintf(host, 100-n+i), Time: fixedNow().Add(-time.Duration(i+1) * time.Minute)})
				}
			}
		}
	}
	admins := func(source string) func(g *graph.Store, n int) {
		return func(g *graph.Store, n int) {
			for i := range n + 8 {
				admin := fmt.Sprintf("role:%02d", i)
				g.AddIdentity(model.Identity{ID: admin, Source: "aws_iam", Type: model.IdentityServiceAccount, Permissions: []model.Permission{{Name: "a", Admin: true}}})
				g.AddIdentity(model.Identity{ID: agent, Source: source, Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom(source, admin)})
			}
		}
	}
	allAdmins := func(source string) func(g *graph.Store, n int) {
		return func(g *graph.Store, n int) {
			admins(source)(g, n)
			var chains []model.Chain
			for i := range n + 8 {
				chains = append(chains, model.ChainFrom(source, fmt.Sprintf("role:%02d", i))...)
			}
			g.AddLoad([]model.Identity{{ID: agent, Source: source, Type: model.IdentityAgent, OnBehalfOf: chains}}, graph.Lists{})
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
		{"shared_credential", NewSharedCredential(), func(g *graph.Store, n int) {
			g.AddIdentity(model.Identity{ID: agent, Source: "agents", Type: model.IdentityAgent})
			for i := range n + 3 {
				g.AddEvent(model.Event{IdentityID: agent, IP: fmt.Sprint(i), Country: fmt.Sprint(i), Device: fmt.Sprint(i), Time: fixedNow()})
			}
		}},
		{"beaconing", NewBeaconing(), func(g *graph.Store, n int) {
			for i := range n + 20 {
				g.AddEvent(model.Event{IdentityID: "proc:x", Type: model.EventEgress, Resource: "beacon.example:443", Time: fixedNow().Add(-time.Duration(i*(60+n)+i%3) * time.Second)})
			}
		}},
		{"unmanaged_egress", NewUnmanagedEgress(), func(g *graph.Store, n int) {
			for i := range n {
				g.AddEvent(model.Event{IdentityID: ebpfcapture.IdentityPrefix + "x", Type: model.EventEgress, Resource: fmt.Sprintf("203.0.113.%d:443", 100-n+i), Time: fixedNow()})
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
		{"excessive_agency by an inventory", NewExcessiveAgency(), allAdmins("agents")},
		{"excessive_agency by the bus", NewExcessiveAgency(), allAdmins("wardryx")},
		{"excessive_agency by many sources", NewExcessiveAgency(), func(g *graph.Store, n int) {
			for i := range n + 8 {
				admins(fmt.Sprintf("s%02d", i))(g, -7)
			}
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
