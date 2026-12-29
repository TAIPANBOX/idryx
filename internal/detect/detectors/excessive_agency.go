package detectors

import (
	"slices"
	"strings"

	"github.com/TAIPANBOX/agent-stack-go/v2/chain"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// ExcessiveAgency measures an agent's blast radius: the permissions it reaches
// through its delegation chains, all that any source named (OnBehalfOf,
// agent-passport SPEC §5), up to the ultimate principals. An agent that can act,
// transitively, as an admin identity, or as any admin principal named anywhere
// in a chain, is the highest-value target when compromised by prompt injection
// (OWASP LLM06 Excessive Agency).
//
// It decides over every source together. One source's word that an agent acts
// for an admin is enough, and no other source can take it back by naming
// somebody else: the finding says whose word it is instead. The severity is of
// the longest line that passes an admin (graph.Reach.AdminDepth), so a chain that
// leads to nobody with admin does not raise it.
//
// It is backend-agnostic: it indexes the identities returned by graph.Reader, so
// it works over the in-memory or Postgres graph.
type ExcessiveAgency struct{}

func NewExcessiveAgency() *ExcessiveAgency { return &ExcessiveAgency{} }

func (d *ExcessiveAgency) Name() string { return "excessive_agency" }

func (d *ExcessiveAgency) Detect(g graph.Reader) []model.Alert {
	ids := g.Identities()
	delegations := graph.NewDelegations(ids)

	var alerts []model.Alert
	for _, id := range ids {
		if !id.IsAgent() {
			continue
		}
		// An agent that directly holds admin is over_privileged_nhi's concern;
		// excessive_agency is specifically about reaching admin via delegation.
		if id.HasAdmin() {
			continue
		}
		reach := delegations.From(id.ID)
		admins := reach.Admins()
		if len(slices.Concat(admins[:]...)) == 0 {
			continue
		}
		depth, by := reach.AdminDepth()
		lost := reach.OrderLost()
		// Privilege reached through multiple hops is easy to miss and harder to
		// reason about, and so is a depth that is only known to be at least this.
		severity := model.SeverityHigh
		if depth > 1 || len(lost) > 0 {
			severity = model.SeverityCritical
		}
		alerts = append(alerts, adminSummary(reach, admins, depth, by).add(atLeast(lost), restsOn(id)).on(model.Alert{
			Detector:   d.Name(),
			IdentityID: id.ID,
			Severity:   severity,
			Time:       now(),
		}))
	}
	return alerts
}

// atLeast says that the depth before it is a lower bound and by whose chains, or
// nothing where there are none.
func atLeast(orderLost []string) text {
	if len(orderLost) == 0 {
		return text{}
	}
	return say("; the depth is AT LEAST that: the order of a delegation chain was not kept (longer than %d, or one more than %d in a file), named by %s",
		chain.MaxDepth, model.MaxChains, namedBy(orderLost))
}

// maxAdminsNamed bounds how many admin principals one finding spells out.
const maxAdminsNamed = 8

// adminSummary names the admin principals an agent reaches, by whose word it takes
// (graph.Reach.Admins), each with the sources of every way to it. Those the
// inventories lead to come first: a producer on the bus can name as many as it
// likes, and must not push out the one an inventory declares. What is not spelled
// out is counted by kind, and who they are is part of what the finding is.
func adminSummary(reach graph.Reach, admins [stream.Undeclared + 1][]string, depth int, deepBy []string) text {
	var b text
	all, listed := slices.Concat(admins[:]...), len(admins[stream.Inventory])
	for i, admin := range all {
		if i == maxAdminsNamed {
			if n := listed - i; n > 0 {
				b = b.add(say("; +%d more by an inventory", members{n, all[i:listed]}))
			}
			if bus := all[max(listed, i):]; len(bus) > 0 {
				b = b.add(say("; +%d more on the word of the bus", members{len(bus), bus}))
			}
			break
		}
		sources := reach.SourcesTo(admin)
		if i == 0 {
			// The depth sets the severity, and it may rest on a source that is
			// not on the way to this admin: one that says who the admin acts for.
			var by text
			for _, s := range deepBy {
				if !slices.Contains(sources, s) {
					by = say(" by %s", namedBy(deepBy))
				}
			}
			b = b.add(say("agent reaches admin via %s (delegation depth %d%s)", admin, depth, by))
		} else {
			b = b.add(say("; also via %s", admin))
		}
		b = b.add(say(", named by %s", namedBy(sources)))
	}
	return b
}

// maxSourcesNamed bounds how many sources one list spells out. Whoever can
// create a file on the bus can add to it.
const maxSourcesNamed = 8

// namedBy lists sources for a summary. They come in stream.Order, so the ones
// left out are those of the least known files.
func namedBy(names []string) text {
	var more text
	if n := len(names) - maxSourcesNamed; n > 0 {
		names, more = names[:maxSourcesNamed], say(" +%d more", members{n, names[maxSourcesNamed:]})
	}
	return say("%s", strings.Join(names, ", ")).add(more)
}
