package detectors

import (
	"fmt"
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
		missing := reach.Incomplete()
		alert := model.Alert{Detector: d.Name(), IdentityID: id.ID, Severity: model.SeverityHigh, Time: now()}
		switch {
		case len(slices.Concat(admins[:]...)) > 0:
			depth, by := reach.AdminDepth()
			// Privilege reached through multiple hops is easy to miss and harder
			// to reason about, and so is a depth that is only known to be at
			// least this.
			if depth > 1 || len(missing) > 0 {
				alert.Severity = model.SeverityCritical
			}
			alert.Summary = adminSummary(reach, admins, depth, by)
			if len(missing) > 0 {
				alert.Summary += "; this is INCOMPLETE: " + leftOut(missing)
			}
		case len(missing) > 0:
			// Silence here would let whoever writes enough chains, or one long
			// enough, hide the one that leads to an admin.
			alert.Summary = "agent may reach admin through delegation, which cannot be ruled out: " + leftOut(missing)
		default:
			continue
		}
		alerts = append(alerts, alert)
	}
	return alerts
}

// leftOut says whose chains were not all taken.
func leftOut(sources []string) string {
	return fmt.Sprintf("a delegation chain was not read (longer than %d, or one more than %d in a file), named by %s", chain.MaxDepth, model.MaxChains, namedBy(sources))
}

// maxAdminsNamed bounds how many admin principals one finding spells out.
const maxAdminsNamed = 8

// adminSummary names the admin principals an agent reaches, by whose word it takes
// (graph.Reach.Admins), each with the sources of every way to it. Those the
// inventories lead to come first: a producer on the bus can name as many as it
// likes, and must not push out the one an inventory declares. What is not spelled
// out is counted by kind.
func adminSummary(reach graph.Reach, admins [stream.Undeclared + 1][]string, depth int, deepBy []string) string {
	var b strings.Builder
	all, listed := slices.Concat(admins[:]...), len(admins[stream.Inventory])
	for i, admin := range all {
		if i == maxAdminsNamed {
			if n := listed - i; n > 0 {
				fmt.Fprintf(&b, "; +%d more by an inventory", n)
			}
			if n := len(all) - max(listed, i); n > 0 {
				fmt.Fprintf(&b, "; +%d more on the word of the bus", n)
			}
			break
		}
		sources := reach.SourcesTo(admin)
		if i == 0 {
			// The depth sets the severity, and it may rest on a source that is
			// not on the way to this admin: one that says who the admin acts for.
			by := ""
			for _, s := range deepBy {
				if !slices.Contains(sources, s) {
					by = " by " + namedBy(deepBy)
				}
			}
			fmt.Fprintf(&b, "agent reaches admin via %s (delegation depth %d%s)", admin, depth, by)
		} else {
			fmt.Fprintf(&b, "; also via %s", admin)
		}
		fmt.Fprintf(&b, ", named by %s", namedBy(sources))
	}
	return b.String()
}

// maxSourcesNamed bounds how many sources one list spells out. Whoever can
// create a file on the bus can add to it.
const maxSourcesNamed = 8

// namedBy lists sources for a summary. They come in stream.Order, so the ones
// left out are those of the least known files.
func namedBy(names []string) string {
	more := ""
	if n := len(names) - maxSourcesNamed; n > 0 {
		names, more = names[:maxSourcesNamed], fmt.Sprintf(" +%d more", n)
	}
	return strings.Join(names, ", ") + more
}
