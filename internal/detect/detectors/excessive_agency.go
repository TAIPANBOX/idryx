package detectors

import (
	"fmt"
	"slices"
	"strings"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// ExcessiveAgency measures an agent's blast radius: the permissions it reaches
// through its delegation chains, one per source that named one (OnBehalfOf,
// agent-passport SPEC §5), up to the ultimate principals. An agent that can act,
// transitively, as an admin identity, or as any admin principal named anywhere
// in a chain, is the highest-value target when compromised by prompt injection
// (OWASP LLM06 Excessive Agency).
//
// It decides over every source together. One source's word that an agent acts
// for an admin is enough, and no other source can take it back by naming
// somebody else: the finding says whose word it is instead. The severity is of
// the deepest chain that leads to an admin, so another chain of the agent, which
// leads to nobody with admin, does not raise it.
//
// It is backend-agnostic: it indexes the identities returned by graph.Reader, so
// it works over the in-memory or Postgres graph.
type ExcessiveAgency struct{}

func NewExcessiveAgency() *ExcessiveAgency { return &ExcessiveAgency{} }

func (d *ExcessiveAgency) Name() string { return "excessive_agency" }

func (d *ExcessiveAgency) Detect(g graph.Reader) []model.Alert {
	index := map[string]*model.Identity{}
	for _, id := range g.Identities() {
		index[id.ID] = id
	}

	var alerts []model.Alert
	for _, id := range g.Identities() {
		if !id.IsAgent() {
			continue
		}
		// An agent that directly holds admin is over_privileged_nhi's concern;
		// excessive_agency is specifically about reaching admin via delegation.
		if id.HasAdmin() {
			continue
		}
		isAdmin := func(principal string) bool {
			node, ok := index[principal]
			return ok && node.HasAdmin()
		}
		var admins []string
		for _, link := range graph.WalkDelegationChain(index, id.ID) {
			if isAdmin(link) {
				admins = append(admins, link)
			}
		}
		if len(admins) == 0 {
			continue
		}
		depth, deepBy := graph.DepthSources(index, id.ID, isAdmin)
		sev := model.SeverityHigh
		if depth > 1 {
			// Privilege reached through multiple hops is easy to miss and harder
			// to reason about — treat deep chains as more severe.
			sev = model.SeverityCritical
		}
		alerts = append(alerts, model.Alert{
			Detector:   d.Name(),
			IdentityID: id.ID,
			Severity:   sev,
			Time:       now(),
			Summary:    adminSummary(index, id.ID, admins, depth, deepBy),
		})
	}
	return alerts
}

// maxAdminsNamed bounds how many admin principals one finding spells out.
const maxAdminsNamed = 8

// adminSummary names the admin principals an agent reaches, nearest first, each
// with the sources that have to be believed for it. All of them and not only the
// nearest: a second source could otherwise put its own in front of one that the
// inventory declares, and the finding would no longer show that one.
func adminSummary(index map[string]*model.Identity, agent string, admins []string, depth int, deepBy []string) string {
	var b strings.Builder
	for i, admin := range admins {
		sources := graph.DelegationSources(index, agent, admin)
		if i == maxAdminsNamed {
			fmt.Fprintf(&b, "; +%d more", len(admins)-i)
			break
		}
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

// namedBy lists sources for a summary.
func namedBy(sources []string) string {
	names := make([]string, len(sources))
	for i, s := range sources {
		names[i] = model.Chain{Source: s}.Named()
	}
	return strings.Join(names, ", ")
}
