package graph

import (
	"slices"
	"sort"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// Everything that follows a delegation chain is in this file, so there is one
// walk and one meaning of reach, depth and blast radius for the detectors, the
// Agent-BOM and the dashboard.
//
// An identity has a chain per source that named one (model.Identity.OnBehalfOf),
// and a walk takes all of them: from the start to every principal in every one
// of its chains, and from each of those to every principal in every one of
// theirs. It is a plain closure, and that is what makes it safe: a chain added
// by another source can add to what is reached and can never take from it, so
// a finding one source justifies does not depend on what else was loaded.
//
// It ends on any input. An identity is expanded once, so a walk takes at most
// one step per principal stored in the graph, whatever cycles the sources make
// between them. There is no smaller limit, because a limit would drop
// principals in silence, and whoever writes a long chain would choose which.

// reach lists what is reached from start through chains, start itself left out:
// breadth first, sources in their stored order, and in each chain the immediate
// principal before the one it acts for, since the array is root-first. by holds,
// for each, the source that brought it in. Nothing is followed on from end,
// which is empty for a whole walk.
func reach(index map[string]*model.Identity, start, end string, chains []model.Chain) (out, by []string) {
	seen := map[string]bool{start: true}
	add := func(chains []model.Chain) {
		for _, c := range chains {
			for i := len(c.Principals) - 1; i >= 0; i-- {
				if p := c.Principals[i]; !seen[p] {
					seen[p] = true
					out, by = append(out, p), append(by, c.Source)
				}
			}
		}
	}
	add(chains)
	for i := 0; i < len(out); i++ {
		if node, ok := index[out[i]]; ok && out[i] != end {
			add(node.OnBehalfOf)
		}
	}
	return out, by
}

func chainsOf(index map[string]*model.Identity, id string) []model.Chain {
	if node, ok := index[id]; ok {
		return node.OnBehalfOf
	}
	return nil
}

// WalkDelegationChain returns start and then every principal it acts for,
// directly or through another one, on the word of any source, nearest first. A
// principal that is not in the graph is listed and leads nowhere further.
//
// Its length counts principals and not hops: two sources that each name one
// principal give two. DelegationDepth is the number that means depth.
func WalkDelegationChain(index map[string]*model.Identity, start string) []string {
	reached, _ := reach(index, start, "", chainsOf(index, start))
	return append([]string{start}, reached...)
}

// DelegationDepth is how many principals stand behind the longest of start's own
// chains: those the chain names, and those they act for in turn. For an identity
// one source describes it is every principal reached. Two sources that name one
// principal each are two chains of one, not a chain of two, so an ordinary agent
// does not read as a deep one because both the inventory and the bus know it.
//
// With only, just the chains that lead to a principal it accepts are counted.
//
// Another chain never makes it smaller: each count is of a closure, and it is
// the largest of them.
func DelegationDepth(index map[string]*model.Identity, start string, only func(principal string) bool) int {
	depth, _ := DepthSources(index, start, only)
	return depth
}

// DepthSources is DelegationDepth with the sources, sorted, that brought in the
// principals it counts.
func DepthSources(index map[string]*model.Identity, start string, only func(principal string) bool) (int, []string) {
	depth := 0
	var sources []string
	for _, c := range chainsOf(index, start) {
		line, by := reach(index, start, "", []model.Chain{c})
		if len(line) > depth && (only == nil || slices.ContainsFunc(line, only)) {
			depth, sources = len(line), by
		}
	}
	slices.Sort(sources)
	return depth, slices.Compact(sources)
}

// DelegationSources names, sorted, the sources whose word the walk from start
// rests on. With a target it is the ones that lead to that principal, each hop
// of the way included, so a finding about the target can say who has to be
// believed for it to hold.
func DelegationSources(index map[string]*model.Identity, start, target string) []string {
	type claim struct{ by, source string }
	claims := map[string][]claim{} // principal -> who is said to act for it
	named := map[string]bool{}
	// What the target acts for in turn is not on the way to it, and neither is
	// what is reached only through it.
	before, _ := reach(index, start, target, chainsOf(index, start))
	for _, id := range append([]string{start}, before...) {
		if id == target {
			continue
		}
		for _, c := range chainsOf(index, id) {
			for _, p := range c.Principals {
				if target == "" {
					named[c.Source] = true
				} else {
					claims[p] = append(claims[p], claim{id, c.Source})
				}
			}
		}
	}
	back, seen := []string{target}, map[string]bool{target: true}
	for i := 0; i < len(back); i++ {
		for _, c := range claims[back[i]] {
			named[c.source] = true
			if !seen[c.by] {
				seen[c.by] = true
				back = append(back, c.by)
			}
		}
	}
	out := make([]string, 0, len(named))
	for s := range named {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Grant is one permission in a blast radius and the identity it is reached
// through, the nearest one that holds it.
type Grant struct {
	model.Permission
	Via string
}

// Reachable returns the permissions start reaches through WalkDelegationChain,
// its own included, one per permission name and nearest first. A name counts as
// admin when any identity on the way holds it as admin, and is then reached
// through that one: a namesake nearer by must not hide it.
func Reachable(index map[string]*model.Identity, start string) []Grant {
	at := map[string]int{}
	var out []Grant
	for _, link := range WalkDelegationChain(index, start) {
		node, ok := index[link]
		if !ok {
			continue
		}
		for _, p := range node.Permissions {
			i, seen := at[p.Name]
			switch {
			case !seen:
				at[p.Name] = len(out)
				out = append(out, Grant{Permission: p, Via: link})
			case p.Admin && !out[i].Admin:
				out[i] = Grant{Permission: p, Via: link}
			}
		}
	}
	return out
}

// BlastRadius is Reachable without the identities: what start can do, directly
// or through anyone it acts for.
func BlastRadius(index map[string]*model.Identity, start string) []model.Permission {
	var out []model.Permission
	for _, g := range Reachable(index, start) {
		out = append(out, g.Permission)
	}
	return out
}

// DelegationChain is WalkDelegationChain over the identities of the store.
func (s *Store) DelegationChain(id string) []string {
	return WalkDelegationChain(s.identities, id)
}

// EffectivePermissions returns every permission of every identity on the walk
// from id, in walk order and with repeats: an agent's blast radius is the sum
// of what every identity it can act as is allowed to do.
func (s *Store) EffectivePermissions(id string) []model.Permission {
	var out []model.Permission
	for _, link := range s.DelegationChain(id) {
		if node, ok := s.identities[link]; ok {
			out = append(out, node.Permissions...)
		}
	}
	return out
}

// setChain records what one source says of who id acts for, in place of what the
// same source said before. A source that names nobody changes nothing here:
// taking a chain back is for a loader that lists them in full (Lists.Chain).
func setChain(id *model.Identity, source string, principals []string) {
	if len(principals) == 0 {
		return
	}
	c := model.Chain{Source: source, Principals: append([]string(nil), principals...)}
	i := sort.Search(len(id.OnBehalfOf), func(i int) bool { return id.OnBehalfOf[i].Source >= source })
	if i < len(id.OnBehalfOf) && id.OnBehalfOf[i].Source == source {
		id.OnBehalfOf[i] = c
		return
	}
	id.OnBehalfOf = append(id.OnBehalfOf, model.Chain{})
	copy(id.OnBehalfOf[i+1:], id.OnBehalfOf[i:])
	id.OnBehalfOf[i] = c
}
