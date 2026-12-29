package graph

import (
	"cmp"
	"slices"

	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// Everything that follows a delegation chain is in this file, so there is one
// walk and one meaning of reach, depth and blast radius for the detectors, the
// Agent-BOM and the dashboard.
//
// An identity has the chains every source gave for it
// (model.Identity.OnBehalfOf), and a walk takes all of them: from the start to
// every principal in every one of its chains, and from each of those to every
// principal in every one of theirs. It is a plain closure, and that is what
// makes it safe: another chain can add to what is reached and can never take
// from it, so a finding one chain justifies does not depend on what else was
// loaded.
//
// It ends on any input: an identity is expanded once, whatever cycles the
// sources make between them. The walk has no limit of its own, because a limit
// would drop principals in silence. The limits at the door (model.ChainSet) drop
// none either: of a chain longer than SPEC 5.1 allows, or past model.MaxChains of
// one file, every principal is taken and the order is not. Whom an identity
// reaches, and what with, is then exact, and only the depth is a lower bound
// (Reach.OrderLost).

// Delegations is the delegation graph of a set of identities, built once and
// then asked about any number of them. It is not safe for concurrent use.
type Delegations struct {
	names []string
	nodes []*model.Identity // nil for a principal that is not an identity
	num   map[string]int32

	labels []string      // model.Chain.Named of a chain, one entry per distinct one
	words  []model.Chain // a chain of each, without its principals
	ranks  []int         // stream.Rank of it
	worst  int           // the last rank there is

	out   [][]edge  // identity -> every principal its chains name, in walk order
	in    [][]edge  // the same, turned round
	hops  [][]hop   // identity -> its chains, entry by entry
	by    [][]int32 // identity -> the labels of its chains
	cut   [][]int32 // the labels of the marks that an order was not kept
	admin []bool    // whether it holds a permission with admin

	group  []int32         // which identities reach each other
	depths map[int32]depth // by group
	size   map[int32]int   // by group: how many identities a walk visits

	mark  []uint32 // the last visit that reached an identity
	epoch uint32
	place []int32 // where it stands in the walk whose depth is being found

	// steps counts the edges looked at, for the test that holds the cost.
	steps int
}

type edge struct{ to, label int32 }

type hop struct{ from, to, label int32 }

// NewDelegations reads the chains of ids.
func NewDelegations(ids []*model.Identity) *Delegations {
	d := &Delegations{num: make(map[string]int32, len(ids)), depths: map[int32]depth{}, size: map[int32]int{}}
	node := func(id string) int32 {
		n, ok := d.num[id]
		if !ok {
			n = int32(len(d.names)) // #nosec G115 -- a graph of 2^31 principals does not fit in memory
			d.num[id] = n
			d.names = append(d.names, id)
			d.nodes = append(d.nodes, nil)
			d.out = append(d.out, nil)
			d.hops = append(d.hops, nil)
			d.by = append(d.by, nil)
			d.cut = append(d.cut, nil)
			d.admin = append(d.admin, false)
		}
		return n
	}
	for _, id := range ids {
		n := node(id.ID)
		d.nodes[n], d.admin[n] = id, id.HasAdmin()
	}
	labelAt := map[string]int32{}
	for _, id := range ids {
		from := d.num[id.ID]
		seen := map[edge]bool{}
		for _, c := range id.OnBehalfOf {
			name := c.Named()
			label, ok := labelAt[name]
			if !ok {
				label = int32(len(d.labels)) // #nosec G115 -- fewer than principals
				labelAt[name] = label
				d.labels = append(d.labels, name)
				d.words = append(d.words, model.Chain{Source: c.Source, Stream: c.Stream, Undeclared: c.Undeclared})
				d.ranks = append(d.ranks, stream.Rank(c))
				d.worst = max(d.worst, stream.Rank(c))
			}
			of := d.by
			if c.Cut {
				of = d.cut
			}
			if !slices.Contains(of[from], label) {
				of[from] = append(of[from], label)
			}
			at := from
			for i := len(c.Principals) - 1; i >= 0; i-- {
				d.steps++
				to := node(c.Principals[i])
				if e := (edge{to, label}); !seen[e] {
					seen[e] = true
					d.out[from] = append(d.out[from], e)
				}
				if to != at {
					d.hops[from] = append(d.hops[from], hop{at, to, label})
				}
				at = to
			}
		}
	}
	d.in = make([][]edge, len(d.names))
	for from, edges := range d.out {
		for _, e := range edges {
			d.in[e.to] = append(d.in[e.to], edge{int32(from), e.label}) // #nosec G115 -- from < len(names)
		}
	}
	d.mark, d.place = make([]uint32, len(d.names)), make([]int32, len(d.names))
	d.group, _ = components(d.out)
	return d
}

// components numbers the strongly connected components of a graph, each after
// every one it leads to. Tarjan's algorithm, without recursion: how deep the
// graph goes is up to whoever writes the chains.
func components(out [][]edge) (group []int32, count int32) {
	n := len(out)
	group = make([]int32, n)
	index := make([]int32, n) // 0 is not visited
	low := make([]int32, n)
	next := make([]int, n)
	var stack, path []int32
	clock := int32(0)
	for root := range out {
		if index[root] != 0 {
			continue
		}
		path = append(path, int32(root)) // #nosec G115 -- root < len(out)
		for len(path) > 0 {
			v := path[len(path)-1]
			if index[v] == 0 {
				clock++
				index[v], low[v] = clock, clock
				group[v] = -1 // on the stack
				stack = append(stack, v)
			}
			if next[v] < len(out[v]) {
				w := out[v][next[v]].to
				next[v]++
				if index[w] == 0 {
					path = append(path, w)
				} else if group[w] == -1 {
					low[v] = min(low[v], index[w])
				}
				continue
			}
			path = path[:len(path)-1]
			if len(path) > 0 {
				up := path[len(path)-1]
				low[up] = min(low[up], low[v])
			}
			if low[v] == index[v] {
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					group[w] = count
					if w == v {
						break
					}
				}
				count++
			}
		}
	}
	return group, count
}

// visit marks and lists what is reached from start, start first: breadth first,
// chains in their stored order, and in each the immediate principal before the
// one it acts for. Nothing is followed on from end, which is -1 for a whole
// walk, and no chain of a rank past worst (stream.Rank) is followed.
func (d *Delegations) visit(start, end int32, worst int) []int32 {
	d.epoch++
	d.mark[start] = d.epoch
	order := []int32{start}
	whole, known := d.size[d.group[start]]
	for i := 0; i < len(order); i++ {
		if known && len(order) == whole {
			break // everybody is here already, and the rest of the edges lead to them
		}
		if order[i] == end {
			continue
		}
		for _, e := range d.out[order[i]] {
			d.steps++
			if d.mark[e.to] != d.epoch && d.ranks[e.label] <= worst {
				d.mark[e.to] = d.epoch
				order = append(order, e.to)
			}
		}
	}
	if end < 0 && worst == stream.Undeclared {
		d.size[d.group[start]] = len(order)
	}
	return order
}

// Reach is what one identity reaches through delegation.
type Reach struct {
	d     *Delegations
	start int32
	order []int32 // the walk, start first
	id    string
}

// From walks from one identity.
func (d *Delegations) From(id string) Reach {
	start, ok := d.num[id]
	if !ok {
		return Reach{d: d, start: -1, id: id}
	}
	return Reach{d: d, start: start, order: d.visit(start, -1, stream.Undeclared), id: id}
}

// Chain is the identity and then every principal it acts for, directly or
// through another one, on the word of any source, nearest first. A principal
// that is not in the graph is listed and leads nowhere further.
//
// Its length counts principals and not hops: two sources that each name one
// principal give two. Depth is the number that means depth.
func (r Reach) Chain() []string {
	out := []string{r.id}
	for i, n := range r.order {
		if i > 0 {
			out = append(out, r.d.names[n])
		}
	}
	return out
}

// depth is what the longest line from any member of a group comes to. The
// members are in one cycle, so they share it.
type depth struct {
	members, admins int // of the group's own cycle
	any, admin      int // of the longest line after it, and of the longest with an admin
	anyBy, adminBy  []int32
}

// Depth is how many principals the longest line of delegation from the identity
// passes. A line goes from an identity to the immediate principal of one of its
// chains, along that chain, and at any principal on into that one's own chains.
// Principals that act for one another in a cycle have no longest line between
// them, so a line that enters a cycle passes all of it.
//
// It is one definition at every step: a principal three sources name with one
// principal each adds one level, wherever it stands. Another chain never makes
// it smaller, and it does not depend on the order of anything.
//
// by names the sources of that line.
func (r Reach) Depth() (n int, by []string) {
	if r.start < 0 {
		return 0, nil
	}
	g := r.d.depth(r.order)
	return g.members - 1 + g.any, r.d.named(g.anyBy)
}

// AdminDepth is Depth of the longest line that passes a principal with admin,
// whatever else it passes. It is 0 when none is reached. The identity itself is
// not one of its principals.
func (r Reach) AdminDepth() (n int, by []string) {
	if r.start < 0 {
		return 0, nil
	}
	g := r.d.depth(r.order)
	if r.d.admin[r.start] {
		g.admins--
	}
	switch {
	case g.admins > 0:
		return g.members - 1 + g.any, r.d.named(g.anyBy)
	case g.admin > 0:
		return g.members - 1 + g.admin, r.d.named(g.adminBy)
	}
	return 0, nil
}

// depth finds the longest lines from order[0], over the chains of everybody in
// order. Each cycle is put together into one node, which leaves a graph without
// cycles, and there the longest line is found in one pass.
func (d *Delegations) depth(order []int32) depth {
	group := d.group[order[0]]
	if g, ok := d.depths[group]; ok {
		return g
	}
	at := d.place
	for i, n := range order {
		at[n] = int32(i) // #nosec G115 -- fewer than names
	}
	out := make([][]edge, len(order))
	for _, n := range order {
		for _, h := range d.hops[n] {
			d.steps++
			out[at[h.from]] = append(out[at[h.from]], edge{at[h.to], h.label})
		}
	}
	comp, count := components(out)
	members, admins := make([]int, count), make([]int, count)
	within := make([][]int32, count)
	for i, n := range order {
		members[comp[i]]++
		if d.admin[n] {
			admins[comp[i]]++
		}
		within[comp[i]] = append(within[comp[i]], int32(i)) // #nosec G115 -- i < len(order)
	}
	// Components are numbered after those they lead to, so each finds its own
	// already done. A line is remembered by the edge it leaves the component by.
	type line struct {
		n    int
		next edge // to is a component; -1 where the line ends
	}
	end := line{next: edge{to: -1}}
	// Of lines equally long, the one that rests on the better word is taken.
	better := func(n int, label int32, than line) bool {
		return n > than.n || n == than.n && n > 0 && d.ranks[label] < d.ranks[than.next.label]
	}
	all, privileged := make([]line, count), make([]line, count)
	for c := range within {
		all[c], privileged[c] = end, end
		for _, v := range within[c] {
			for _, e := range out[v] {
				d.steps++
				w := comp[e.to]
				if w == int32(c) { // #nosec G115 -- c < count
					continue
				}
				if n := members[w] + all[w].n; better(n, e.label, all[c]) {
					all[c] = line{n, edge{w, e.label}}
				}
				n := 0
				if admins[w] > 0 {
					n = members[w] + all[w].n
				} else if privileged[w].n > 0 {
					n = members[w] + privileged[w].n
				}
				if better(n, e.label, privileged[c]) {
					privileged[c] = line{n, edge{w, e.label}}
				}
			}
		}
	}
	// by gathers the labels of a line: of every edge inside its cycles, and of
	// those between them.
	by := func(c int32, needAdmin bool) []int32 {
		seen := map[int32]bool{}
		for c >= 0 {
			for _, v := range within[c] {
				for _, e := range out[v] {
					d.steps++
					if comp[e.to] == c {
						seen[e.label] = true
					}
				}
			}
			next := all[c].next
			if needAdmin {
				next = privileged[c].next
			}
			if next.to >= 0 {
				seen[next.label] = true
				needAdmin = needAdmin && admins[next.to] == 0
			}
			c = next.to
		}
		var labels []int32
		for l := range seen {
			labels = append(labels, l)
		}
		return labels
	}
	first := comp[0]
	g := depth{
		members: members[first], admins: admins[first],
		any: all[first].n, anyBy: by(first, false),
	}
	if privileged[first].n > 0 {
		g.admin, g.adminBy = privileged[first].n, by(first, true)
	}
	d.depths[group] = g
	return g
}

// named is the names of labels, in stream.Order.
func (d *Delegations) named(labels []int32) []string {
	if len(labels) == 0 {
		return nil
	}
	slices.SortFunc(labels, func(a, b int32) int {
		return cmp.Or(stream.Order(d.words[a], d.words[b]), cmp.Compare(d.labels[a], d.labels[b]))
	})
	out := make([]string, len(labels))
	for i, l := range labels {
		out[i] = d.labels[l]
	}
	return out
}

// Admins lists the principals with admin that are reached, by the rank of the
// word it takes to reach them (stream.Rank) and in each nearest first: those the
// chains of inventories alone lead to, those that need a declared stream, and
// those that need one nothing declares. The identity itself is none of them.
func (r Reach) Admins() (by [stream.Undeclared + 1][]string) {
	left := 0
	for i, n := range r.order {
		if i > 0 && r.d.admin[n] {
			left++
		}
	}
	listed := map[int32]bool{}
	for rank := range by {
		if left == len(listed) {
			break
		}
		order := r.order
		if rank < r.d.worst { // else nobody is left out, and it is the walk itself
			order = r.d.visit(r.start, -1, rank)
		}
		for i, n := range order {
			if i > 0 && r.d.admin[n] && !listed[n] {
				listed[n] = true
				by[rank] = append(by[rank], r.d.names[n])
			}
		}
	}
	return by
}

// Sources names, in stream.Order, every source with a chain in the walk.
func (r Reach) Sources() []string {
	return r.named(r.d.by)
}

// named is the names, in stream.Order, of the labels that of has for anybody in the walk.
func (r Reach) named(of [][]int32) []string {
	seen := make([]bool, len(r.d.labels))
	var labels []int32
	for _, n := range r.order {
		for _, l := range of[n] {
			r.d.steps++
			if !seen[l] {
				seen[l] = true
				labels = append(labels, l)
			}
		}
	}
	return r.d.named(labels)
}

// SourcesTo names, in stream.Order, the sources of every way from the identity to
// target, each hop included. It is not the least that has to be believed: where
// two sources each lead there alone, it names both, and either is enough.
func (r Reach) SourcesTo(target string) []string {
	d := r.d
	t, ok := d.num[target]
	if !ok || r.start < 0 || t == r.start {
		return nil
	}
	// What the target acts for in turn is not on the way to it, and neither is
	// what is reached only through it.
	d.visit(r.start, t, stream.Undeclared)
	before := d.epoch
	if d.mark[t] != before {
		return nil
	}
	seen := map[int32]bool{}
	var labels []int32
	back, on := []int32{t}, map[int32]bool{t: true}
	for i := 0; i < len(back) && len(labels) < len(d.labels); i++ {
		for _, e := range d.in[back[i]] {
			d.steps++
			if d.mark[e.to] != before || e.to == t {
				continue
			}
			if !seen[e.label] {
				seen[e.label] = true
				labels = append(labels, e.label)
				if len(labels) == len(d.labels) {
					break
				}
			}
			if !on[e.to] {
				on[e.to] = true
				back = append(back, e.to)
			}
		}
	}
	return d.named(labels)
}

// OrderLost names, in stream.Order, the sources that gave somebody in the walk a
// chain whose order was not kept (model.Chain.Cut). Everybody in it is in the walk;
// the depth is at least what Depth and AdminDepth say, and may be more.
func (r Reach) OrderLost() []string { return r.named(r.d.cut) }

// Grant is one permission in a blast radius and the identity it is reached
// through, the nearest one that holds it.
type Grant struct {
	model.Permission
	Via string
}

// Grants returns the permissions reached, the identity's own included, one per
// permission name and nearest first. A name counts as admin when any identity on
// the way holds it as admin, and is then reached through that one: a namesake
// nearer by must not hide it.
func (r Reach) Grants() []Grant {
	at := map[string]int{}
	var out []Grant
	for _, n := range r.order {
		if r.d.nodes[n] == nil {
			continue
		}
		for _, p := range r.d.nodes[n].Permissions {
			i, seen := at[p.Name]
			switch {
			case !seen:
				at[p.Name] = len(out)
				out = append(out, Grant{Permission: p, Via: r.d.names[n]})
			case p.Admin && !out[i].Admin:
				out[i] = Grant{Permission: p, Via: r.d.names[n]}
			}
		}
	}
	return out
}

// DelegationChain is the walk from one identity of the store.
func (s *Store) DelegationChain(id string) []string {
	return NewDelegations(s.Identities()).From(id).Chain()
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
