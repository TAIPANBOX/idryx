package graph

import (
	"fmt"
	"math/rand"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// said is one source's word on who one identity acts for.
type said struct {
	source, id string
	principals []string
}

// graphOf loads what was said into a store, in the order given.
func graphOf(words ...said) *Store {
	g := New(nil)
	for _, w := range words {
		g.AddIdentity(model.Identity{ID: w.id, Type: model.IdentityAgent, Source: w.source, OnBehalfOf: model.ChainFrom(w.source, w.principals...)})
	}
	return g
}

// TestEachSourceKeepsItsOwnChain: the last source to name a chain used to
// replace every other one's.
func TestEachSourceKeepsItsOwnChain(t *testing.T) {
	inventory := said{"agents", "bot", []string{"role:admin"}}
	bus := said{"wardryx", "bot", []string{"user://ann", "lead"}}
	want := []model.Chain{{Source: "agents", Principals: []string{"role:admin"}}, {Source: "wardryx", Principals: []string{"user://ann", "lead"}}}
	for _, words := range [][]said{{inventory, bus}, {bus, inventory}, {bus, inventory, bus}} {
		if got := graphOf(words...).Identities()[0].OnBehalfOf; !reflect.DeepEqual(got, want) {
			t.Errorf("loaded as %v: chains %v, want %v", words, got, want)
		}
	}

	// A source heard again replaces its own, and one that names nobody says
	// nothing.
	g := graphOf(inventory, bus, said{"wardryx", "bot", []string{"user://bob"}}, said{"agents", "bot", nil}, said{"tokenfuse", "bot", nil})
	want[1].Principals = []string{"user://bob"}
	if got := g.Identities()[0].OnBehalfOf; !reflect.DeepEqual(got, want) {
		t.Errorf("chains %v, want %v", got, want)
	}
}

// TestTheWalkTakesEverySource pins the order: nearest first, sources by name,
// the immediate principal of a chain before its root.
func TestTheWalkTakesEverySource(t *testing.T) {
	g := graphOf(
		said{"wardryx", "bot", []string{"user://ann", "lead"}},
		said{"agents", "bot", []string{"role:deploy"}},
		said{"agents", "lead", []string{"role:admin"}},
		said{"tokenfuse", "role:deploy", []string{"user://bob"}},
	)
	assertChain(t, g.DelegationChain("bot"), []string{"bot", "role:deploy", "lead", "user://ann", "user://bob", "role:admin"})

	// Cycles that no source has on its own.
	g = graphOf(
		said{"agents", "a", []string{"b"}},
		said{"wardryx", "b", []string{"c", "a"}},
		said{"tokenfuse", "c", []string{"b", "c"}},
		said{"tokenfuse", "a", []string{"a"}},
	)
	assertChain(t, g.DelegationChain("a"), []string{"a", "b", "c"})
	assertChain(t, g.DelegationChain("c"), []string{"c", "b", "a"})
}

func from(g *Store, id string) Reach { return NewDelegations(g.Identities()).From(id) }

// TestDepthIsTheLongestLine: depth is how far one line of delegation goes, and
// not how many sources know the agent, at every step of it.
func TestDepthIsTheLongestLine(t *testing.T) {
	depth := func(want int, words ...said) {
		t.Helper()
		if got, _ := from(graphOf(words...), "bot").Depth(); got != want {
			t.Errorf("%v: depth %d, want %d", words, got, want)
		}
	}
	depth(0, said{"agents", "bot", nil})
	depth(1, said{"agents", "bot", []string{"role:x"}})
	depth(1, said{"agents", "bot", []string{"role:x"}}, said{"wardryx", "bot", []string{"user://ann"}})
	depth(2, said{"agents", "bot", []string{"role:x"}}, said{"wardryx", "bot", []string{"user://ann", "lead"}})
	depth(2, said{"wardryx", "bot", []string{"lead"}}, said{"agents", "lead", []string{"role:x"}})
	// Three sources name one principal each for lead: one level, below bot too.
	depth(2, said{"agents", "bot", []string{"lead"}}, said{"agents", "lead", []string{"role:x"}},
		said{"wardryx", "lead", []string{"user://ann"}}, said{"tokenfuse", "lead", []string{"user://bob"}})
	// A cycle counts whole, and a line goes on after it.
	depth(2, said{"agents", "bot", []string{"a"}}, said{"wardryx", "a", []string{"b"}}, said{"tokenfuse", "b", []string{"a", "bot"}})
	depth(3, said{"agents", "bot", []string{"a"}}, said{"wardryx", "a", []string{"b"}}, said{"tokenfuse", "b", []string{"end", "a"}})
	// A chain that names its own agent or one principal twice.
	depth(1, said{"wardryx", "bot", []string{"bot", "a", "a"}})
}

func TestAdminDepthIsOfALineWithAnAdmin(t *testing.T) {
	admin := func(id string) model.Identity {
		return model.Identity{ID: id, Permissions: []model.Permission{{Name: "o", Admin: true}}}
	}
	for _, c := range []struct {
		name  string
		words []said
		want  int
		by    []string
	}{
		{"a longer line without one does not count", []said{{"agents", "bot", []string{"root"}}, {"wardryx", "bot", []string{"user://ann", "lead"}}}, 1, []string{"agents"}},
		{"what the admin acts for does", []said{{"agents", "bot", []string{"root"}}, {"wardryx", "root", []string{"user://ann"}}}, 2, []string{"agents", "wardryx"}},
		{"through somebody else", []said{{"agents", "bot", []string{"lead"}}, {"wardryx", "lead", []string{"root"}}, {"tokenfuse", "bot", []string{"x", "y", "z"}}}, 2, []string{"agents", "wardryx"}},
		{"an admin in a cycle with the agent", []said{{"agents", "bot", []string{"root"}}, {"wardryx", "root", []string{"bot"}}}, 1, []string{"agents", "wardryx"}},
		{"none is reached", []said{{"agents", "bot", []string{"lead"}}}, 0, nil},
	} {
		g := graphOf(c.words...)
		g.AddIdentity(admin("root"))
		if n, by := from(g, "bot").AdminDepth(); n != c.want || !reflect.DeepEqual(by, c.by) {
			t.Errorf("%s: depth %d by %v, want %d by %v", c.name, n, by, c.want, c.by)
		}
	}
	// The identity is not a principal of its own.
	g := graphOf(said{"agents", "root", []string{"lead"}}, said{"agents", "lead", []string{"root"}})
	g.AddIdentity(admin("root"))
	if n, _ := from(g, "root").AdminDepth(); n != 0 {
		t.Errorf("an admin that acts for an ordinary principal: admin depth %d, want 0", n)
	}
	if n, _ := from(g, "lead").AdminDepth(); n != 1 {
		t.Errorf("that principal, which acts for the admin: admin depth %d, want 1", n)
	}
}

func TestSourcesToNamesEveryHopOfTheWay(t *testing.T) {
	g := graphOf(
		said{"wardryx", "bot", []string{"user://ann", "lead"}},
		said{"agents", "bot", []string{"role:deploy"}},
		said{"tokenfuse", "lead", []string{"role:admin"}},
		said{"typryx", "role:admin", []string{"lead", "beyond"}}, // past the target
		said{"mockryx", "beyond", []string{"role:admin"}},        // and back to it
	)
	for target, want := range map[string][]string{
		"role:admin":  {"tokenfuse", "wardryx"},
		"role:deploy": {"agents"},
		"nobody":      nil,
		"bot":         nil,
	} {
		if got := from(g, "bot").SourcesTo(target); !reflect.DeepEqual(got, want) {
			t.Errorf("the ways to %q rest on %v, want %v", target, got, want)
		}
	}
	if got, want := from(g, "bot").Sources(), []string{"agents", "mockryx", "tokenfuse", "typryx", "wardryx"}; !reflect.DeepEqual(got, want) {
		t.Errorf("the walk rests on %v, want %v", got, want)
	}
}

// TestAFileKeepsAllItsChainsAndReplacesOnlyItsOwn is the rule of a load.
func TestAFileKeepsAllItsChainsAndReplacesOnlyItsOwn(t *testing.T) {
	chain := func(source, stream string, principals ...string) model.Chain {
		return model.Chain{Source: source, Stream: stream, Principals: principals}
	}
	bot := func(chains ...model.Chain) model.Identity { return model.Identity{ID: "bot", OnBehalfOf: chains} }
	mine, lead := chain("tokenfuse", "tokenfuse", "user://ann"), chain("tokenfuse", "tokenfuse", "lead")
	other, inventory := chain("tokenfuse", "tokenfuse-mcp", "user://nobody"), chain("agents", "", "role:deploy")

	check := func(when string, g *Store, want ...model.Chain) {
		t.Helper()
		if got := g.Identities()[0].OnBehalfOf; len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	for _, load := range [][]model.Identity{
		{bot(mine), bot(lead), bot(other)}, {bot(other, lead, mine)}, {bot(lead), bot(mine, mine), bot(other), bot(lead)},
	} {
		g := New(nil)
		g.AddLoad(load, Lists{})
		check("one load", g, lead, mine, other)
	}
	g := New(nil)
	for _, load := range [][]model.Chain{{inventory}, {mine, lead}, {other}} {
		g.AddLoad([]model.Identity{bot(load...)}, Lists{})
	}
	check("a load each", g, inventory, lead, mine, other)
	g.AddLoad([]model.Identity{bot(mine)}, Lists{})
	check("the first file again, without lead", g, inventory, mine, other)
	g.AddLoad([]model.Identity{bot()}, Lists{})
	check("a bus file that names nobody", g, inventory, mine, other)
	g.AddLoad([]model.Identity{{ID: "bot", Source: "agents"}}, Lists{Chain: true})
	check("the inventory, naming nobody", g, mine, other)
}

// TestAFloodOfChainsLosesItsOrderAndNobody: past the bound every principal is
// still in the walk, and the bound is per file, so a flood in one costs another
// nothing.
func TestAFloodOfChainsLosesItsOrderAndNobody(t *testing.T) {
	flood := func(n int) *Store {
		g := New(nil)
		bot := model.Identity{ID: "bot"}
		for i := 0; i < n; i++ {
			bot.OnBehalfOf = append(bot.OnBehalfOf, model.Chain{Source: "tokenfuse", Stream: "tokenfuse", Principals: []string{"root", fmt.Sprint("user://", i)}})
		}
		bot.OnBehalfOf = append(bot.OnBehalfOf, model.Chain{Source: "tokenfuse", Stream: "zz", Principals: []string{"top", "lead"}})
		g.AddLoad([]model.Identity{bot, {ID: "up", OnBehalfOf: model.ChainFrom("agents", "bot")}}, Lists{})
		return g
	}
	if got := from(flood(model.MaxChains), "bot"); len(got.Chain()) != model.MaxChains+4 || got.OrderLost() != nil {
		t.Errorf("at the bound: %d in the walk, order lost by %v, want %d and none", len(got.Chain()), got.OrderLost(), model.MaxChains+4)
	}
	g := flood(model.MaxChains + 1)
	for _, id := range []string{"bot", "up"} { // whoever reaches the agent too
		r := from(g, id)
		if got := r.OrderLost(); !reflect.DeepEqual(got, []string{"tokenfuse"}) {
			t.Errorf("past the bound, from %s: order lost by %v, want tokenfuse", id, got)
		}
		if !slices.Contains(r.Chain(), fmt.Sprint("user://", model.MaxChains)) {
			t.Errorf("past the bound, from %s: the principal of the last chain is not in the walk", id)
		}
	}
	if got := len(from(g, "bot").Chain()); got != model.MaxChains+5 {
		t.Errorf("past the bound: %d in the walk, want %d", got, model.MaxChains+5)
	}
	other := func(c model.Chain) bool { return c.Stream == "zz" && len(c.Principals) == 2 }
	if chains := g.Identities()[0].OnBehalfOf; !slices.ContainsFunc(chains, other) {
		t.Errorf("past the bound: the other file's chain lost its order too: %v", chains)
	}
}

// TestALoadOfManyPrincipalsCostsOnePass counts what is allocated, not the time.
func TestALoadOfManyPrincipalsCostsOnePass(t *testing.T) {
	cost := func(n int) uint64 {
		load := make([]model.Identity, n)
		for i := range load {
			load[i] = model.Identity{ID: "bot", OnBehalfOf: []model.Chain{{Source: "tokenfuse", Stream: "tokenfuse.ndjson", Principals: []string{fmt.Sprint("user://", i)}}}}
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		New(nil).AddLoad(load, Lists{})
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	if few, many := cost(500), cost(2000); many > 6*few {
		t.Errorf("%d bytes for 500 and %d for 2,000", few, many)
	}
}

// TestTheCostFollowsTheChains counts the edges looked at, not the time. Every
// question a detector asks is asked of every agent. 800 agents that name 800
// each took 42 seconds.
func TestTheCostFollowsTheChains(t *testing.T) {
	shapes := map[string]func(i, j int) bool{
		"everybody names everybody":   func(i, j int) bool { return i != j },
		"everybody names those after": func(i, j int) bool { return i < j },
		"a line":                      func(i, j int) bool { return j == i+1 },
	}
	for name, names := range shapes {
		cost := func(n int) (steps, entries int) {
			var ids []*model.Identity
			for i := 0; i < n; i++ {
				id := &model.Identity{ID: fmt.Sprintf("%04d", i)}
				var chain []string
				for j := 0; j <= n; j++ {
					if j < n && names(i, j) {
						chain = append(chain, fmt.Sprintf("%04d", j))
						entries++
					}
					if len(chain) == 32 || j == n && len(chain) > 0 {
						id.OnBehalfOf = append(id.OnBehalfOf, model.Chain{Source: "tokenfuse", Principals: chain})
						chain = nil
					}
				}
				ids = append(ids, id)
			}
			ids[n-1].Permissions = []model.Permission{{Name: "o", Admin: true}}
			d := NewDelegations(ids)
			for _, id := range ids {
				r := d.From(id.ID)
				r.Depth()
				r.AdminDepth()
				r.Admins()
				r.Sources()
				r.SourcesTo(ids[n-1].ID)
			}
			return d.steps, entries
		}
		for _, n := range []int{100, 200} {
			steps, entries := cost(n)
			limit := 6 * n * entries // a few looks at every chain for each agent
			if name == "everybody names everybody" {
				limit = 12 * entries // one cycle: what one of them finds holds for all
			}
			if steps > limit {
				t.Errorf("%s, %d agents with %d entries: %d edges looked at, want at most %d", name, n, entries, steps, limit)
			}
		}
	}
}

// oneSourceWalk is the walk every release before this one did, over an identity
// with one chain: the array from its end, then on from the last principal added.
func oneSourceWalk(chains map[string][]string, start string) []string {
	seen, out := map[string]bool{start: true}, []string{start}
	for cur := start; cur != ""; {
		next := ""
		for i := len(chains[cur]) - 1; i >= 0; i-- {
			if p := chains[cur][i]; !seen[p] {
				seen[p], next = true, p
				out = append(out, p)
			}
		}
		cur = next
	}
	return out
}

// depthsByHand finds the depths of the first of n principals from their
// definition, with nothing shared with the code: two principals are in one cycle
// if each leads to the other, and a line is tried every way it can go.
func depthsByHand(n int, chains map[int][][]int, admin map[int]bool) (any, withAdmin int) {
	seen := map[int]bool{0: true}
	for again := true; again; {
		again = false
		for x := range chains {
			for _, c := range chains[x] {
				for _, p := range c {
					if seen[x] && !seen[p] {
						seen[p], again = true, true
					}
				}
			}
		}
	}
	leads := make([][]bool, n)
	for i := range leads {
		leads[i] = make([]bool, n)
	}
	for x := range chains {
		if !seen[x] {
			continue
		}
		for _, c := range chains[x] {
			at := x
			for i := len(c) - 1; i >= 0; i-- {
				leads[at][c[i]] = true
				at = c[i]
			}
		}
	}
	for k := range leads {
		for i := range leads {
			for j := range leads {
				leads[i][j] = leads[i][j] || leads[i][k] && leads[k][j]
			}
		}
	}
	same := func(a, b int) bool { return a == b || leads[a][b] && leads[b][a] }
	var try func(at int) (int, int)
	try = func(at int) (any, withAdmin int) {
		here, has := 0, false
		for p := 0; p < n; p++ {
			if same(at, p) && p != 0 {
				here++
				has = has || admin[p]
			}
		}
		next, nextAdmin := 0, 0
		for p := 0; p < n; p++ {
			if leads[at][p] && !same(at, p) {
				a, w := try(p)
				next, nextAdmin = max(next, a), max(nextAdmin, w)
			}
		}
		switch {
		case has:
			return here + next, here + next
		case nextAdmin > 0:
			return here + next, here + nextAdmin
		}
		return here + next, 0
	}
	return try(0)
}

// TestAnotherChainNeverTakesFromAWalk is the property the rest rests on, over
// random graphs small enough to be full of cycles: whatever one chain of each
// identity alone leads to, by this walk or by the one before it, is still
// reached, no less deep, with the others loaded, and the order of loading changes
// nothing. The depths are held to their definition on the way.
func TestAnotherChainNeverTakesFromAWalk(t *testing.T) {
	const n = 6
	r := rand.New(rand.NewSource(1)) // #nosec G404 -- a test's inputs, not a secret
	name := func(i int) string { return fmt.Sprint("n", i) }
	cyclic, grew, deep, admins := 0, 0, 0, 0
	for round := 0; round < 3000; round++ {
		admin := map[int]bool{r.Intn(n): true}
		chains := map[int][][]int{}
		first := map[string][]string{}
		var all, one []model.Identity
		for i := 0; i < n; i++ {
			perms := []model.Permission{}
			if admin[i] {
				perms = append(perms, model.Permission{Name: "o", Admin: true})
			}
			all = append(all, model.Identity{ID: name(i), Permissions: perms})
			one = append(one, model.Identity{ID: name(i), Permissions: perms})
			for k := r.Intn(3); k > 0; k-- {
				var c []int
				var ps []string
				for j := 0; j <= r.Intn(3); j++ {
					p := r.Intn(n)
					c, ps = append(c, p), append(ps, name(p))
				}
				chains[i] = append(chains[i], c)
				said := model.Identity{ID: name(i), OnBehalfOf: []model.Chain{{Source: []string{"agents", "tokenfuse"}[r.Intn(2)], Stream: []string{"", "x"}[r.Intn(2)], Principals: ps}}}
				all = append(all, said)
				if first[name(i)] == nil {
					first[name(i)] = ps
					one = append(one, said)
				}
			}
		}
		load := func(ids []model.Identity) *Store {
			g := New(nil)
			g.AddLoad(ids, Lists{})
			return g
		}
		g := load(all)
		r.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
		for i, other := range load(all).Identities() {
			if want := g.Identities()[i]; other.ID != want.ID || !reflect.DeepEqual(other.OnBehalfOf, want.OnBehalfOf) {
				t.Fatalf("round %d: %s has the chains %v in one order of loading and %v in another", round, want.ID, want.OnBehalfOf, other.OnBehalfOf)
			}
		}
		reach := from(g, "n0")
		got, inWalk := reach.Chain(), map[string]bool{}
		for _, id := range got {
			if inWalk[id] {
				t.Fatalf("round %d: %s is in the walk twice: %v", round, id, got)
			}
			inWalk[id] = true
		}
		depth, _ := reach.Depth()
		adminDepth, _ := reach.AdminDepth()
		if a, w := depthsByHand(n, chains, admin); depth != a || adminDepth != w {
			t.Fatalf("round %d: %v with admin %v: depth %d and to an admin %d, by hand %d and %d", round, chains, admin, depth, adminDepth, a, w)
		}
		if depth > len(got)-1 {
			t.Fatalf("round %d: depth %d with %d principals", round, depth, len(got)-1)
		}
		// Asked after another member of its cycle, an identity answers the same.
		shared := NewDelegations(g.Identities())
		for i := n - 1; i >= 0; i-- {
			a, b := shared.From(name(i)), from(g, name(i))
			ad, _ := a.Depth()
			bd, _ := b.Depth()
			aw, _ := a.AdminDepth()
			bw, _ := b.AdminDepth()
			if ad != bd || aw != bw || !reflect.DeepEqual(a.Chain(), b.Chain()) {
				t.Fatalf("round %d: %s answers %d, %d, %v after others and %d, %d, %v alone", round, name(i), ad, aw, a.Chain(), bd, bw, b.Chain())
			}
		}
		alone := from(load(one), "n0")
		old := oneSourceWalk(first, "n0")
		for _, id := range append(old, alone.Chain()...) {
			if !inWalk[id] {
				t.Fatalf("round %d: one chain each reaches %s, and with the others loaded nothing does: %v", round, id, got)
			}
		}
		d, _ := alone.Depth()
		w, _ := alone.AdminDepth()
		if d > depth || w > adminDepth || len(old)-1 > d {
			t.Fatalf("round %d: depth was %d, is %d and %d with one chain each and %d and %d with the others", round, len(old)-1, d, w, depth, adminDepth)
		}
		if len(old) < len(got) {
			grew++
		}
		if depth > adminDepth && adminDepth > 0 {
			admins++
		}
		if depth > 1 && depth < len(got)-1 {
			deep++
		}
		for _, id := range got[1:] {
			if slices.Contains(from(g, id).Chain()[1:], "n0") {
				cyclic++
			}
		}
	}
	if min(cyclic, grew, deep) < 100 || admins < 10 {
		t.Errorf("%d walks back to the start, %d the other chains added to, %d with a line shorter than the walk, %d with a longer line that has no admin: too few to say anything", cyclic, grew, deep, admins)
	}
}
