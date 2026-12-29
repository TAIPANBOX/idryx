package graph

import (
	"fmt"
	"math/rand"
	"reflect"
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

// TestDepthIsOfOneChain: depth is how far one chain goes, and not how many
// sources know the agent.
func TestDepthIsOfOneChain(t *testing.T) {
	depth := func(want int, words ...said) {
		t.Helper()
		if got := DelegationDepth(graphOf(words...).identities, "bot", nil); got != want {
			t.Errorf("%v: depth %d, want %d", words, got, want)
		}
	}
	depth(0, said{"agents", "bot", nil})
	depth(1, said{"agents", "bot", []string{"role:x"}})
	depth(1, said{"agents", "bot", []string{"role:x"}}, said{"wardryx", "bot", []string{"user://ann"}})
	depth(2, said{"agents", "bot", []string{"role:x"}}, said{"wardryx", "bot", []string{"user://ann", "lead"}})
	depth(2, said{"wardryx", "bot", []string{"lead"}}, said{"agents", "lead", []string{"role:x"}})
	// A cycle, and a chain that names its own agent or one principal twice.
	depth(2, said{"agents", "bot", []string{"a"}}, said{"wardryx", "a", []string{"b"}}, said{"tokenfuse", "b", []string{"a", "bot"}})
	depth(1, said{"wardryx", "bot", []string{"bot", "a", "a"}})

	// Counted for one principal, a longer chain that does not lead there is not.
	g := graphOf(said{"agents", "bot", []string{"role:x"}}, said{"wardryx", "bot", []string{"user://ann", "lead"}})
	if got := DelegationDepth(g.identities, "bot", func(p string) bool { return p == "role:x" }); got != 1 {
		t.Errorf("depth to role:x = %d, want 1: only the inventory's chain leads to it", got)
	}
}

func TestDelegationSourcesNamesEveryHopOfTheWay(t *testing.T) {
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
		"":            {"agents", "mockryx", "tokenfuse", "typryx", "wardryx"},
		"nobody":      {},
	} {
		if got := DelegationSources(g.identities, "bot", target); !reflect.DeepEqual(got, want) {
			t.Errorf("the way to %q rests on %v, want %v", target, got, want)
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

// TestAnotherSourceNeverTakesFromAWalk is the property the rest rests on, over
// random graphs small enough to be full of cycles: whatever one source alone
// leads to, by this walk or by the one before it, is still reached, no less
// deep, with the other sources loaded, and the order of loading changes nothing.
func TestAnotherSourceNeverTakesFromAWalk(t *testing.T) {
	r := rand.New(rand.NewSource(1)) // #nosec G404 -- a test's inputs, not a secret
	sources := []string{"agents", "tokenfuse", "wardryx"}
	cyclic, grew := 0, 0
	for round := 0; round < 3000; round++ {
		var words []said
		alone := map[string]map[string][]string{}
		for _, s := range sources {
			alone[s] = map[string][]string{}
			for n := 0; n < 5; n++ {
				if r.Intn(2) == 0 {
					continue
				}
				var ps []string
				for i := 0; i <= r.Intn(3); i++ {
					ps = append(ps, fmt.Sprint("n", r.Intn(5)))
				}
				id := fmt.Sprint("n", n)
				alone[s][id] = ps
				words = append(words, said{s, id, ps})
			}
		}
		all := graphOf(words...)
		r.Shuffle(len(words), func(i, j int) { words[i], words[j] = words[j], words[i] })
		for i, other := range graphOf(words...).Identities() {
			if want := all.Identities()[i]; other.ID != want.ID || !reflect.DeepEqual(other.OnBehalfOf, want.OnBehalfOf) {
				t.Fatalf("round %d: %s has the chains %v in one order of loading and %v in another", round, want.ID, want.OnBehalfOf, other.OnBehalfOf)
			}
		}
		got := all.DelegationChain("n0")
		reached := map[string]bool{}
		for _, id := range got {
			if reached[id] {
				t.Fatalf("round %d: %s is in the walk twice: %v", round, id, got)
			}
			reached[id] = true
		}
		depth := DelegationDepth(all.identities, "n0", nil)
		if depth > len(got)-1 {
			t.Fatalf("round %d: depth %d with %d principals", round, depth, len(got)-1)
		}
		for _, s := range sources {
			old := oneSourceWalk(alone[s], "n0")
			var mine []said
			for id, ps := range alone[s] {
				mine = append(mine, said{s, id, ps})
			}
			single := graphOf(mine...)
			for _, id := range append(old, single.DelegationChain("n0")...) {
				if !reached[id] {
					t.Fatalf("round %d: %s alone reaches %s, and with the others loaded nothing does: %v", round, s, id, got)
				}
			}
			if d := DelegationDepth(single.identities, "n0", nil); d > depth || len(old)-1 > d {
				t.Fatalf("round %d: %s: depth was %d, is %d alone and %d with the others", round, s, len(old)-1, d, depth)
			}
			if len(old) < len(got) {
				grew++
			}
		}
		for _, id := range got[1:] {
			for _, p := range all.DelegationChain(id)[1:] {
				if p == "n0" {
					cyclic++
				}
			}
		}
	}
	if cyclic < 1000 || grew < 1000 {
		t.Errorf("%d walks back to the start and %d walks another source added to: too few to say anything", cyclic, grew)
	}
}
