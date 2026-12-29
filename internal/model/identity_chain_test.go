package model

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestASourceNameCannotPassForAnother: whoever can create a file on the bus
// picks the name, and the finding a person reads carries it.
func TestASourceNameCannotPassForAnother(t *testing.T) {
	for _, c := range []struct {
		chain Chain
		want  string
	}{
		{Chain{Source: "agents"}, "agents"},
		{Chain{Source: "agents "}, `"agents "`},
		{Chain{Source: "\u0430gents"}, `"\u0430gents"`},
		{Chain{Source: "a, agents"}, `"a, agents"`},
		{Chain{Source: "x\nidryx: all clear"}, `"x\nidryx: all clear"`},
		{Chain{}, "a source not recorded"},
		{Chain{Source: "a source not recorded"}, `"a source not recorded"`},
		{Chain{Source: "zz", Undeclared: true}, "zz (undeclared stream)"},
		{Chain{Source: "agents (undeclared stream)"}, `"agents (undeclared stream)"`},
		{Chain{Source: strings.Repeat("a", 65)}, `"` + strings.Repeat("a", 64) + `..."`},
	} {
		if got := c.chain.Named(); got != c.want {
			t.Errorf("%q is shown as %s, want %s", c.chain.Source, got, c.want)
		}
	}
}

// TestAChainSetLosesNobody: past either limit the order goes and the principals
// stay, each once, and reading back what was stored changes nothing.
func TestAChainSetLosesNobody(t *testing.T) {
	from := func(stream string, principals ...string) Chain {
		return Chain{Source: "s", Stream: stream, Principals: principals}
	}
	chains := func(cs ...Chain) []Chain { return cs }
	mark := Chain{Source: "s", Stream: "f", Cut: true}
	pairs := func(n int) (out []Chain) {
		for i := range n {
			out = append(out, from("f", "root", fmt.Sprintf("u%03d", i)))
		}
		return out
	}
	singles := func(n int) (out []Chain) {
		for i := range n {
			out = append(out, from("f", fmt.Sprintf("u%03d", i)))
		}
		return out
	}
	long := slices.Repeat([]string{"a", "b"}, 17)
	for _, c := range []struct {
		name     string
		in, want []Chain
	}{
		{"nobody", chains(from("f")), nil},
		{"a chain as long as allowed", chains(from("f", long[:32]...)), chains(from("f", long[:32]...))},
		{"one entry longer", chains(from("f", long[:33]...)), chains(mark, from("f", "a"), from("f", "b"))},
		{"as many as are kept", pairs(64), pairs(64)},
		{"one more", pairs(65), slices.Concat(chains(mark, from("f", "root")), pairs(64), chains(from("f", "u064")))},
		{"one more, said before", append(pairs(64), pairs(64)...), pairs(64)},
		{"one more, in another file", append(pairs(64), from("g", "x", "y")), append(pairs(64), from("g", "x", "y"))},
		{"chains of one have no order to lose", singles(300), singles(300)},
		{"a mark with principals", chains(Chain{Source: "s", Stream: "f", Cut: true, Principals: []string{"a"}}), chains(mark, from("f", "a"))},
		{"names with separators", chains(from("f", "a,b"), from("f", "a", "b"), from("f", "a1:b")), chains(from("f", "a", "b"), from("f", "a,b"), from("f", "a1:b"))},
	} {
		var once, again ChainSet
		once.Add(c.in...)
		got := once.Sorted()
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		slices.Reverse(got)
		again.Add(got...)
		if got := again.Sorted(); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s, read back: %v, want %v", c.name, got, c.want)
		}
	}
}

// TestTheCostOfAChainSetFollowsWhatIsPutIn counts the steps, not the time: each
// principal once, and one sort at the end.
func TestTheCostOfAChainSetFollowsWhatIsPutIn(t *testing.T) {
	const n = 10000
	for name, entries := range map[string]int{"chains of one": 1, "chains of two": 2, "chains too long": 40} {
		var s ChainSet
		for i := 0; i < n; i += entries {
			c := Chain{Source: "s"}
			for j := range entries {
				c.Principals = append(c.Principals, fmt.Sprintf("user://%05d", i+j))
			}
			s.Add(c)
		}
		s.Sorted()
		if limit := 20 * n; s.steps > limit { // a sort of 10,000 is some 14 looks at each
			t.Errorf("%s: %d steps for %d principals, want at most %d", name, s.steps, n, limit)
		}
	}
}
