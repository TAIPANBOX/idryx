package model

import (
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
