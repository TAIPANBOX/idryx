package model

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// TestWhoseWordAnIdentityIsDoesNotDependOnTheOrder goes over every order of every
// word the loaders give.
func TestWhoseWordAnIdentityIsDoesNotDependOnTheOrder(t *testing.T) {
	words := []Identity{
		{Source: "mcp", Type: IdentityMCPServer},
		{Source: "passport", Type: IdentityAgent},
		{Source: "tokenfuse"}, // a principal, or a claimed subject
		{Source: "wardryx", Type: IdentityAgent},
		{Source: "000", Undeclared: true, Type: IdentityAgent},
		{Source: "zz", Undeclared: true},
		{}, // a log
	}
	want := func(in []Identity) Identity { // from the definition: the least by rank and name
		var best, out Identity
		has := false
		for _, w := range in {
			if w.Type == IdentityAgent {
				out.CalledAgentBy = append(out.CalledAgentBy, Word{Source: w.Source, Undeclared: w.Undeclared})
			}
			if w.Source != "" && (!has || w.rank() < best.rank() || w.rank() == best.rank() && w.Source < best.Source) {
				best, has = w, true
			}
			if w.Type != "" && out.Type == "" {
				out.Type = w.Type // the bus has one type to give
			}
		}
		out.Source, out.Undeclared = best.Source, best.Undeclared
		if best.Type != "" {
			out.Type = best.Type
		}
		slices.SortFunc(out.CalledAgentBy, func(a, b Word) int { return strings.Compare(a.Source, b.Source) })
		return out
	}
	orders := 0
	var walk func(got Identity, done []Identity, left []Identity)
	walk = func(got Identity, done, left []Identity) {
		orders++
		w := want(done)
		if got.Type != w.Type || got.Source != w.Source || got.Undeclared != w.Undeclared || !slices.Equal(got.CalledAgentBy, w.CalledAgentBy) {
			t.Fatalf("%+v:\n got %+v\nwant %+v", done, got, w)
		}
		for i := range left {
			next := got
			next.Attribute(left[i])
			walk(next, append(done[:len(done):len(done)], left[i]), append(left[:i:i], left[i+1:]...))
		}
	}
	walk(Identity{}, nil, words)
	if orders != 13700 { // every order of every part of seven
		t.Errorf("%d orders, want 13700", orders)
	}
}

// TestASourceMayCorrectItself, and nothing below it may.
func TestASourceMayCorrectItself(t *testing.T) {
	id := Identity{Source: "mcp", Type: IdentityMCPServer}
	id.Attribute(Identity{Source: "mcp", Type: IdentityServiceAccount})
	if id.Type != IdentityServiceAccount {
		t.Errorf("the same source again: %s, want what it says now", id.Type)
	}
	id.Attribute(Identity{Source: "aws", Type: IdentityAgent}) // a bus name before "mcp" in the alphabet
	if id.Type != IdentityServiceAccount || id.Source != "mcp" {
		t.Errorf("after a declared stream: %s by %s", id.Type, id.Source)
	}
	id = Identity{Source: "zz", Undeclared: true, Type: IdentityAgent}
	id.Attribute(Identity{Source: "zz", Type: IdentityAgent})
	if id.Undeclared {
		t.Error("a stream the operator has declared since is still undeclared")
	}
	id.Attribute(Identity{Source: "Agents", Undeclared: true, Type: IdentityAgent})
	if id.Undeclared || id.Source != "Agents" {
		t.Errorf("an inventory's name in another case: %+v", id)
	}
}

// TestAFileReplacesOnlyItsOwnWord: a load of a file says anew whether it calls an
// identity an agent, and leaves alone what every other file said.
func TestAFileReplacesOnlyItsOwnWord(t *testing.T) {
	word := func(source, stream string, undeclared bool) Word { return Word{source, stream, undeclared} }
	bus := func(w ...Word) Identity {
		return Identity{Source: w[0].Source, Undeclared: w[0].Undeclared, Type: IdentityAgent, CalledAgentBy: w}
	}
	id := Identity{Source: "aws_iam", Type: IdentityServiceAccount, CalledAgentBy: []Word{word("wardryx", "", false)}}
	for _, step := range []struct {
		name string
		said Identity
		want []Word
	}{
		{"another source", bus(word("000", "000.ndjson", true)), []Word{word("000", "000.ndjson", true), word("wardryx", "", false)}},
		{"a file of the source whose file nobody recorded", bus(word("wardryx", "wardryx.ndjson", false)), []Word{word("000", "000.ndjson", true), word("wardryx", "wardryx.ndjson", false)}},
		{"a second file of it", bus(word("wardryx", "old.ndjson", false)), []Word{word("000", "000.ndjson", true), word("wardryx", "old.ndjson", false), word("wardryx", "wardryx.ndjson", false)}},
		{"a file declared since", bus(word("000", "000.ndjson", false)), []Word{word("000", "000.ndjson", false), word("wardryx", "old.ndjson", false), word("wardryx", "wardryx.ndjson", false)}},
		{"an inventory", Identity{Source: "agents", Type: IdentityAgent}, []Word{word("000", "000.ndjson", false), word("agents", "", false), word("wardryx", "old.ndjson", false), word("wardryx", "wardryx.ndjson", false)}},
		{"the inventory again, and it is no agent now", Identity{Source: "agents", Type: IdentityServiceAccount}, []Word{word("000", "000.ndjson", false), word("wardryx", "old.ndjson", false), word("wardryx", "wardryx.ndjson", false)}},
		{"the bus, which names it and calls it nothing", Identity{Source: "wardryx"}, []Word{word("000", "000.ndjson", false), word("wardryx", "old.ndjson", false), word("wardryx", "wardryx.ndjson", false)}},
	} {
		if id.Attribute(step.said); !slices.Equal(id.CalledAgentBy, step.want) {
			t.Errorf("after %s: %v, want %v", step.name, id.CalledAgentBy, step.want)
		}
	}
}

// TestWhoseWordAnOwnerIs: a source may correct its own word and no worse one, an
// empty field says nothing, and two copies of an identity share nothing.
func TestWhoseWordAnOwnerIs(t *testing.T) {
	first := time.Unix(1, 0)
	id := Identity{Owner: "old"} // stored by a release that kept no source
	for _, step := range []struct{ source, owner, want, by string }{
		{"mcp", "", "old", ""},
		{"mcp", "m", "m", "mcp"},
		{"mcp", "m2", "m2", "mcp"},
		{"agents", "a", "a", "agents"},
		{"mcp", "m", "a", "agents"},
		{"passport", "p", "p", "passport"},
		{"agents", "a", "p", "passport"},
		{"passport", "", "p", "passport"},
	} {
		id.Attribute(Identity{Source: step.source, Owner: step.owner})
		if id.Owner != step.want || id.SaidBy[FieldOwner] != step.by {
			t.Errorf("after %s said %q: %q by %q, want %q by %q", step.source, step.owner, id.Owner, id.SaidBy[FieldOwner], step.want, step.by)
		}
	}
	id.Attribute(Identity{Source: "mcp", Created: first.Add(time.Hour)})
	other := id
	other.Attribute(Identity{Source: "agents", Created: first})
	id.Attribute(Identity{Source: "zz", Created: first})
	if !other.Created.Equal(first) || other.SaidBy[FieldCreated] != "agents" || !id.Created.Equal(first.Add(time.Hour)) || id.SaidBy[FieldCreated] != "mcp" {
		t.Errorf("created: %v by %v in the copy, %v by %v", other.Created, other.SaidBy, id.Created, id.SaidBy)
	}
}

// TestWhoAloneCallsItAnAgentIsNamedSafely: whoever writes on the bus picks the name.
func TestWhoAloneCallsItAnAgentIsNamedSafely(t *testing.T) {
	for _, c := range []struct {
		words []Word
		want  string
	}{
		{nil, ""},
		{[]Word{{Source: "a", Undeclared: true}, {Source: "b"}}, ""},
		{[]Word{{Source: "a b", Stream: "1", Undeclared: true}, {Source: "a b", Stream: "2", Undeclared: true}}, `"a b" (undeclared stream)`},
		{[]Word{{Source: "a", Undeclared: true}, {Source: "b", Undeclared: true}}, "a (undeclared stream) and others of its kind"},
	} {
		if got := (&Identity{CalledAgentBy: c.words}).OnlyUndeclared(); got != c.want {
			t.Errorf("%v: %q, want %q", c.words, got, c.want)
		}
	}
}

// TestAnIdentityWhoseTypeWasRemovedIsWhatTheRestSay: the best source that still calls
// it an agent gives the type, and one that has a type keeps it.
func TestAnIdentityWhoseTypeWasRemovedIsWhatTheRestSay(t *testing.T) {
	words := []Word{{Source: "000", Undeclared: true}, {Source: "wardryx", Stream: "w.ndjson"}, {Source: "zz"}}
	for _, c := range []struct {
		is   Identity
		want string
	}{
		{Identity{CalledAgentBy: words}, "agent by wardryx"},
		{Identity{CalledAgentBy: words[:1]}, "agent by 000 (least)"},
		{Identity{CalledAgentBy: append([]Word{{Source: "passport"}}, words...)}, "agent by passport"},
		{Identity{}, " by "},
		{Identity{Type: IdentityMCPServer, Source: "mcp", CalledAgentBy: words}, "mcp_server by mcp"},
	} {
		is := c.is
		is.TypeByWord()
		got := string(is.Type) + " by " + is.Source
		if is.Undeclared {
			got += " (least)"
		}
		if got != c.want {
			t.Errorf("%v: %s, want %s", c.is.CalledAgentBy, got, c.want)
		}
	}
}

// TestOnlyAPositiveWordMakesAnIdentityKnown: a row, or what a file nothing declares
// left of itself, is nobody's word.
func TestOnlyAPositiveWordMakesAnIdentityKnown(t *testing.T) {
	for name, c := range map[string]struct {
		is   Identity
		want bool
	}{
		"nothing":                           {Identity{}, false},
		"an inventory":                      {Identity{Source: "okta"}, true},
		"a declared stream":                 {Identity{Source: "wardryx", Type: IdentityAgent}, true},
		"an undeclared file":                {Identity{Source: "zz", Undeclared: true, Type: IdentityAgent}, false},
		"its events once it was removed":    {Identity{Events: []Event{{Source: "zz"}}}, false},
		"a log":                             {Identity{Events: []Event{{Source: "zz"}, {}}}, true},
		"a declared file beside an old row": {Identity{Source: "aa", Undeclared: true, CalledAgentBy: []Word{{Source: "aa"}, {Source: "wardryx", Stream: "wardryx.ndjson"}}}, true},
		"a Passport beside an old row":      {Identity{Source: "aa", Undeclared: true, CalledAgentBy: []Word{{Source: "passport"}}}, true},
		"a word of an earlier release":      {Identity{Source: "aa", Undeclared: true, CalledAgentBy: []Word{{Source: "aa"}}}, false},
		"an undeclared word":                {Identity{Source: "aa", Undeclared: true, CalledAgentBy: []Word{{Source: "zz", Stream: "zz.ndjson", Undeclared: true}}}, false},
	} {
		if got := c.is.Known(); got != c.want {
			t.Errorf("%s: known %v, want %v", name, got, c.want)
		}
	}
}
