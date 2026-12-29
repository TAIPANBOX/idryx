package model

import (
	"testing"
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
			out.Agent = out.Agent || w.Type == IdentityAgent
			out.Passport = out.Passport || w.Source == "passport"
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
		return out
	}
	orders := 0
	var walk func(got Identity, done []Identity, left []Identity)
	walk = func(got Identity, done, left []Identity) {
		orders++
		w := want(done)
		if got.Type != w.Type || got.Source != w.Source || got.Undeclared != w.Undeclared || got.Agent != w.Agent || got.Passport != w.Passport {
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
