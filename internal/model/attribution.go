package model

import (
	"maps"
	"slices"
	"strings"
)

// offBus are the sources idryx reads by a loader of their own: inventories, logs
// and passports. They are never on the bus, so no bus file may carry their
// names, not one nothing declares and not one an operator declares. An
// inventory is trusted to say an identity has no grants left, and its name in
// source_loads says that somebody read it; a co-tenant that could speak it would
// have both. The names are held equal to what the command line accepts by
// TestEverySourceOfTheCommandLineIsOnTheBusOrOffIt in cmd/idryx.
var offBus = map[string]bool{
	"okta": true, "entra": true, "cloudtrail": true, "egress": true,
	"aws_iam": true, "gcp_iam": true, "azure": true, "agents": true, "mcp": true,
	passport: true,
}

const passport = "passport"

// OffBus reports whether source is the name of something that is not read from
// the bus. The case does not matter: a reader would not tell the two apart.
func OffBus(source string) bool { return offBus[strings.ToLower(source)] }

// OffBusNames is every such name, for a check that goes over all of them.
func OffBusNames() []string { return slices.Sorted(maps.Keys(offBus)) }

// The ranks of whose word something is, the best first.
const (
	Inventory  = iota // what the operator's own inventory declares
	Declared          // a stream of the bus somebody declared, or one not recorded
	Undeclared        // a file on the bus nothing declares
	unsaid            // nobody's: an identity known from a log or as a name alone
)

// Rank tells whose word something is, by the source that said it and by whether
// it came in a file nothing declares.
func Rank(source string, undeclared bool) int {
	switch {
	case OffBus(source):
		return Inventory
	case undeclared:
		return Undeclared
	}
	return Declared
}

func (i *Identity) rank() int {
	if i.Source == "" {
		return unsaid
	}
	return Rank(i.Source, i.Undeclared)
}

// Attribute is the one rule of what an identity is and whose word that is: it
// takes said, another description of the same identity, and settles Type, Source,
// Undeclared, Agent and Passport. Both stores and the bus loader go by it, and nothing
// else sets those fields of an identity that is there already.
//
// The better rank decides, whatever was read first: the bus calls every agent_id
// an agent, and when the last word counted one line on it turned a shadow MCP
// server into an agent and an IAM user into nobody's. Between two sources of one
// rank the name decides, in the order of stream.Order. A source that described the
// identity before may correct itself. What is not better only fills a type nobody
// gave.
//
// That a source calls it an agent, and that a Passport describes it, are facts
// beside the type and are never lost: the agent detectors go by them.
//
// The result does not depend on the order, because an inventory always gives a
// type and the bus gives one type only, that of an agent, or none.
func (i *Identity) Attribute(said Identity) {
	i.Agent = i.IsAgent() || said.IsAgent()
	i.Passport = i.Passport || said.Passport || i.Source == passport || said.Source == passport
	was, is := i.rank(), said.rank()
	better := is < was || is == was && said.Source <= i.Source
	if said.Type != IdentityHuman && (better || i.Type == IdentityHuman) {
		i.Type = said.Type
	}
	if better {
		i.Source, i.Undeclared = said.Source, is == Undeclared
	}
}
