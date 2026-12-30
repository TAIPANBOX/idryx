package model

import (
	"cmp"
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
	"skills": true, passport: true,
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
// Undeclared, CalledAgentBy, and the owner, the runtime, the parent, the
// attestation and the time of creation with SaidBy. Both stores and the bus loader
// go by it, and nothing else sets those fields of an identity that is there already.
//
// The better rank decides, whatever was read first: the bus calls every agent_id
// an agent, and when the last word counted one line on it turned a shadow MCP
// server into an agent and an IAM user into nobody's. Between two sources of one
// rank the name decides, in the order of stream.Order. A source that described the
// identity before may correct itself. What is not better only fills a type nobody
// gave.
//
// Who calls it an agent is kept beside the type, a word for each file of each
// source, and the agent detectors go by those words.
//
// The result does not depend on the order, because an inventory always gives a
// type and the bus gives one type only, that of an agent, or none.
func (i *Identity) Attribute(said Identity) {
	i.CalledAgentBy = replaceWords(i.CalledAgentBy, said)
	i.settle(said)
	was, is := i.rank(), said.rank()
	better := is < was || is == was && said.Source <= i.Source
	if said.Type != IdentityHuman && (better || i.Type == IdentityHuman) {
		i.Type = said.Type
	}
	if better {
		i.Source, i.Undeclared = said.Source, is == Undeclared
	}
}

// Word is one file of one source that calls an identity an agent. A Passport's is
// of the source "passport".
type Word struct {
	// Source and Stream are those of a Chain: the stream is the bus file, empty for
	// an inventory and where a database did not record it.
	Source, Stream string
	// Undeclared marks a bus file nothing declares.
	Undeclared bool
}

func (w Word) file() file { return file{w.Source, w.Stream} }

// words are those of a description. A loader that has no file to name leaves them
// out, and the type then says the same.
func (i *Identity) words() []Word {
	if len(i.CalledAgentBy) == 0 && i.Type == IdentityAgent {
		return []Word{{Source: i.Source, Undeclared: i.Undeclared}}
	}
	return i.CalledAgentBy
}

// replaceWords puts what said calls the identity in place of what the same files
// said before, as Replace does for chains. An inventory describes an identity in
// full, so one that no longer calls it an agent takes its own word back; a bus file
// clears nothing by silence. A word whose file nobody recorded goes once a file of
// the same source says it.
func replaceWords(have []Word, said Identity) []Word {
	load := said.words()
	again := map[file]bool{}
	if OffBus(said.Source) {
		again[file{said.Source, ""}] = true
	}
	for _, w := range load {
		again[w.file()], again[file{w.Source, ""}] = true, true
	}
	out := slices.DeleteFunc(slices.Clone(have), func(w Word) bool { return again[w.file()] })
	out = append(out, load...)
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(a, b Word) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Stream, b.Stream))
	})
	return out
}

// TypeByWord gives an identity of no type and no source the type of an agent, by the
// best source that calls it one. Such an identity is left where an operator removes
// the source its type was by (graph.RemoveSource): what the others say stays true.
func (i *Identity) TypeByWord() {
	if i.Source != "" || i.Type != IdentityHuman || len(i.CalledAgentBy) == 0 {
		return
	}
	best := slices.MinFunc(i.CalledAgentBy, func(a, b Word) int {
		return cmp.Or(cmp.Compare(Rank(a.Source, a.Undeclared), Rank(b.Source, b.Undeclared)), cmp.Compare(a.Source, b.Source))
	})
	i.Type, i.Source, i.Undeclared = IdentityAgent, best.Source, best.Undeclared
}

// vouches reports whether a word of source makes an identity a known one. A skill-scan
// report names its agent by --agent or AGENT_PASSPORT_ID, which is the process's own
// word (agent-passport SPEC 3.3): it says whose the skills are, and not that anybody
// declared the agent.
func vouches(source string) bool { return strings.ToLower(source) != "skills" }

// Known reports whether somebody an operator chose to believe names the identity: an
// inventory, a Passport or a declared stream by describing it, or a log by an event in
// it. That a row is there says nothing: a file nothing declares makes one, and the
// statement that removes what the file said leaves it, and its events, with no source.
// Every event of a bus file has a source, and its file, if declared, has described the
// identity too; one of a log has none.
//
// The limit: 1.4.2 and earlier stored an event of the bus with no source as well, and a
// word of an earlier release has no file (graph.UnownedWords), which TypeByWord may
// give back as the source. Such a row counts as known until its source is loaded again,
// and where the file is gone, until the operator removes it. The other way round every
// claim of such an agent would be a finding between the upgrade and that load.
func (i *Identity) Known() bool {
	return i.Source != "" && !i.Undeclared && vouches(i.Source) ||
		slices.ContainsFunc(i.CalledAgentBy, func(w Word) bool {
			return !w.Undeclared && vouches(w.Source) && (w.Stream != "" || OffBus(w.Source))
		}) ||
		slices.ContainsFunc(i.Events, func(e Event) bool { return e.Source == "" })
}

// InPassport reports whether a Passport describes the identity, whichever source
// its type is by.
func (i *Identity) InPassport() bool {
	return i.Source == passport || slices.ContainsFunc(i.CalledAgentBy, func(w Word) bool { return w.Source == passport })
}

// OnlyUndeclared names, for a line a person reads, who calls the identity an agent
// when that is nobody but files nothing declares, and is empty otherwise.
func (i *Identity) OnlyUndeclared() string {
	if len(i.CalledAgentBy) == 0 || slices.ContainsFunc(i.CalledAgentBy, func(w Word) bool { return !w.Undeclared }) {
		return ""
	}
	first, last := i.CalledAgentBy[0], i.CalledAgentBy[len(i.CalledAgentBy)-1]
	name := Chain{Source: first.Source, Undeclared: true}.Named()
	if last.Source != first.Source {
		name += " and others of its kind"
	}
	return name
}

// The names of the fields SaidBy is kept for.
const (
	FieldOwner       = "owner"
	FieldRuntime     = "runtime"
	FieldParent      = "parent"
	FieldAttestation = "attestation"
	FieldCreated     = "created"
)

// fieldRank is the order of the sources for those fields. A Passport comes first:
// it is layered onto whatever inventory built the graph, whichever was read last.
func fieldRank(source string) int {
	switch source {
	case passport:
		return Inventory - 1
	case "":
		return unsaid
	}
	return Rank(source, false)
}

// settle takes those fields from said by fieldRank, and by name between two
// sources of one rank. One that said leaves empty is not said: it takes nothing
// away.
func (i *Identity) settle(said Identity) {
	takes := func(field string, given bool) bool {
		by, was := said.SaidBy[field], i.SaidBy[field]
		if by == "" {
			by = said.Source
		}
		is, before := fieldRank(by), fieldRank(was)
		if !given || is > before || is == before && by > was {
			return false
		}
		if by != was {
			next := maps.Clone(i.SaidBy) // the map may be shared with a copy of i
			if next == nil {
				next = map[string]string{}
			}
			next[field] = by
			i.SaidBy = next
		}
		return true
	}
	for _, f := range []struct {
		name string
		to   *string
		give string
	}{
		{FieldOwner, &i.Owner, said.Owner},
		{FieldRuntime, &i.Runtime, said.Runtime},
		{FieldParent, &i.Parent, said.Parent},
		{FieldAttestation, &i.Attestation, said.Attestation},
	} {
		if takes(f.name, f.give != "") {
			*f.to = f.give
		}
	}
	if takes(FieldCreated, !said.Created.IsZero()) {
		i.Created = said.Created
	}
}
