// Package graph holds the identity graph. Phase 0/1 use an in-memory Store; a
// Postgres-backed implementation can satisfy the same Reader interface later
// without touching detectors.
package graph

import (
	"slices"
	"sort"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// Reader is the read surface detectors depend on. Any backend (in-memory,
// Postgres) that returns identities with chronological events satisfies it.
type Reader interface {
	// Identities returns all identities, each with events in chronological order.
	Identities() []*model.Identity
}

// Store is an in-memory collection of identities and their events.
type Store struct {
	privileged map[string]bool
	identities map[string]*model.Identity
	seenEvents map[model.Event]bool // whether any copy of it was proven
	proven     map[string]bool      // identities with a copy proven after the first
}

// New returns a Store. The privileged set marks identities whose anomalies are
// treated as higher severity (and which the new-device detector watches).
func New(privileged map[string]bool) *Store {
	return &Store{
		privileged: privileged,
		identities: make(map[string]*model.Identity),
		seenEvents: make(map[model.Event]bool),
		proven:     make(map[string]bool),
	}
}

// AddEvent records an event, creating the identity if needed. Re-adding an
// event identical in every field (the natural key: identity, time, type, and
// every other recorded detail) is a no-op, so replaying a source file (e.g.
// `idryx load --source okta okta.json` run twice, or the same file named in
// --load more than once) cannot double-count events and inflate threshold
// detectors like mfa_fatigue. model.Event has only comparable fields, so it
// can be used directly as a set key.
//
// The time is first reduced to what Postgres keeps of it, a UTC instant to the
// microsecond. A time.Time also carries an offset, and the same line parsed
// twice from "+02:00" gives two values that are not ==, so a replayed file was
// counted twice here and once over --db.
//
// Two copies of which one is proven (model.Event.Proven) are one proven event.
func (s *Store) AddEvent(e model.Event) {
	e.Time = e.Time.Truncate(time.Microsecond).UTC()
	key := e
	key.Proven = false
	if was, seen := s.seenEvents[key]; seen {
		if e.Proven && !was {
			s.seenEvents[key], s.proven[e.IdentityID] = true, true
		}
		return
	}
	s.seenEvents[key] = e.Proven
	id := s.ensure(e.IdentityID)
	id.Events = append(id.Events, e)
}

// AddIdentity merges a fully-described identity (e.g. an NHI from an IAM
// connector) into the graph. Metadata fields are filled in; events from other
// sources on the same ID are preserved, and permissions are unioned by name
// (see mergePermissions) rather than appended, so re-ingesting one inventory
// cannot double a grant. It is a load of one: see AddLoad for its chains.
func (s *Store) AddIdentity(in model.Identity) {
	s.AddLoad([]model.Identity{in}, Lists{})
}

// AddLoad merges the identities one load describes. Within a load every chain
// is kept, however many lines and files it came from. The load as a whole takes
// the place of what the same files of the same sources said before of the
// identities it names a chain for, which is how a chain is withdrawn. Of lists,
// Chain counts here: the source names its chains in full, so an identity it
// describes without one has none from it any more.
//
// The skills a load names for an agent take the place of all that were named for it
// before: one source has a word on them, and a skill that was fixed or taken away
// has to go. A load that names none leaves them, and so does one whose latest scan of
// the agent is older than the one held: an old clean report takes no finding away.
func (s *Store) AddLoad(load []model.Identity, lists Lists) {
	chains := map[string]*model.ChainSet{}
	skills := map[string][]model.Skill{}
	for _, in := range load {
		s.merge(in)
		if len(in.Skills) > 0 {
			skills[in.ID] = append(skills[in.ID], in.Skills...)
		}
		if len(in.OnBehalfOf) == 0 {
			continue
		}
		if chains[in.ID] == nil {
			chains[in.ID] = &model.ChainSet{}
		}
		chains[in.ID].Add(in.OnBehalfOf...)
	}
	for _, in := range load {
		if id := s.ensure(in.ID); lists.Chain && chains[in.ID] == nil {
			id.OnBehalfOf = slices.DeleteFunc(id.OnBehalfOf, func(c model.Chain) bool { return c.Source == in.Source && c.Stream == "" })
		}
	}
	for of, all := range skills {
		if id := s.ensure(of); !olderScan(all, id.Skills) {
			id.Skills = model.SortSkills(all)
		}
	}
	for of, set := range chains {
		id := s.ensure(of)
		id.OnBehalfOf = model.Replace(id.OnBehalfOf, set.Sorted())
	}
}

// olderScan reports whether the skills a load names are of an older scan than those held.
func olderScan(load, held []model.Skill) bool {
	return model.NewestScan(load).Before(model.NewestScan(held))
}

func (s *Store) merge(in model.Identity) {
	id := s.ensure(in.ID)
	id.Attribute(in)
	if in.LastUsed.After(id.LastUsed) {
		id.LastUsed = in.LastUsed
	}
	if in.Privileged {
		id.Privileged = true
	}
	if len(in.DeclaredModels) > 0 {
		id.DeclaredModels = append([]model.DeclaredModel(nil), in.DeclaredModels...)
	}
	if in.Shadow {
		id.Shadow = true
	}
	id.Permissions = mergePermissions(id.Permissions, in.Permissions)
	id.Events = append(id.Events, in.Events...)
}

// mergePermissions unions in into existing by permission name, appending a name
// not seen before and folding a repeat into the entry already there. This is
// the inventory-side half of the rule AddEvent holds for events: replaying a
// source file (the same file named in --load more than once, or two connectors
// describing the same identity) cannot inflate what a detector counts. It
// matters most to least_privilege, which reports "N/M granted permissions
// unused" and names each unused grant straight to an operator: an unconditional
// append doubled the M and printed every unused grant twice. The Postgres
// backend already had this property from its UNIQUE (identity_id, name) index
// and the ON CONFLICT upsert in IngestIdentities; the in-memory Store was the
// remaining half.
func mergePermissions(existing, in []model.Permission) []model.Permission {
	if len(in) == 0 {
		return existing
	}
	at := make(map[string]int, len(existing)+len(in))
	for i, p := range existing {
		if _, seen := at[p.Name]; !seen {
			at[p.Name] = i
		}
	}
	for _, p := range in {
		i, seen := at[p.Name]
		if !seen {
			at[p.Name] = len(existing)
			existing = append(existing, p)
			continue
		}
		existing[i] = mergePermission(existing[i], p)
	}
	return existing
}

// mergePermission folds one report of a grant into another, field by field, by
// the same rules AddIdentity applies one scope up to the identity's own fields:
// booleans OR (like Privileged and Shadow), and a non-empty string wins while
// an empty one never clears (like Source, Owner, Runtime and Attestation). For
// an identity-security tool that direction is the safe one. An observation that
// a grant is admin-equivalent, or that it was exercised, is positive evidence
// somebody saw something; a later source reporting neither has usually not
// contradicted it, only failed to look, and letting that erase the earlier
// finding would silently turn a used admin grant back into an unused ordinary
// one in the operator's report.
func mergePermission(dst, in model.Permission) model.Permission {
	dst.Admin = dst.Admin || in.Admin
	dst.Used = dst.Used || in.Used
	if in.ARN != "" {
		dst.ARN = in.ARN
	}
	dst.Actions = unionActions(dst.Actions, in.Actions)
	return dst
}

// unionActions folds two reports of the same grant's action strings, keeping
// first-seen order and dropping repeats.
//
// Union rather than last-wins, because model.Permission documents that "an
// empty Actions never means 'allows nothing'": it means the source had no way
// to say. A managed policy whose document was not in the export and the same
// policy read from an inline document are two reports of one grant, one of
// them blind. Letting the blind one overwrite the sighted one would delete
// evidence, and privilege_escalation reads exactly this field to decide
// whether a grant allows iam:PassRole. That is the same direction Admin and
// Used take one line up: positive evidence accumulates, an absent observation
// never clears a present one.
func unionActions(dst, in []string) []string {
	if len(in) == 0 {
		return dst
	}
	if len(dst) == 0 {
		return append([]string(nil), in...)
	}
	seen := make(map[string]bool, len(dst)+len(in))
	for _, a := range dst {
		seen[a] = true
	}
	for _, a := range in {
		if seen[a] {
			continue
		}
		seen[a] = true
		dst = append(dst, a)
	}
	return dst
}

// MarkPrivileged folds an operator-supplied privileged set into a graph that
// already exists. New(privileged) covers the case where the set is known
// before anything is ingested; this covers the case where it is not, which is
// every Postgres snapshot: the graph comes back from the database already
// populated, and the CLI's --privileged set has to reach it afterwards or it
// reaches nothing at all. Ten detectors raise severity for a privileged
// identity, so a set that is accepted and dropped produces systematically
// under-ranked findings with nothing saying why.
//
// It marks identities already in the graph and remembers the set for any
// created later, matching New's behaviour. An identity named in the set but
// absent from the graph is NOT invented: --privileged says which identities
// matter more, not which exist.
func (s *Store) MarkPrivileged(privileged map[string]bool) {
	if len(privileged) == 0 {
		return
	}
	if s.privileged == nil {
		s.privileged = make(map[string]bool, len(privileged))
	}
	for id, p := range privileged {
		if !p {
			continue
		}
		s.privileged[id] = true
		if node, ok := s.identities[id]; ok {
			node.Privileged = true
		}
	}
}

// ensure returns the identity for id, creating it (with the privileged flag
// applied) if absent.
func (s *Store) ensure(id string) *model.Identity {
	got, ok := s.identities[id]
	if !ok {
		got = &model.Identity{ID: id, Privileged: s.privileged[id]}
		s.identities[id] = got
	}
	return got
}

// Identities returns all identities sorted by ID, each with events sorted by
// time. Sorting here gives detectors a stable chronological view.
func (s *Store) Identities() []*model.Identity {
	out := make([]*model.Identity, 0, len(s.identities))
	for _, id := range s.identities {
		if s.proven[id.ID] {
			for i := range id.Events {
				key := id.Events[i]
				key.Proven = false
				id.Events[i].Proven = id.Events[i].Proven || s.seenEvents[key]
			}
			delete(s.proven, id.ID)
		}
		sort.SliceStable(id.Events, func(i, j int) bool {
			return id.Events[i].Time.Before(id.Events[j].Time)
		})
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
