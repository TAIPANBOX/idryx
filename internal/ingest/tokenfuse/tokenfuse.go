// Package tokenfuse ingests agent-event NDJSON: one shared envelope shape,
// taipanbox.dev/agent-event (agent-passport SPEC §6), written by every
// producer on the agent-event bus (TokenFuse, Wardryx, Mockryx, Verdryx, and
// any future emitter). It is a hybrid connector: unlike the single-purpose
// event or inventory sources, it produces both agent/human identities (from
// agent_id and on_behalf_of) and behavioral events in one pass, since the
// two live in the same envelope. Parsing is strictly deterministic and
// read-only: it never mutates anything, and a malformed line never aborts
// the run (it is counted in Report and the rest of the file is still
// processed), per the spec's forward-compatibility rule (§6.1, §7).
//
// The package kept the name "tokenfuse" for backward compatibility (it began
// as a TokenFuse-only connector, before Wardryx/Mockryx/Verdryx joined the
// same bus), but Parse and Load are fully generic: every identity's and
// every event's Source is read from the envelope's own `source` field,
// never assumed from whichever --load prefix selected this loader. cmd/idryx's
// --load tokenfuse:/wardryx:/mockryx:/verdryx: prefixes all resolve to this
// same connector for exactly that reason (see populate() and
// agentBusSources in cmd/idryx/main.go): the parsing is identical, so a
// TokenFuse file loaded via --load wardryx:<path> by mistake still comes
// out labeled "tokenfuse" (from its own envelopes), and a Wardryx file
// loaded via --load tokenfuse:<path> still comes out labeled "wardryx".
// Nothing here special-cases any one producer name.
package tokenfuse

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/chain"
	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	"github.com/TAIPANBOX/agent-stack-go/v2/passport"
	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// knownTypes is the subset of the SPEC §6.2 registry that idryx names in code,
// rather than the bus as a whole. The map values equal their keys by
// construction (model.EventType is a string type whose constants match the wire
// values verbatim); the map exists so callers can name these types without
// stringly-typed literals scattered around, and so Report can tell a type idryx
// reasons about from one it merely carries. A type from a producer nothing here
// reasons about (wardryx's policy_deny, mockryx's sim_finding, verdryx's
// quality_drift) is never in this map by design: it falls through the same
// generic, tolerant path as an unrecognized type below, carried through as a
// model.EventType(string), never dropped and never an error.
//
// scopyx's two joined the map when a detector started reading them
// (unrouted_egress, which needs to tell a refusal from a fetch). Before that
// they were carried through correctly and counted as unknown on every load,
// which is what this map is for: the count means "outside what idryx names",
// and a type a detector reads is inside it.
var knownTypes = map[string]model.EventType{
	"budget_exhausted": model.EventBudgetExhausted,
	"sustained_loop":   model.EventSustainedLoop,
	"spend_spike":      model.EventSpendSpike,
	"fanout_explosion": model.EventFanoutExplosion,
	"breaker_tripped":  model.EventBreakerTripped,
	"dlp_block":        model.EventDLPBlock,
	"taint_block":      model.EventTaintBlock,
	"mcp_drift":        model.EventMCPDrift,
	"web_fetch":        model.EventWebFetch,
	"web_blocked":      model.EventWebBlocked,
}

// Report summarizes one Parse or Load call: how many lines were read, how
// many were malformed and skipped, which event types fell outside the
// v0.1 registry (still ingested, just tallied for visibility), and the
// state of the stream's SPEC 6.5 prev_hash integrity chain.
type Report struct {
	Lines        int
	Malformed    int
	UnknownTypes map[string]int
	Chain        Chain
	// Sources tallies each source this ingest carried: how many of its events
	// were ingested, and how many of those carry a type a detector reads (a
	// type in knownTypes). A source none of whose events is read is one no
	// detector reads, and UnreadSources names it.
	Sources map[string]SourceTally

	// ForeignSource counts well-formed events whose `source` the file they
	// were read from may not carry. They are NOT ingested: no identity, no
	// event, nothing in the graph carries the source they claimed. Beside
	// Malformed on purpose, and for the same reason (SECURITY.md invariant 3):
	// a connector reading attacker-influenced input must not drop a record
	// without a caller-visible count of what it dropped.
	ForeignSource int
	// Foreign names the (file, claimed source) pairs behind that count, sorted
	// and bounded at maxForeignPairs; the count above is always the whole.
	Foreign []Foreign
	// TooLong counts events whose on_behalf_of is longer than agent-passport SPEC
	// 5.1 allows. The event is ingested, and so is every principal in it.
	TooLong int
	// Cut lists the agents with a chain whose order was not kept, too long or past
	// model.MaxChains distinct ones in one file. Who such an agent reaches is known
	// in full, and the depth is at least what is found.
	Cut []string
	// OwnLevels counts the risk levels idryx wrote itself, which are read and not
	// ingested: a summary of its findings is no observation of an agent.
	OwnLevels int
	// UnknownStream counts events read from a file whose stem nothing
	// declares, the line claiming the stem itself. They ARE ingested (a plane
	// this build has not heard of must not go unseen) and counted, because
	// trusting a stream in silence is the other way to be wrong.
	UnknownStream int
	// Unknown names those files, sorted and bounded like Foreign.
	Unknown []UnknownFile
	// Incomplete names the files whose scan stopped before their end, which is
	// what a line longer than maxLine does. Every line after it is neither
	// ingested nor counted, so no other number here can show it, and a file cut
	// at its first line looks exactly like an empty one.
	Incomplete []string
	// Files is what each file contributed, in the order they were read. The
	// counts above are of the whole load, and a load of several files has to
	// say which of them had nothing in it and whose lines were refused.
	Files []FileTally
}

// FileTally is what one file contributed to a Report.
type FileTally struct {
	File string
	// Producer is the source the file speaks for when it is empty (see
	// stream.Policy.Producer), and Declared whether its stream is a known one.
	Producer string
	Declared bool
	// May is every source a known stream may carry, sorted: what the file lost may
	// be of any of them.
	May []string
	// Lines is how many non-blank lines were read, and Refused how many of them
	// were not ingested: malformed, or claiming a source the file may not carry.
	Lines, Refused int
	// Ahead is how many of the ingested lines are dated further ahead of the clock
	// than model.MaxAhead.
	Ahead int
	// Sources is whose events were ingested from it, sorted, and Newest the time of
	// each one's newest event that is not Ahead.
	Sources []string
	Newest  map[string]time.Time
}

// SourceTally is what one source contributed to a Report.
type SourceTally struct {
	// Events is how many of the source's events were ingested.
	Events int
	// Read is how many of them carry an event type in knownTypes.
	Read int
}

// Foreign is one (file, claimed source) pair whose events were refused.
type Foreign struct {
	File, Stem string
	// Claimed is the `source` the events carried, exactly as written.
	// Attacker-influenced text: a caller that prints it must keep it on one
	// line.
	Claimed string
	Count   int
	// Allowed is what the file may carry, sorted.
	Allowed []string
}

// UnknownFile is one file of an undeclared stream that was read.
type UnknownFile struct {
	File, Stem string
	Count      int
}

// maxForeignPairs bounds the pairs a Report names. A producer minting a new
// claimed source per line cannot make a Report the size of its log; the
// ForeignSource count stays whole.
const maxForeignPairs = 64

// now is the clock a record is found to be ahead of.
var now = time.Now

// maxLine is the longest line the reader takes. A longer one ends the scan of
// its file, and Report.Incomplete says so.
const maxLine = 4 * 1024 * 1024

// ChainBreak is one genuine prev_hash violation: an event whose prev_hash is
// present and does not match the hash of the event on the line before it. It
// carries the file and the 1-based PHYSICAL line number (blank lines
// included, so `sed -n '<line>p' <file>` shows the offending record), because
// a line number without a file means nothing when Load read a glob.
type ChainBreak struct {
	File     string
	Line     int
	Expected string // the hash of the preceding event, i.e. what prev_hash should have been
	Found    string // what the line actually carried
}

// Chain is the verdict of the SPEC 6.5 prev_hash check over the stream, run
// on every ingest by agent-stack-go's own event.VerifyChain (invariant 3:
// the shared module is the single source of the wire types, and of the
// hashing rule with them).
//
// The three states an operator has to be able to tell apart are all
// representable here, which is the whole point of the type:
//
//   - Verified && Present() && Intact(): the log was checked and holds.
//   - Verified && !Present(): checked, and the producer maintains no chain,
//     so nothing about tampering is known either way. prev_hash is optional
//     per spec, so this is legal and common, and it is NOT a clean bill of
//     health.
//   - !Verified: nobody checked. Only possible on a Report that never went
//     through Parse/Load.
type Chain struct {
	// Verified reports that the check ran over the whole stream.
	Verified bool
	// Chained is the number of events whose prev_hash matched the event on
	// the line before them.
	Chained int
	// Heads is the number of events carrying no prev_hash: one for the
	// stream head, plus one per legal restart (SPEC 6.5 keeps prev_hash
	// optional, so a producer that could not resume its chain after a
	// process restart is within the spec). A restart is never a break.
	Heads int
	// Unverifiable holds the physical line numbers of events whose prev_hash
	// could not be checked because there was nothing checkable before them:
	// the stream opens mid-chain (a rotated segment), or the preceding line
	// was malformed. Reported, never accused of being a break.
	Unverifiable []int
	// Breaks holds the genuine mismatches.
	Breaks []ChainBreak
}

// Present reports whether the stream carries a prev_hash chain at all. A
// stream of chain heads only (no event referencing another) carries none.
func (c Chain) Present() bool {
	return c.Chained > 0 || len(c.Unverifiable) > 0 || len(c.Breaks) > 0
}

// Intact reports whether the chain was checked and no genuine break was
// found. It is deliberately false on an unverified Report: silence must
// never read as a clean bill of health.
func (c Chain) Intact() bool { return c.Verified && len(c.Breaks) == 0 }

func newReport() Report {
	return Report{UnknownTypes: map[string]int{}, Sources: map[string]SourceTally{}}
}

// UnreadSources lists, sorted, the sources this ingest carried none of whose
// events a detector reads: each has ingested events, and none of them is a
// type in knownTypes. A source read in one file of a load is read for the
// whole load.
func (r Report) UnreadSources() []string {
	var out []string
	for s, t := range r.Sources {
		if t.Events > 0 && t.Read == 0 {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// maxNamed bounds how many names one list in StderrSummary shows, and
// maxNameShown how many bytes of one name, before it is quoted.
const (
	maxNamed     = 8
	maxNameShown = 64
)

// StderrSummary is the body of the one stderr line an agent-event-bus ingest
// earns from its own counts, after the caller's "idryx: <source> <path>:"
// prefix, or "" when there is nothing to say. It names the malformed lines,
// the event types no detector reads and the sources no detector reads. Those
// are ingested as they are (carried through, counted, never dropped), so the
// line says exactly that and never calls a registered type unknown.
func StderrSummary(rep Report) string {
	var parts []string
	if len(rep.Incomplete) > 0 {
		names := make([]string, len(rep.Incomplete))
		for i, f := range rep.Incomplete {
			names[i] = filepath.Base(f)
		}
		parts = append(parts, fmt.Sprintf("%d file(s) NOT read to the end, and nothing after the line that stopped the reader was ingested: %s",
			len(names), namesList(names)))
	}
	if rep.Malformed > 0 {
		parts = append(parts, fmt.Sprintf("%d line(s) read, %d malformed", rep.Lines, rep.Malformed))
	}
	if rep.OwnLevels > 0 {
		parts = append(parts, fmt.Sprintf("%d risk level(s) idryx wrote itself, not ingested", rep.OwnLevels))
	}
	ahead := 0
	for _, f := range rep.Files {
		ahead += f.Ahead
	}
	if ahead > 0 {
		parts = append(parts, fmt.Sprintf("%d line(s) dated more than %v ahead of this clock, which no detector with a window counts", ahead, model.MaxAhead))
	}
	if rep.TooLong > 0 {
		parts = append(parts, fmt.Sprintf("%d line(s) with an on_behalf_of of more than %d entries, which agent-passport SPEC 5.1 forbids: every principal was taken, the order was not",
			rep.TooLong, chain.MaxDepth))
	}
	if len(rep.Cut) > 0 {
		parts = append(parts, fmt.Sprintf("%d agent(s) whose delegation depth is AT LEAST what is shown, by a chain that long or by more than %d distinct ones in one file: %s",
			len(rep.Cut), model.MaxChains, namesList(rep.Cut)))
	}
	if len(rep.UnknownTypes) > 0 {
		types := make([]string, 0, len(rep.UnknownTypes))
		for t := range rep.UnknownTypes {
			types = append(types, t)
		}
		sort.Strings(types)
		parts = append(parts, fmt.Sprintf("%d event type(s) no idryx detector reads, ingested as they are: %s",
			len(types), namesList(types)))
	}
	if srcs := rep.UnreadSources(); len(srcs) > 0 {
		parts = append(parts, fmt.Sprintf("%d source(s) no idryx detector reads, ingested as they are: %s",
			len(srcs), namesList(srcs)))
	}
	return strings.Join(parts, "; ")
}

// namesList quotes the first maxNamed of names, which are sorted already, and
// says how many it did not show. A producer wrote these words: each is cut and
// then escaped by %q, so nothing in one can break the line it is printed on.
func namesList(names []string) string {
	shown := names
	if len(shown) > maxNamed {
		shown = shown[:maxNamed]
	}
	quoted := make([]string, len(shown))
	for i, n := range shown {
		if len(n) > maxNameShown {
			n = n[:maxNameShown] + "..."
		}
		quoted[i] = strconv.QuoteToASCII(n)
	}
	out := strings.Join(quoted, ", ")
	if rest := len(names) - len(shown); rest > 0 {
		out += fmt.Sprintf(" +%d more", rest)
	}
	return out
}

func (r *Report) merge(o Report) {
	r.Lines += o.Lines
	r.Malformed += o.Malformed
	for t, n := range o.UnknownTypes {
		r.UnknownTypes[t] += n
	}
	for s, t := range o.Sources {
		cur := r.Sources[s]
		cur.Events += t.Events
		cur.Read += t.Read
		r.Sources[s] = cur
	}
	r.Chain.merge(o.Chain)
	r.ForeignSource += o.ForeignSource
	r.TooLong += o.TooLong
	r.OwnLevels += o.OwnLevels
	r.UnknownStream += o.UnknownStream
	r.Incomplete = append(r.Incomplete, o.Incomplete...)
	r.Files = append(r.Files, o.Files...)
	if room := maxForeignPairs - len(r.Foreign); room > 0 {
		if len(o.Foreign) < room {
			room = len(o.Foreign)
		}
		r.Foreign = append(r.Foreign, o.Foreign[:room]...)
	}
	if room := maxForeignPairs - len(r.Unknown); room > 0 {
		if len(o.Unknown) < room {
			room = len(o.Unknown)
		}
		r.Unknown = append(r.Unknown, o.Unknown[:room]...)
	}
}

// merge folds one file's chain verdict into an aggregate over several files.
// Verified is an AND: an aggregate is only "checked" if every file in it was.
func (c *Chain) merge(o Chain) {
	c.Verified = c.Verified && o.Verified
	c.Chained += o.Chained
	c.Heads += o.Heads
	c.Unverifiable = append(c.Unverifiable, o.Unverifiable...)
	c.Breaks = append(c.Breaks, o.Breaks...)
}

// verifyChain runs the shared module's SPEC 6.5 verifier over one stream and
// maps its report onto Chain, stamping file onto every break.
//
// It is a second pass over the same bytes, on purpose: the hashing rule
// lives in agent-stack-go and re-implementing it inline in Parse's own loop
// would put a second copy of the wire contract in this repository, which is
// exactly the drift AGENTS.md invariant 3 exists to prevent.
func verifyChain(data []byte, file string) Chain {
	rep, err := event.VerifyChain(bytes.NewReader(data))
	if err != nil {
		// The only error VerifyChain returns is the scanner's, on a line
		// longer than its 4 MiB buffer. Parse's own scanner has the same
		// limit (maxLine) and stops there too, so the honest answer is
		// "this stream was not fully checked". Report.Incomplete names the file.
		return Chain{Verified: false}
	}
	c := Chain{
		Verified:     true,
		Chained:      rep.Chained,
		Heads:        len(rep.HeadLines),
		Unverifiable: rep.Unverifiable,
	}
	for _, b := range rep.Breaks {
		c.Breaks = append(c.Breaks, ChainBreak{
			File:     file,
			Line:     b.Line,
			Expected: b.Expected,
			Found:    b.Found,
		})
	}
	return c
}

// Parse decodes one NDJSON blob of taipanbox.dev/agent-event envelopes
// (agent-stack-go/event registers v0.1, v0.2 and v1.0, and v0.3 for a claimed
// subject; its Unmarshal checks only that the schema field is present, so the
// value is not checked here) into identities and behavioral events.
//
//   - Each event with an agent_id not seen earlier in this blob yields an
//     Identity{Type: IdentityAgent, ID: agent_id, Source: env.Source}. The
//     Source always comes from the envelope's own `source` field (e.g.
//     "tokenfuse", "wardryx", "mockryx", "verdryx"); Parse never assumes or
//     hardcodes which producer wrote the file.
//   - Every on_behalf_of entry becomes part of that agent's delegation chain
//     from that source (model.Identity.OnBehalfOf, agent-passport SPEC §5),
//     and every distinct chain is kept, in order up to model.MaxChains and
//     principal by principal past it (model.ChainSet). Entries with the
//     user:// scheme also create an IdentityHuman identity (ID = the URI,
//     Source = env.Source) the first time they're seen, when not already
//     produced.
//   - Every well-formed line also yields a model.Event, also carrying
//     Source = env.Source, so it feeds the graph's normal behavioral
//     pipeline (baselines, detectors). Types in the tokenfuse v0.1/v0.2
//     registry (§6.2) map to their named model.EventType constant; any
//     other type, whether an unrecognized tokenfuse type or a type from a
//     different bus producer entirely, is carried through as-is
//     (model.EventType is just a string, so this is tolerant by
//     construction, never an error).
//
// A line that isn't valid JSON, or is missing a required envelope field
// (schema, ts, source, type, agent_id, per SPEC §6.1 and
// agentstack/event.Unmarshal), or has an unparseable ts, is counted in
// Report.Malformed and skipped; it never aborts the rest of the file.
//
// Every stream is also checked against the SPEC §6.5 prev_hash integrity
// chain, and the verdict is returned in Report.Chain. A broken chain does
// NOT stop the ingest and does not drop a single event: see the reasoning
// on Chain and in cmd/idryx's reportTokenFuse. Idryx exists to notice
// tampering, and refusing to ingest a stream that shows evidence of it
// would hand an attacker a way to delete every finding in the file by
// editing one line of it.
//
// Parse is handed bytes and no file, so it has no stream to check a claimed
// source against and applies no stream rule: every well-formed line is
// ingested as the source it names. The door for a file is [Load], which does
// apply it, and nothing that reads a file should call Parse instead.
func Parse(data []byte) ([]model.Identity, []model.Event, Report) {
	return parse(data, "", nil)
}

// parse is Parse with the file name the data came from, so a chain break
// can name it, and with the policy that decides which sources that file may
// carry. A nil policy applies no stream rule, which is what a caller with only
// bytes gets.
//
// The chain is verified over the whole file as written, BEFORE any line is
// refused: a refused line is still part of what the file says, and a chain
// check that skipped it would hide the edit that made it foreign.
func parse(data []byte, file string, pol *stream.Policy) ([]model.Identity, []model.Event, Report) {
	rep := newReport()
	rep.Chain = verifyChain(data, file)
	// The stem decides what the file may carry. What it said before is replaced by
	// its whole name: tokenfuse.log is another file than tokenfuse.ndjson.
	stem, name := "", ""
	if file != "" {
		stem, name = stream.Stem(file), filepath.Base(file)
	}
	latest, ahead, newest := now().Add(model.MaxAhead), 0, map[string]time.Time{}
	foreign := map[string]*Foreign{}
	unknown := map[string]*UnknownFile{}
	agentAt := map[string]int{} // agent id -> its place in identities
	chains := map[string]*model.ChainSet{}
	humanAt := map[string]int{}
	var identities []model.Identity
	var events []model.Event

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		rep.Lines++

		env, err := event.Unmarshal(line)
		if err != nil {
			rep.Malformed++
			continue
		}
		// event.Unmarshal only checks that ts is non-empty; the RFC3339
		// shape check stays here, unchanged from before.
		ts, err := time.Parse(time.RFC3339, env.TS)
		if err != nil {
			rep.Malformed++
			continue
		}

		// The source an event claims is checked against the file it sits in,
		// AFTER it parsed and BEFORE it can create an identity or an event. A
		// refused line is counted and ingested as nothing: the identity graph
		// is what idryx reasons over, and an event that claims a plane it does
		// not belong to must not put a node or a behaviour into it.
		undeclared, declared := false, false
		if pol != nil {
			switch pol.Check(stem, env.Source) {
			case stream.Foreign:
				rep.ForeignSource++
				key := file + "\x00" + env.Source
				if f, ok := foreign[key]; ok {
					f.Count++
				} else if len(foreign) < maxForeignPairs {
					foreign[key] = &Foreign{File: file, Stem: stem, Claimed: env.Source, Count: 1, Allowed: pol.AllowedFor(stem)}
				}
				continue
			case stream.AllowedUnknownStem:
				undeclared = true
				rep.UnknownStream++
				if u, ok := unknown[file]; ok {
					u.Count++
				} else if len(unknown) < maxForeignPairs {
					unknown[file] = &UnknownFile{File: file, Stem: stem, Count: 1}
				}
			case stream.Allowed:
				declared = true
			}
		}

		// Its own level read back would keep an agent in the graph that every
		// source has dropped, and give the next level a reason of idryx's making.
		if env.Source == "idryx" && env.Type == "agent_risk" {
			rep.OwnLevels++
			continue
		}

		said := model.Identity{Source: env.Source, Undeclared: undeclared}
		if i, seen := agentAt[env.AgentID]; seen {
			// The first line about an agent does not decide whose word it is: a
			// file may carry several sources, and a glob several files.
			said.Type = identities[i].Type
			if said.Type == model.IdentityAgent {
				said.CalledAgentBy = []model.Word{{Source: env.Source, Stream: name, Undeclared: undeclared}}
			}
			identities[i].Attribute(said)
		} else {
			agentAt[env.AgentID] = len(identities)
			// A CLAIMED subject is not typed as an established agent, and the
			// same string arriving by two doors is why this branch exists.
			//
			// agent-passport SPEC 3.3 made `claimed:agent://...` a wire form on
			// 2026-08-10, so this connector started meeting it. The sensor
			// creates the same id through graph.AddEvent, where the type stays
			// unset; this loop was creating it as a governed agent. One id, two
			// kinds of node, decided by which door it came through.
			//
			// What that cost: `bom_incomplete` and `orphaned_nhi` select on the
			// type, so idryx reading its OWN journal back reported a missing
			// owner, runtime and attestation for a name nobody issued, and no
			// mapped owner for a name a process wrote about itself. An
			// Agent-BOM cannot be incomplete for something that was never
			// issued.
			//
			// It is still INGESTED, on purpose. A claim on the bus is a real
			// observation somebody made, and the id is byte-identical to the
			// sensor's, so the two merge into one node and the claim-family
			// detectors reason over it. What it must not do is arrive dressed
			// as an identity the organisation established.
			kind := model.IdentityAgent
			if passport.IsClaimedSubject(env.AgentID) {
				kind = model.IdentityType("")
			}
			// The source is from the envelope's own field, never a hardcoded
			// literal (review finding L3): a wardryx/mockryx/verdryx file must
			// not come out mislabeled "tokenfuse".
			said.ID, said.Type = env.AgentID, kind
			if kind == model.IdentityAgent {
				said.CalledAgentBy = []model.Word{{Source: env.Source, Stream: name, Undeclared: undeclared}}
			}
			identities = append(identities, said)
		}

		// Every distinct chain the file names for the agent: an agent acts for
		// one user in one request and for another in the next, and keeping one
		// of them let whoever wrote a line choose which. An event with none says
		// nothing about who the agent acts for.
		//
		// A chain longer than the SPEC allows gives its principals and not its
		// order (model.ChainSet). The line stands: dropping it would let whoever
		// can make a chain long hide the agent and what it did.
		if chains[env.AgentID] == nil {
			chains[env.AgentID] = &model.ChainSet{}
		}
		chains[env.AgentID].Add(model.Chain{Source: env.Source, Stream: name, Undeclared: undeclared, Principals: env.OnBehalfOf})
		if len(env.OnBehalfOf) > chain.MaxDepth {
			rep.TooLong++
		}

		// Human principals named in the chain become their own identity the
		// first time they're seen, when not already produced elsewhere.
		for _, p := range env.OnBehalfOf {
			if !strings.HasPrefix(p, "user://") {
				continue
			}
			human := model.Identity{ID: p, Type: model.IdentityHuman, Source: env.Source, Undeclared: undeclared}
			if i, seen := humanAt[p]; seen {
				identities[i].Attribute(human)
				continue
			}
			humanAt[p] = len(identities)
			identities = append(identities, human)
		}

		evType, known := knownTypes[env.Type]
		if !known {
			evType = model.EventType(env.Type) // generic: pass the raw type through, never error
			rep.UnknownTypes[env.Type]++
		}
		tally := rep.Sources[env.Source]
		tally.Events++
		if known {
			tally.Read++
		}
		rep.Sources[env.Source] = tally
		if ts.After(latest) {
			ahead++
		} else if ts.After(newest[env.Source]) {
			newest[env.Source] = ts
		}
		events = append(events, model.Event{
			Time:       ts,
			IdentityID: env.AgentID,
			Type:       evType,
			Severity:   env.Severity,
			// From the envelope's own field, same fix as the identities
			// above: lets events from several bus producers mix correctly
			// on one agent's Events slice (e.g. tokenfuse spend events
			// alongside wardryx policy events for the same agent_id).
			Source: env.Source,
			Proven: declared && proven(env, line),
		})
	}
	for agent, set := range chains {
		identities[agentAt[agent]].OnBehalfOf = set.Sorted()
	}
	if sc.Err() != nil {
		rep.Incomplete = append(rep.Incomplete, file)
	}
	tally := FileTally{File: file, Lines: rep.Lines, Refused: rep.Malformed + rep.ForeignSource, Ahead: ahead, Newest: newest}
	if pol != nil {
		if tally.Producer, tally.Declared = pol.Producer(stem); tally.Declared {
			tally.May = pol.AllowedFor(stem)
		}
	}
	for source := range rep.Sources {
		tally.Sources = append(tally.Sources, source)
	}
	sort.Strings(tally.Sources)
	rep.Files = append(rep.Files, tally)
	rep.Cut = cutAgents(identities)
	for _, f := range foreign {
		rep.Foreign = append(rep.Foreign, *f)
	}
	sort.Slice(rep.Foreign, func(i, j int) bool {
		if rep.Foreign[i].File != rep.Foreign[j].File {
			return rep.Foreign[i].File < rep.Foreign[j].File
		}
		return rep.Foreign[i].Claimed < rep.Foreign[j].Claimed
	})
	for _, u := range unknown {
		rep.Unknown = append(rep.Unknown, *u)
	}
	sort.Slice(rep.Unknown, func(i, j int) bool { return rep.Unknown[i].File < rep.Unknown[j].File })
	return identities, events, rep
}

// Load reads one or more NDJSON files matching pathOrGlob — a single file
// path or a glob pattern such as "data/*.ndjson" — and parses each with
// Parse, aggregating identities, events, and the report. Files are processed
// in sorted-path order for a deterministic result; an agent or human seen in
// an earlier file is not re-emitted as a new identity by a later one, and the
// delegation chains the later file names join those it has. Load
// only returns an error for I/O failures (bad glob pattern, unreadable
// file); content problems are tolerated per Parse's contract and surfaced in
// the returned Report instead.
//
// Each file's prev_hash chain is verified on its own and the verdicts are
// merged: line numbers are per-file, which is why every ChainBreak carries
// the file it was found in. Two files are two chains, so the second file
// starting a fresh chain is a head, not a break.
func Load(pathOrGlob string) ([]model.Identity, []model.Event, Report, error) {
	return LoadWith(pathOrGlob, stream.Default())
}

// LoadWith is Load with the policy that decides which sources each file may
// carry: the convention, the measured exceptions, and whatever the operator
// declared (see `internal/ingest/stream`). Each file is checked by its OWN
// name, so a glob over a bus directory refuses a foreign line in one file and
// keeps the same source's line in the file that is its own.
func LoadWith(pathOrGlob string, policy stream.Policy) ([]model.Identity, []model.Event, Report, error) {
	matches, err := filepath.Glob(pathOrGlob)
	if err != nil {
		return nil, nil, Report{}, fmt.Errorf("tokenfuse: bad glob %q: %w", pathOrGlob, err)
	}
	if len(matches) == 0 {
		// Not a glob (or a glob that matched nothing): try it as a literal
		// path so a missing file still produces a clear I/O error.
		matches = []string{pathOrGlob}
	}
	sort.Strings(matches)

	rep := newReport()
	// The aggregate starts as checked and each file ANDs its own verdict in
	// (Chain.merge). An aggregate over zero files cannot happen here: a glob
	// that matches nothing falls back to the literal path above, and an
	// unreadable file returns before any merge.
	rep.Chain.Verified = true
	type node struct {
		kind model.IdentityType
		id   string
	}
	at := map[node]int{} // where in identities a node already is
	chains := map[int]*model.ChainSet{}
	var identities []model.Identity
	var events []model.Event

	for _, path := range matches {
		data, err := os.ReadFile(path) // #nosec G304 -- path is an operator-supplied CLI argument/glob, not untrusted input
		if err != nil {
			return nil, nil, Report{}, fmt.Errorf("tokenfuse: read %s: %w", path, err)
		}
		ids, evs, r := parse(data, path, &policy)
		for _, id := range ids {
			i, seen := at[node{id.Type, id.ID}]
			if !seen {
				i = len(identities)
				at[node{id.Type, id.ID}] = i
				identities = append(identities, id)
				chains[i] = &model.ChainSet{}
			}
			identities[i].Attribute(id)
			// An earlier file does not know who this file's producer says it acts
			// for.
			chains[i].Add(id.OnBehalfOf...)
		}
		events = append(events, evs...)
		rep.merge(r)
	}
	for i, set := range chains {
		identities[i].OnBehalfOf = set.Sorted()
	}
	rep.Cut = cutAgents(identities)
	return identities, events, rep, nil
}

// cutAgents lists, sorted, the agents with a chain whose order was not kept.
func cutAgents(identities []model.Identity) []string {
	var out []string
	for _, id := range identities {
		if slices.ContainsFunc(id.OnBehalfOf, func(c model.Chain) bool { return c.Cut }) {
			out = append(out, id.ID)
		}
	}
	sort.Strings(out)
	return out
}
