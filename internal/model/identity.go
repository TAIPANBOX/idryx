// Package model defines the core data types of the idryx identity graph.
package model

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// EventType is the normalized kind of an identity event.
type EventType string

const (
	EventLogin        EventType = "login"
	EventMFAChallenge EventType = "mfa_challenge"
	EventEgress       EventType = "egress"
	EventOther        EventType = "other"

	// TokenFuse behavioral event types (agent-passport SPEC §6.2, source
	// "tokenfuse"). Values match the wire `type` field verbatim so the
	// tokenfuse connector can pass raw types straight through unchanged.
	EventBudgetExhausted EventType = "budget_exhausted"
	EventSustainedLoop   EventType = "sustained_loop"
	EventSpendSpike      EventType = "spend_spike"
	EventFanoutExplosion EventType = "fanout_explosion"
	EventBreakerTripped  EventType = "breaker_tripped"
	EventDLPBlock        EventType = "dlp_block"
	EventTaintBlock      EventType = "taint_block"
	EventMCPDrift        EventType = "mcp_drift"

	// The web-egress plane's own two types (agent-passport SPEC §6.2, source
	// "scopyx"). One per fetch that happened and one per fetch that was
	// refused, and the pair is the whole record of what an agent was routed
	// through an enforcement point to reach.
	//
	// Values match the wire `type` field verbatim, like the tokenfuse block
	// above, so the bus connector passes them through unchanged.
	EventWebFetch   EventType = "web_fetch"
	EventWebBlocked EventType = "web_blocked"
)

// Event is a single normalized observation about an identity, produced by a
// source connector (e.g. the Okta System Log).
type Event struct {
	Time       time.Time
	IdentityID string // normalized actor, e.g. email
	Type       EventType
	Outcome    string // SUCCESS | FAILURE | DENY
	IP         string
	City       string
	Country    string
	Lat        float64
	Lon        float64
	Device     string // user agent or device fingerprint
	Resource   string // destination host/service for egress events (e.g. api.openai.com)

	// Severity is the producer-assigned severity for sources whose events
	// carry one (agent-passport SPEC §6.1: info|low|medium|high|critical,
	// e.g. tokenfuse). Empty for sources without the concept (Okta, Entra,
	// CloudTrail, egress) — the zero value leaves all existing connectors
	// and detectors untouched.
	Severity string

	// Source is the agent-event bus producer that emitted this event:
	// tokenfuse, wardryx, mockryx, verdryx, or any future emitter on the
	// shared taipanbox.dev/agent-event bus (agent-passport SPEC §6.3),
	// taken verbatim from the envelope's own `source` field, never a
	// hardcoded literal. Several bus producers can emit events for the same
	// agent identity, so this is recorded per event, not just once on the
	// Identity: Identity.Source recognizes only one connector name at a
	// time, but an agent's Events slice can legitimately mix tokenfuse
	// spend events with wardryx policy events with verdryx quality events,
	// all attached to the same identity node. Empty for sources without the
	// concept (Okta, Entra, CloudTrail, egress); the zero value leaves all
	// existing connectors and detectors untouched.
	Source string

	// Proven says that the plane that wrote the event had checked a credential of
	// the identity it names, so that the name is not the caller's word. Which events
	// those are is for the bus loader to know (internal/ingest/tokenfuse). It is not
	// part of what makes two events one.
	Proven bool
}

// IdentityType distinguishes humans from non-human identities (NHIs) and, in
// later phases, agents. Defaulting to the zero value keeps existing ITDR code
// (which only ever dealt with humans) working unchanged.
type IdentityType string

const (
	IdentityHuman          IdentityType = ""                // default: human user
	IdentityServiceAccount IdentityType = "service_account" // IAM user/role, GCP SA, etc.
	IdentityKey            IdentityType = "key"             // access key / credential
	IdentityAgent          IdentityType = "agent"           // AI agent (Phase 5)
	IdentityMCPServer      IdentityType = "mcp_server"      // MCP server exposing tools to agents
)

// Permission is a single granted capability on an NHI (e.g. an attached IAM
// policy, an admin-equivalent grant, or an agent tool/scope).
type Permission struct {
	Name  string // policy, grant, or tool name
	Admin bool   // grants admin-equivalent access
	Used  bool   // whether this grant has been observed in use (when usage data exists)

	// Actions are the cloud action strings this grant actually allows, when
	// the connector can know them: read out of an AWS policy document
	// (inline, or a customer-managed policy's default version), or derived
	// from the documented contents of a GCP predefined role or an Azure
	// built-in role. They are lowercased and normalized to the provider's own
	// spelling ("iam:passrole", "iam.serviceaccounts.actas",
	// "microsoft.authorization/roleassignments/write"), which is the shape
	// the privilege_escalation detector matches on.
	//
	// They hang off the grant that allows them and are deliberately NOT
	// permissions in their own right: least_privilege lists unused permission
	// NAMES to an operator and remediation generates Terraform from them, so
	// an action string in either place would be noise at best and a wrong
	// diff at worst. Empty when the source gives no way to know (an opaque
	// custom role, a managed policy whose document was not included in the
	// export), and an empty Actions never means "allows nothing".
	Actions []string

	// ARN is the connector-reported real resource identifier for this grant,
	// when the source provides one (e.g. an AWS attached managed policy's
	// PolicyArn). It is authoritative and must be preferred over any
	// heuristic reconstruction: an AWS customer-managed policy's real ARN is
	// arn:aws:iam::<account-id>:policy/<name>, which cannot be derived from
	// the name alone (only the aws-managed arn:aws:iam::aws:policy/<name>
	// shape can). Empty when the source has no ARN concept for the grant
	// (e.g. an inline policy, or a GCP/Azure/agent permission).
	ARN string
}

// DeclaredModel is one LLM provider/model an agent's Passport declares it is
// meant to use (agent-passport SPEC §4.5). It mirrors agent-stack-go/passport's
// wire Model type field-for-field, kept as a local, idryx-only type rather
// than importing that package here: this model package has no other
// dependency on agent-stack-go, and a local struct keeps it that way.
type DeclaredModel struct {
	Provider string // e.g. "anthropic", "openai"
	Model    string // specific model name, when declared, e.g. "claude-sonnet-4-5"
	Endpoint string // specific API host, when declared, e.g. "api.anthropic.com"
}

// Chain is one source's word on who an identity acts for (agent-passport SPEC
// §5). Principals are ordered root-first: the last is the immediate principal
// that invoked the identity. Entries are agent:// or user:// URIs, or a legacy
// plain identity ID, all treated as opaque strings.
type Chain struct {
	// Source is the connector or the bus producer that named the chain. Empty
	// for one a database kept before it recorded whose it was.
	Source string
	// Stream is the bus file the chain was read from, by its whole name, and empty
	// for an inventory's. One source may write several files, and each of them
	// answers for its own chains only (Replace).
	Stream string
	// Undeclared marks a chain from a bus file nothing declares: whoever can
	// create a file on the bus picked its name.
	Undeclared bool
	// Cut makes this not a chain but a mark, and it then has no Principals: of some
	// chain the file gave for the identity the order was not kept, because it was
	// longer than agent-passport SPEC 5.1 allows or one more than MaxChains. Its
	// principals are here all the same, each as a chain of one, so who is reached
	// is known in full. What is lost is who stands behind whom: the depth is then
	// at least what the chains give, and every reader of it has to say so.
	Cut        bool
	Principals []string
}

// MaxChainLength is the longest chain agent-passport SPEC 5.1 allows. It is
// chain.MaxDepth of agent-stack-go, which this package does not depend on; a test
// of internal/ingest/tokenfuse holds the two equal.
const MaxChainLength = 32

// MaxChains is how many distinct chains of one identity are kept in order from
// one file of one source. An agent serves a user or two, or a team; a file with
// more than this is either a flood or an agent whose reach is not a question of
// the order. Past it the principals are kept and the order is not (Chain.Cut). A
// chain of one has no order to lose, and does not count.
const MaxChains = 64

// ChainFrom is the OnBehalfOf of an identity one source describes.
func ChainFrom(source string, principals ...string) []Chain {
	if len(principals) == 0 {
		return nil
	}
	return []Chain{{Source: source, Principals: append([]string(nil), principals...)}}
}

// file is one file of one source, which answers for its own chains only.
type file struct{ source, stream string }

func (c Chain) file() file { return file{c.Source, c.Stream} }

// before is the order chains stand in: by source, file and principals, so that
// it does not depend on what was read first.
func (c Chain) before(o Chain) int {
	return cmp.Or(cmp.Compare(c.Source, o.Source), cmp.Compare(c.Stream, o.Stream), slices.Compare(c.Principals, o.Principals))
}

// ChainSet collects the chains of one identity. No chain is in it twice, and none
// is empty. The zero value is ready to use.
type ChainSet struct {
	chains  map[string]Chain
	ordered map[file]int // how many of a file have an order to keep

	// steps counts the principals written and the comparisons of the sort, for the
	// test that holds the cost.
	steps int
}

// Add puts chains in. A principal that is named is never left out: where a chain
// is too long or one too many to be kept in order, each of its principals goes in
// alone, with the mark that says so (Chain.Cut). Adding what Sorted gave to
// another set gives the same.
func (s *ChainSet) Add(chains ...Chain) {
	for _, c := range chains {
		if c.Cut {
			s.mark(c)
			c.Cut = false
		}
		switch {
		case len(c.Principals) == 0:
		case len(c.Principals) == 1:
			s.put(c)
		case s.has(c):
		case len(c.Principals) > MaxChainLength || s.ordered[c.file()] >= MaxChains:
			s.mark(c)
			for i := range c.Principals {
				one := c
				one.Principals = c.Principals[i : i+1]
				s.put(one)
			}
		default:
			s.put(c)
			if s.ordered == nil {
				s.ordered = map[file]int{}
			}
			s.ordered[c.file()]++
		}
	}
}

func (s *ChainSet) mark(c Chain) {
	c.Principals, c.Cut = nil, true
	s.put(c)
}

func (s *ChainSet) has(c Chain) bool {
	_, ok := s.chains[c.key()]
	return ok
}

func (s *ChainSet) put(c Chain) {
	s.steps += 1 + len(c.Principals)
	key := c.key()
	if _, ok := s.chains[key]; ok {
		return
	}
	if s.chains == nil {
		s.chains = map[string]Chain{}
	}
	c.Principals = slices.Clone(c.Principals)
	s.chains[key] = c
}

// key tells two chains apart. Each part has its length before it, since a
// producer on the bus may write any separator into a principal.
func (c Chain) key() string {
	var b strings.Builder
	for _, part := range append([]string{c.Source, c.Stream}, c.Principals...) {
		b.WriteString(strconv.Itoa(len(part)))
		b.WriteByte(':')
		b.WriteString(part)
	}
	return b.String()
}

// Sorted is the chains, in one order whatever they were added in.
func (s *ChainSet) Sorted() []Chain {
	if len(s.chains) == 0 {
		return nil
	}
	out := make([]Chain, 0, len(s.chains))
	for _, c := range s.chains {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Chain) int {
		s.steps++
		return a.before(b)
	})
	return out
}

// Replace puts the chains of a new load in place of what the same files of the
// same sources said before, and leaves every other chain as it is.
func Replace(chains, load []Chain) []Chain {
	again := map[file]bool{}
	for _, c := range load {
		again[c.file()] = true
	}
	var set ChainSet
	for _, c := range chains {
		if !again[c.file()] {
			set.Add(c)
		}
	}
	set.Add(load...)
	return set.Sorted()
}

// sourceName is the shape of a name that can be printed as it is: ASCII, no
// space, no separator.
var sourceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidSource reports whether s has the shape of a source or a stream name. It
// is wider than the registry's `[a-z0-9-]+`, so a box with its own naming is
// not refused, and narrower than anything that could carry a separator, a
// control character or a look-alike letter into a message.
func ValidSource(s string) bool { return sourceName.MatchString(s) }

// maxSourceShown bounds how much of a name that is not a plain one is repeated.
const maxSourceShown = 64

// Named says whose word the chain is, for a line a person reads. The name of a
// bus source comes from a file name, and anybody who can create a file there
// picks it: one that is not a plain name is quoted, with every character
// outside ASCII escaped, so that "agents " and a Cyrillic look-alike cannot
// pass for the inventory. No plain name has a space, so no source can pass for
// one that is not recorded either.
func (c Chain) Named() string {
	name := c.Source
	switch {
	case name == "":
		return "a source not recorded"
	case !ValidSource(name):
		if len(name) > maxSourceShown {
			name = name[:maxSourceShown] + "..."
		}
		name = strconv.QuoteToASCII(name)
	}
	if c.Undeclared {
		name += " (undeclared stream)"
	}
	return name
}

// Identity is an actor in the graph: a human, service account, key, or agent.
type Identity struct {
	ID         string
	Type       IdentityType
	Privileged bool
	Events     []Event

	// NHI metadata (zero for humans).
	Source      string       // whose word its type is, e.g. "aws_iam" (Attribute)
	Undeclared  bool         // Source is a bus file nothing declares
	Owner       string       // mapped owner, when known
	Created     time.Time    // when the identity was created
	LastUsed    time.Time    // last observed use (zero if never)
	Permissions []Permission // granted permissions

	// CalledAgentBy is every file of every source that calls it an agent, whatever
	// Type says: ask IsAgent. In a graph it is sorted, one word for each file.
	CalledAgentBy []Word

	// SaidBy is whose word Owner, Runtime, Parent, Attestation and Created are, by
	// the Field names. A field nobody's word is known for is not in it.
	SaidBy map[string]string

	// Agent / delegation metadata (zero for non-agents).
	Runtime string // where the agent executes, e.g. "langgraph", "bedrock"

	// OnBehalfOf holds who this identity acts for: every distinct delegation
	// chain every source gave. What an inventory declares and what the bus saw in
	// operation are two facts, and so are two requests on the bus; none replaces
	// another. In a graph the chains are sorted, and none is empty or there
	// twice. No chain means no source named a principal.
	//
	// A question about reach is answered over all of them, by
	// graph.Delegations. Do not read the first one, or the last.
	OnBehalfOf []Chain

	// Parent is the agent's static provisioning parent (agent-passport SPEC
	// §4.2: "the agent that provisions/spawns this one, if any — an org-chart
	// relationship"), as recorded in its Passport document. It is distinct
	// from OnBehalfOf, which is the *dynamic*, per-request delegation chain
	// (SPEC §5) — a sub-agent's static Parent and its runtime OnBehalfOf
	// principal are usually, but not necessarily, the same identity. Zero
	// value means no Passport (or a Passport without `parent`) was ingested
	// for this identity.
	Parent string

	// Attestation is how the org binds this identity's name to a workload
	// (agent-passport SPEC §4.3: attestation.method — one of "none", "oidc",
	// "spiffe-svid", "enclave-key", "mtls-cert"), as recorded in its Passport
	// document. The zero value means unknown/none: either no Passport was
	// ingested for this identity, or its Passport explicitly declared
	// "none". Both are indistinguishable on purpose — SPEC §4.3 treats "none"
	// as the honest default and expects idryx to surface it, not hide the
	// distinction from "not evaluated yet".
	Attestation string

	// DeclaredModels are the LLM providers/models the agent's passport
	// declares it uses (agent-passport SPEC §4.5); the declared side of the
	// AI inventory, compared against observed egress by the undeclared_llm
	// detector.
	DeclaredModels []DeclaredModel

	// Skills are the agent skills the latest load of scan reports named for it. None
	// means that no report did, and not that it has none.
	Skills []Skill

	// MCP metadata (zero for non-MCP identities).
	Shadow bool // MCP server in use but absent from the sanctioned registry
}

// Principals is OnBehalfOf as one root-first list, for a reader that has room for
// one: the last is an immediate principal. For an identity with one chain it is
// that chain as written. For several it is every principal they name, once each,
// and not a chain anybody reported.
func (i *Identity) Principals() []string {
	chains := slices.DeleteFunc(slices.Clone(i.OnBehalfOf), func(c Chain) bool { return c.Cut })
	if len(chains) == 1 {
		return append([]string(nil), chains[0].Principals...)
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range chains {
		for j := len(c.Principals) - 1; j >= 0; j-- {
			if p := c.Principals[j]; !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	slices.Reverse(out)
	return out
}

// IsAgent reports whether the identity is an AI agent.
// It is one if any source says so: an IAM user that acts on the bus as an agent
// has the type its inventory gives, and every question asked of an agent.
func (i *Identity) IsAgent() bool { return len(i.CalledAgentBy) > 0 || i.Type == IdentityAgent }

// IsNHI reports whether the identity is non-human.
func (i *Identity) IsNHI() bool { return i.Type != IdentityHuman }

// HasAdmin reports whether any granted permission is admin-equivalent.
func (i *Identity) HasAdmin() bool {
	for _, p := range i.Permissions {
		if p.Admin {
			return true
		}
	}
	return false
}

// Severity ranks the urgency of an alert.
type Severity int

const (
	SeverityNone Severity = iota
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "critical"
	case SeverityHigh:
		return "high"
	case SeverityMedium:
		return "medium"
	case SeverityLow:
		return "low"
	case SeverityInfo:
		return "info"
	default:
		return "none"
	}
}

// Alert is a detection result tied to an identity.
type Alert struct {
	Detector   string
	IdentityID string
	Severity   Severity
	Time       time.Time
	Summary    string

	// Same is Summary without the figures that move while the finding stays the
	// same one, and empty where the detector writes none: `detect --every` tells
	// two findings apart by it. No sink and no report shows it.
	Same string

	// Until is when a finding made of events inside a window ends if nothing new
	// is seen: the moment its detector would stop making it. Zero is a finding
	// that lasts as long as what the graph holds. No sink and no report shows it.
	Until time.Time

	// Gap marks a finding that says its detector could not judge the identity: a
	// source it needs has no word on it. Whoever sums findings up counts such an
	// identity as not observed there. No sink and no report shows it.
	Gap bool
}

// MaxAhead is how far ahead of the clock a record may be dated. One further ahead
// was written by a clock that is wrong: it is counted as refused, shows nobody as
// seen, and no detector with a window counts it, since it would stay in the window
// until its date had come and gone.
const MaxAhead = time.Hour
