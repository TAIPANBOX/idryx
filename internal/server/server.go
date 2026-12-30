// Package server exposes the identity graph and alerts over a read-only HTTP
// API plus a minimal HTML dashboard. It is read-only by design: idryx observes,
// it does not mutate the IdP.
package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/remediation"
)

// Server holds the data rendered by the API and dashboard.
//
// The graph and alerts it serves can be replaced atomically while it is
// running (see Replace), so a long-lived `idryx serve` can keep re-reading a
// growing event source instead of freezing whatever it saw at boot. That
// staleness was a real defect: a graph built once before ListenAndServe meant
// a security dashboard that answered "0 alerts" while its own event file
// already held detections, and stayed wrong until the process was restarted.
// mu guards the swappable fields; readers hold it for the length of a
// request so a swap can never split a response across two graphs.
type Server struct {
	mu       sync.RWMutex
	graph    graph.Reader
	alerts   []model.Alert
	remParam []graph.StoredRemediation // when non-nil, served instead of recomputing
	walks    *walks                    // of graph, replaced with it
	levels   *levels                   // of graph and alerts, replaced with them
	now      func() time.Time
}

// New returns a Server over the given graph and precomputed alerts.
func New(g graph.Reader, alerts []model.Alert) *Server {
	return &Server{graph: g, alerts: alerts, walks: &walks{}, levels: &levels{now: time.Now}, now: time.Now}
}

// Replace swaps in a freshly rebuilt graph and its alerts, atomically with
// respect to in-flight requests. Called by the serve loop's refresh ticker;
// a no-op-shaped safe operation when the rebuild produced the same data.
func (s *Server) Replace(g graph.Reader, alerts []model.Alert) {
	s.ReplaceRead(g, alerts, Evidence{})
}

// ReplaceRead is Replace that also says what the graph was read from, which is
// what the risk levels need. A graph given by New or Replace has no evidence.
func (s *Server) ReplaceRead(g graph.Reader, alerts []model.Alert, read Evidence) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.graph = g
	s.walks = &walks{}
	s.levels = &levels{read: read, now: s.now}
	s.alerts = alerts
}

// SetRemediations makes /api/remediations serve a fixed set (e.g. recommendations
// loaded from Postgres, carrying their stored timestamps) instead of recomputing
// them from the graph. Passing a nil slice restores the recompute default.
func (s *Server) SetRemediations(recs []graph.StoredRemediation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remParam = recs
}

// Handler returns the HTTP routes: dashboard at /, JSON at /api/*.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/api/identities", s.handleIdentities)
	mux.HandleFunc("/api/remediations", s.handleRemediations)
	mux.HandleFunc("/api/delegation", s.handleDelegation)
	mux.HandleFunc("/api/risk", s.handleRisk)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/", s.handleDashboard)
	return mux
}

type apiAlert struct {
	Detector string `json:"detector"`
	Identity string `json:"identity"`
	Severity string `json:"severity"`
	Time     string `json:"time"`
	Summary  string `json:"summary"`
}

func (s *Server) alertsJSON() []apiAlert {
	out := make([]apiAlert, 0, len(s.alerts))
	for _, a := range s.alerts {
		out = append(out, apiAlert{
			Detector: a.Detector,
			Identity: a.IdentityID,
			Severity: a.Severity.String(),
			Time:     a.Time.UTC().Format("2006-01-02T15:04:05Z"),
			Summary:  a.Summary,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return severityRank(out[i].Severity) > severityRank(out[j].Severity)
		}
		return out[i].Time < out[j].Time
	})
	return out
}

func (s *Server) handleAlerts(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	writeJSON(w, s.alertsJSON())
}

type apiPermission struct {
	Name  string `json:"name"`
	Admin bool   `json:"admin"`
	Used  bool   `json:"used"`
}

type apiRemediation struct {
	Kind        string `json:"kind"`
	Explanation string `json:"explanation"`
	Code        string `json:"code"`
	CreatedAt   string `json:"created_at,omitempty"`
}

// persistedRemTimes maps "identity\x00kind" to the stored generation time of a
// persisted recommendation. Empty when serving recompute-from-graph (no times).
func (s *Server) persistedRemTimes() map[string]string {
	m := make(map[string]string, len(s.remParam))
	for _, sr := range s.remParam {
		if sr.Recommendation == nil || sr.CreatedAt.IsZero() {
			continue
		}
		m[sr.Recommendation.IdentityID+"\x00"+sr.Recommendation.Kind] =
			sr.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	return m
}

// apiRecommendation is a flat, identity-tagged remediation for the
// /api/remediations endpoint (one row per recommendation, ready for SOAR).
type apiRecommendation struct {
	Identity    string `json:"identity"`
	Kind        string `json:"kind"`
	Explanation string `json:"explanation"`
	Code        string `json:"code"`
	CreatedAt   string `json:"created_at,omitempty"`
}

type apiIdentity struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// Agent says that some source calls it an agent. Type can say otherwise, as
	// for an IAM user that acts on the bus, and the agent detectors go by this.
	Agent      bool   `json:"agent,omitempty"`
	Privileged bool   `json:"privileged"`
	Source     string `json:"source"`
	// SourceShown is Source in the form that is safe to draw (apiSource.Shown).
	SourceShown string `json:"source_shown,omitempty"`
	Owner       string `json:"owner"`
	Created     string `json:"created,omitempty"`
	LastUsed    string `json:"last_used,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
	// OnBehalfOf is every principal any source named, as one root-first list
	// (model.Identity.Principals). It is a union and, with more than one chain,
	// not a chain: BySource holds the chains, and is what to draw.
	OnBehalfOf []string   `json:"on_behalf_of,omitempty"`
	BySource   []apiChain `json:"on_behalf_of_by_source,omitempty"`
	// OrderLost names the sources with a chain whose order was not kept: its
	// principals are in BySource, each as a chain of one.
	OrderLost   []apiSource     `json:"on_behalf_of_order_lost,omitempty"`
	Permissions []apiPermission `json:"permissions,omitempty"`
	Remediation *apiRemediation `json:"remediation,omitempty"`
	Rotation    *apiRemediation `json:"rotation,omitempty"`
	Events      int             `json:"events"`
	Alerts      int             `json:"alerts"`
}

// apiSource says whose word something is. Source is as the producer wrote it and
// empty where a database recorded none; Shown is the same for a person to read,
// with a name that could pass for another one quoted and escaped, and is what a
// page should draw.
type apiSource struct {
	Source     string `json:"source"`
	Stream     string `json:"stream,omitempty"`
	Undeclared bool   `json:"undeclared,omitempty"`
	Shown      string `json:"shown"`
}

func sourceOf(c model.Chain) apiSource {
	return apiSource{Source: c.Source, Stream: c.Stream, Undeclared: c.Undeclared, Shown: c.Named()}
}

// apiChain is one chain a source gave for an identity, root first.
type apiChain struct {
	apiSource
	Principals []string `json:"principals"`
}

// apiDelegation is the walk the detectors decide by, for one identity: what
// /api/delegation answers and the dashboard draws. OrderLost names the sources
// that gave a chain whose order was not kept (model.Chain.Cut): the chain and the
// blast radius are exact, and the depth is at least what is shown.
type apiDelegation struct {
	Identity    string      `json:"identity"`
	Depth       int         `json:"depth"`
	Chain       []apiLink   `json:"chain"`
	BlastRadius []apiGrant  `json:"blast_radius"`
	OrderLost   []apiSource `json:"order_lost,omitempty"`
}

// apiLink is one principal of the walk and the sources that name it as one. The
// first link is the identity itself, which nobody has to name.
type apiLink struct {
	Identity string      `json:"identity"`
	Sources  []apiSource `json:"sources"`
}

type apiGrant struct {
	Name  string `json:"name"`
	Admin bool   `json:"admin"`
	Via   string `json:"via"`
}

// walks is the delegation graph of the graph being served, built by the first
// question about it and kept until the graph is replaced. The API has no
// authentication, so answering must not cost a walk over everybody each time,
// nor hold the lock the refresh waits for, and mu lets one question at a time
// spend the time it takes.
type walks struct {
	mu          sync.Mutex
	index       map[string]*model.Identity
	delegations *graph.Delegations
}

// handleDelegation answers for one identity and not in /api/identities, because
// a walk per identity makes that document grow with the square of the graph.
func (s *Server) handleDelegation(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	g, walks := s.graph, s.walks
	s.mu.RUnlock()

	id := r.URL.Query().Get("identity")
	out, ok := walks.delegation(g, id)
	if !ok {
		http.Error(w, "no such identity", http.StatusNotFound)
		return
	}
	writeJSON(w, out)
}

func (k *walks) delegation(g graph.Reader, id string) (apiDelegation, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.delegations == nil {
		ids := g.Identities()
		k.index = make(map[string]*model.Identity, len(ids))
		for _, id := range ids {
			k.index[id.ID] = id
		}
		k.delegations = graph.NewDelegations(ids)
	}
	if _, ok := k.index[id]; !ok {
		return apiDelegation{}, false
	}
	reach := k.delegations.From(id)
	depth, _ := reach.Depth()
	out := apiDelegation{Identity: id, Depth: depth, BlastRadius: []apiGrant{}}
	chain := reach.Chain()
	var said []model.Chain
	for _, link := range chain {
		node, ok := k.index[link]
		if !ok {
			continue
		}
		said = append(said, node.OnBehalfOf...)
	}
	slices.SortFunc(said, stream.Order)
	named := map[string][]apiSource{}
	for _, c := range said {
		by := sourceOf(c)
		if c.Cut && !slices.Contains(out.OrderLost, by) {
			out.OrderLost = append(out.OrderLost, by)
		}
		for _, p := range c.Principals {
			if !slices.Contains(named[p], by) {
				named[p] = append(named[p], by)
			}
		}
	}
	for i, link := range chain {
		l := apiLink{Identity: link, Sources: []apiSource{}}
		if i > 0 {
			l.Sources = named[link]
		}
		out.Chain = append(out.Chain, l)
	}
	for _, g := range reach.Grants() {
		out.BlastRadius = append(out.BlastRadius, apiGrant{Name: g.Name, Admin: g.Admin, Via: g.Via})
	}
	return out, true
}

func (s *Server) identitiesJSON() []apiIdentity {
	alertCount := map[string]int{}
	for _, a := range s.alerts {
		alertCount[a.IdentityID]++
	}
	ids := s.graph.Identities()
	remTimes := s.persistedRemTimes()
	out := make([]apiIdentity, 0, len(ids))
	for _, id := range ids {
		var perms []apiPermission
		for _, p := range id.Permissions {
			perms = append(perms, apiPermission{
				Name:  p.Name,
				Admin: p.Admin,
				Used:  p.Used,
			})
		}

		var bySource []apiChain
		var orderLost []apiSource
		chains := slices.Clone(id.OnBehalfOf)
		slices.SortFunc(chains, stream.Order)
		for _, c := range chains {
			if c.Cut {
				orderLost = append(orderLost, sourceOf(c))
				continue
			}
			bySource = append(bySource, apiChain{apiSource: sourceOf(c), Principals: c.Principals})
		}

		createdStr := ""
		if !id.Created.IsZero() {
			createdStr = id.Created.UTC().Format("2006-01-02 15:04:05 UTC")
		}
		lastUsedStr := ""
		if !id.LastUsed.IsZero() {
			lastUsedStr = id.LastUsed.UTC().Format("2006-01-02 15:04:05 UTC")
		}

		typStr := string(id.Type)
		if typStr == "" {
			typStr = "human"
		}

		var remData *apiRemediation
		if rem := remediation.Generate(*id); rem != nil {
			remData = &apiRemediation{
				Kind:        rem.Kind,
				Explanation: rem.Explanation,
				Code:        rem.Code,
				CreatedAt:   remTimes[id.ID+"\x00"+rem.Kind],
			}
		}
		var rotData *apiRemediation
		if rem := remediation.GenerateRotation(*id); rem != nil {
			rotData = &apiRemediation{
				Kind:        rem.Kind,
				Explanation: rem.Explanation,
				Code:        rem.Code,
				CreatedAt:   remTimes[id.ID+"\x00"+rem.Kind],
			}
		}

		shown := ""
		if id.Source != "" {
			shown = model.Chain{Source: id.Source, Undeclared: id.Undeclared}.Named()
		}

		out = append(out, apiIdentity{
			ID:          id.ID,
			Type:        typStr,
			Agent:       id.IsAgent(),
			SourceShown: shown,
			Privileged:  id.Privileged,
			Source:      id.Source,
			Owner:       id.Owner,
			Created:     createdStr,
			LastUsed:    lastUsedStr,
			Runtime:     id.Runtime,
			OnBehalfOf:  id.Principals(),
			BySource:    bySource,
			OrderLost:   orderLost,
			Permissions: perms,
			Remediation: remData,
			Rotation:    rotData,
			Events:      len(id.Events),
			Alerts:      alertCount[id.ID],
		})
	}
	return out
}

func (s *Server) handleIdentities(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	writeJSON(w, s.identitiesJSON())
}

func (s *Server) remediationsJSON() []apiRecommendation {
	out := make([]apiRecommendation, 0)
	// Prefer a persisted set when one was supplied (serve --db).
	if s.remParam != nil {
		for _, sr := range s.remParam {
			rem := sr.Recommendation
			created := ""
			if !sr.CreatedAt.IsZero() {
				created = sr.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC")
			}
			out = append(out, apiRecommendation{
				Identity:    rem.IdentityID,
				Kind:        rem.Kind,
				Explanation: rem.Explanation,
				Code:        rem.Code,
				CreatedAt:   created,
			})
		}
		return out
	}
	for _, id := range s.graph.Identities() {
		if rem := remediation.Generate(*id); rem != nil {
			out = append(out, apiRecommendation{Identity: id.ID, Kind: rem.Kind, Explanation: rem.Explanation, Code: rem.Code})
		}
		if rem := remediation.GenerateRotation(*id); rem != nil {
			out = append(out, apiRecommendation{Identity: id.ID, Kind: rem.Kind, Explanation: rem.Explanation, Code: rem.Code})
		}
	}
	return out
}

func (s *Server) handleRemediations(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	writeJSON(w, s.remediationsJSON())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}
