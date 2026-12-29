package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

func delegationServer() *Server {
	g := graph.New(nil)
	admin := []model.Permission{{Name: "Owner", Admin: true}, {Name: "read"}}
	g.AddIdentity(model.Identity{ID: "role:admin", Type: model.IdentityServiceAccount, Permissions: admin})
	g.AddIdentity(model.Identity{ID: "agent:one", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("wardryx", "user://ann", "agent:lead")})
	g.AddIdentity(model.Identity{ID: "agent:bot", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("wardryx", "user://ann", "agent:lead")})
	g.AddIdentity(model.Identity{ID: "agent:bot", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("agents", "role:admin")})
	return New(g, nil)
}

// TestIdentitiesKeepOneListAndAddEachSources: on_behalf_of stays the root-first
// list of strings its readers decode, as written while there is one chain.
func TestIdentitiesKeepOneListAndAddEachSources(t *testing.T) {
	var got []map[string]any
	if err := json.Unmarshal(get(t, delegationServer().Handler(), "/api/identities").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	wardryx := `{"principals":["user://ann","agent:lead"],"shown":"wardryx","source":"wardryx"}`
	want := map[string][2]string{
		"role:admin": {"null", "null"},
		"agent:one":  {`["user://ann","agent:lead"]`, `[` + wardryx + `]`},
		"agent:bot": {`["user://ann","agent:lead","role:admin"]`,
			`[{"principals":["role:admin"],"shown":"agents","source":"agents"},` + wardryx + `]`},
	}
	for _, id := range got {
		one, _ := json.Marshal(id["on_behalf_of"])
		each, _ := json.Marshal(id["on_behalf_of_by_source"])
		if w := want[id["id"].(string)]; string(one) != w[0] || string(each) != w[1] {
			t.Errorf("%s: on_behalf_of %s, by source %s, want %s and %s", id["id"], one, each, w[0], w[1])
		}
	}
}

// TestASourceIsSaidInOneFormAndCannotPassForAnother: both documents carry the
// source as it was written, empty where none is recorded, beside a form that is
// safe to draw.
func TestASourceIsSaidInOneFormAndCannotPassForAnother(t *testing.T) {
	g := graph.New(nil)
	say := func(c model.Chain) {
		c.Principals = []string{"lead"}
		g.AddIdentity(model.Identity{ID: "bot", Type: model.IdentityAgent, OnBehalfOf: []model.Chain{c}})
	}
	say(model.Chain{})
	say(model.Chain{Source: "a source not recorded", Stream: "a source not recorded", Undeclared: true})
	say(model.Chain{Source: "agents"})
	say(model.Chain{Source: "\u0430gents", Stream: "\u0430gents", Undeclared: true})
	h := New(g, nil).Handler()

	want := []apiSource{
		{Source: "agents", Shown: "agents"},
		{Shown: "a source not recorded"},
		{Source: "a source not recorded", Stream: "a source not recorded", Undeclared: true, Shown: `"a source not recorded" (undeclared stream)`},
		{Source: "\u0430gents", Stream: "\u0430gents", Undeclared: true, Shown: `"\u0430gents" (undeclared stream)`},
	}
	var walk apiDelegation
	if err := json.Unmarshal(get(t, h, "/api/delegation?identity=bot").Body.Bytes(), &walk); err != nil {
		t.Fatal(err)
	}
	if got := walk.Chain[1].Sources; !reflect.DeepEqual(got, want) {
		t.Errorf("/api/delegation: %+v, want %+v", got, want)
	}
	var ids []apiIdentity
	if err := json.Unmarshal(get(t, h, "/api/identities").Body.Bytes(), &ids); err != nil {
		t.Fatal(err)
	}
	var got []apiSource
	for _, c := range ids[0].BySource {
		got = append(got, c.apiSource)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("/api/identities: %+v, want %+v", got, want)
	}
}

// TestAnIdentityJudgedAsAnAgentIsShownAsOne: an IAM user the bus calls an agent has
// agent findings and an entry in the Agent-BOM, so the API and the dashboard say it.
// A source with a look-alike name is quoted there as well.
func TestAnIdentityJudgedAsAnAgentIsShownAsOne(t *testing.T) {
	g := graph.New(nil)
	g.AddIdentity(model.Identity{ID: "a", Type: model.IdentityServiceAccount, Source: "aws_iam"})
	g.AddIdentity(model.Identity{ID: "a", Type: model.IdentityAgent, Source: "wardryx"})
	g.AddIdentity(model.Identity{ID: "b", Type: model.IdentityServiceAccount, Source: "aws_iam"})
	g.AddIdentity(model.Identity{ID: "c", Type: model.IdentityAgent, Source: "\u0430gents", Undeclared: true})
	h := New(g, nil).Handler()
	var got []map[string]any
	if err := json.Unmarshal(get(t, h, "/api/identities").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"a service_account true aws_iam aws_iam",
		"b service_account <nil> aws_iam aws_iam",
		"c agent true \u0430gents \"\\u0430gents\" (undeclared stream)",
	}
	for i, id := range got {
		if s := fmt.Sprint(id["id"], " ", id["type"], " ", id["agent"], " ", id["source"], " ", id["source_shown"]); s != want[i] {
			t.Errorf("%s, want %s", s, want[i])
		}
	}
	page := get(t, h, "/").Body.String()
	for _, use := range []string{"data.filter(i => i.agent)", "currentFilters.type === 'agent' ? i.agent", "esc(id.source_shown)", "pill.textContent = shown"} {
		if !strings.Contains(page, use) {
			t.Errorf("the dashboard does not have %q", use)
		}
	}
	if strings.Contains(page, "i.type === 'agent')") {
		t.Error("the dashboard counts agents by their type")
	}
}

// TestTheAPISaysThatAnOrderWasNotKept, for the identity and for whoever reaches it,
// and that everybody the chain names is there.
func TestTheAPISaysThatAnOrderWasNotKept(t *testing.T) {
	g := graph.New(nil)
	g.AddIdentity(model.Identity{ID: "bot", Type: model.IdentityAgent, OnBehalfOf: []model.Chain{{Source: "tokenfuse", Stream: "tokenfuse", Principals: append([]string{"role:x"}, slices.Repeat([]string{"user://ann"}, 32)...)}}})
	g.AddIdentity(model.Identity{ID: "up", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("agents", "bot")})
	h := New(g, nil).Handler()
	want := []apiSource{{Source: "tokenfuse", Stream: "tokenfuse", Shown: "tokenfuse"}}
	for _, id := range []string{"bot", "up"} {
		var walk apiDelegation
		if err := json.Unmarshal(get(t, h, "/api/delegation?identity="+id).Body.Bytes(), &walk); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(walk.OrderLost, want) || !slices.ContainsFunc(walk.Chain, func(l apiLink) bool { return l.Identity == "role:x" }) {
			t.Errorf("/api/delegation of %s: %+v, want role:x in it and the order lost by %+v", id, walk, want)
		}
	}
	var ids []apiIdentity
	if err := json.Unmarshal(get(t, h, "/api/identities").Body.Bytes(), &ids); err != nil {
		t.Fatal(err)
	}
	if bot := ids[0]; !reflect.DeepEqual(bot.OrderLost, want) || len(bot.BySource) != 2 || len(bot.OnBehalfOf) != 2 {
		t.Errorf("/api/identities: %+v, want the mark and both principals", bot)
	}
}

// TestTheWalkFollowsARefresh: the delegation graph is kept between questions,
// and must not outlive the graph it was read from.
func TestTheWalkFollowsARefresh(t *testing.T) {
	s := delegationServer()
	h := s.Handler()
	get(t, h, "/api/delegation?identity=agent:bot")
	g := graph.New(nil)
	g.AddIdentity(model.Identity{ID: "agent:new", Type: model.IdentityAgent, OnBehalfOf: model.ChainFrom("agents", "role:x")})
	s.Replace(g, nil)
	if rr := get(t, h, "/api/delegation?identity=agent:new"); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "role:x") {
		t.Errorf("after a refresh: %d %s", rr.Code, rr.Body)
	}
	if rr := get(t, h, "/api/delegation?identity=agent:bot"); rr.Code != http.StatusNotFound {
		t.Errorf("an identity the refresh took away: %d, want 404", rr.Code)
	}
}

// TestDelegationIsTheDetectorsWalk: the dashboard drew the chain with a second
// copy of the walk, in JavaScript. It asks for it now.
func TestDelegationIsTheDetectorsWalk(t *testing.T) {
	h := delegationServer().Handler()
	rr := get(t, h, "/api/delegation?identity="+url.QueryEscape("agent:bot"))
	var got apiDelegation
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	wardryx := []apiSource{{Source: "wardryx", Shown: "wardryx"}}
	want := apiDelegation{Identity: "agent:bot", Depth: 2,
		Chain:       []apiLink{{"agent:bot", []apiSource{}}, {"role:admin", []apiSource{{Source: "agents", Shown: "agents"}}}, {"agent:lead", wardryx}, {"user://ann", wardryx}},
		BlastRadius: []apiGrant{{"Owner", true, "role:admin"}, {"read", false, "role:admin"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf(" got %+v\nwant %+v", got, want)
	}
	for _, path := range []string{"/api/delegation", "/api/delegation?identity=nobody"} {
		if rr := get(t, h, path); rr.Code != http.StatusNotFound {
			t.Errorf("%s answered %d, want 404", path, rr.Code)
		}
	}

	page := get(t, h, "/").Body.String()
	if !strings.Contains(page, "fetch('api/delegation?identity=' + encodeURIComponent(") {
		t.Error("the dashboard does not ask the server for the walk")
	}
	if strings.Contains(page, ".on_behalf_of;") || strings.Contains(page, "on_behalf_of[") {
		t.Error("the dashboard reads the principals itself: that is a second copy of the walk")
	}
}
