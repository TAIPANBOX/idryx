package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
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
// list of strings its readers decode, as written while one source names a chain.
func TestIdentitiesKeepOneListAndAddEachSources(t *testing.T) {
	var got []map[string]any
	if err := json.Unmarshal(get(t, delegationServer().Handler(), "/api/identities").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"role:admin": {"null", "null"},
		"agent:one":  {`["user://ann","agent:lead"]`, `[{"principals":["user://ann","agent:lead"],"source":"wardryx"}]`},
		"agent:bot": {`["user://ann","agent:lead","role:admin"]`,
			`[{"principals":["role:admin"],"source":"agents"},{"principals":["user://ann","agent:lead"],"source":"wardryx"}]`},
	}
	for _, id := range got {
		one, _ := json.Marshal(id["on_behalf_of"])
		each, _ := json.Marshal(id["on_behalf_of_by_source"])
		if w := want[id["id"].(string)]; string(one) != w[0] || string(each) != w[1] {
			t.Errorf("%s: on_behalf_of %s, by source %s, want %s and %s", id["id"], one, each, w[0], w[1])
		}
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
	want := apiDelegation{Identity: "agent:bot", Depth: 2,
		Chain:       []apiLink{{"agent:bot", []string{}}, {"role:admin", []string{"agents"}}, {"agent:lead", []string{"wardryx"}}, {"user://ann", []string{"wardryx"}}},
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
