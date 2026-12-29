package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/detect/detectors"
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/remediation"
)

// TestSourcesStandInOneOrderEverywhere: an inventory, then the declared streams,
// then the undeclared ones, in the finding, the rotation advice, both API
// documents and the dashboard, which draws the API's. "a-plane" would come first
// by the alphabet, and by how many principals it names.
func TestSourcesStandInOneOrderEverywhere(t *testing.T) {
	bot := model.Identity{ID: "agent:bot", Type: model.IdentityAgent, Source: "agents", Created: time.Now().AddDate(-2, 0, 0)}
	say := func(source string, undeclared bool, principals ...string) {
		stream := source
		if source == "agents" {
			stream = ""
		}
		for _, p := range principals {
			bot.OnBehalfOf = append(bot.OnBehalfOf, model.Chain{Source: source, Stream: stream, Undeclared: undeclared, Principals: []string{p}})
		}
	}
	var many []string
	for i := 0; i < 12; i++ {
		many = append(many, fmt.Sprintf("user://a%02d", i))
	}
	say("a-plane", true, append(many, "role:admin")...)
	say("wardryx", false, "role:admin", "user://w")
	say("agents", false, "role:admin", "z1", "z2", "z3", "z4", "z5", "z6", "z7", "z8", "z9")
	g := graph.New(nil)
	g.AddIdentity(model.Identity{ID: "role:admin", Type: model.IdentityServiceAccount, Permissions: []model.Permission{{Name: "o", Admin: true}}})
	g.AddIdentity(bot)

	inOrder := func(where, text string, want ...string) {
		t.Helper()
		at := 0
		for _, w := range want {
			i := strings.Index(text[at:], w)
			if i < 0 {
				t.Errorf("%s: no %q after what comes before it: %s", where, w, text)
				return
			}
			at += i
		}
	}
	const undeclared = "a-plane (undeclared stream)"
	inOrder("the finding", detectors.NewExcessiveAgency().Detect(g)[0].Summary, "named by agents, wardryx, "+undeclared)

	var advice string
	if r := remediation.GenerateRotation(bot); r != nil {
		advice = r.Code
	}
	if n := strings.Count(advice, "(named by agents)"); n != 10 {
		t.Errorf("the advice names %d of the inventory's 10 principals: %s", n, advice)
	}
	inOrder("the advice", advice, "(named by agents)", "# And 15 more, 15 of them named on the bus.")

	h := New(g, nil).Handler()
	var walk apiDelegation
	if err := json.Unmarshal(get(t, h, "/api/delegation?identity=agent:bot").Body.Bytes(), &walk); err != nil {
		t.Fatal(err)
	}
	for _, l := range walk.Chain {
		if l.Identity == "role:admin" {
			inOrder("/api/delegation", fmt.Sprint(l.Sources), "agents", "wardryx", undeclared)
		}
	}
	var ids []apiIdentity
	if err := json.Unmarshal(get(t, h, "/api/identities").Body.Bytes(), &ids); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if id.ID == bot.ID {
			inOrder("/api/identities", fmt.Sprint(id.BySource), "agents", "wardryx", undeclared)
		}
	}
	inOrder("the dashboard", get(t, h, "/").Body.String(), "new Set(link.sources.map(s => s.shown))].join(', ')")
}
