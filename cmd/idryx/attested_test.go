package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/ebpfcapture"
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// witness is one line of a bus file in the name of planner, and whether the plane
// that wrote it had checked a credential of planner.
type witness struct {
	name, file, line string
	proof            bool
}

func witnessLine(source, typ, rest string) string {
	return fmt.Sprintf(`{"schema":"taipanbox.dev/agent-event/v0.3","ts":"2026-12-29T09:00:00Z","source":%q,"type":%q,"agent_id":%q%s}`+"\n", source, typ, planner, rest)
}

func witnesses() []witness {
	const (
		key     = `,"delegation_proof":{"jti":"j","jkt":"k","iss":"https://v.example","exp":1786000000}`
		byAgent = `,"on_behalf_of":["user://ann","` + planner + `"]`
	)
	token := func(source string) string { return `,"data":{"identity_source":"` + source + `"}` }
	return []witness{
		{"a token was issued to it", "vouchryx.ndjson", witnessLine("vouchryx", "delegation_issued", ""), true},
		{"a token was refused", "vouchryx.ndjson", witnessLine("vouchryx", "delegation_denied", ""), false},
		{"a token was revoked", "vouchryx.ndjson", witnessLine("vouchryx", "delegation_revoked", ""), false},
		{"allowed under its own token", "wardryx.ndjson", witnessLine("wardryx", "policy_allow", token("agent-token")), true},
		{"denied under its own token", "wardryx.ndjson", witnessLine("wardryx", "policy_deny", token("agent-token")), true},
		{"held under its own token", "wardryx.ndjson", witnessLine("wardryx", "approval_requested", token("agent-token")), true},
		{"allowed under a static key", "wardryx.ndjson", witnessLine("wardryx", "policy_allow", token("client-key")), false},
		{"allowed under nothing", "wardryx.ndjson", witnessLine("wardryx", "policy_allow", token("none")), false},
		{"allowed by a release that did not say", "wardryx.ndjson", witnessLine("wardryx", "policy_allow", ""), false},
		{"a word of another type in the same field", "wardryx.ndjson", witnessLine("wardryx", "policy_allow", `,"data":{"identity_source":["agent-token"]}`), false},
		{"another event with the same word", "wardryx.ndjson", witnessLine("wardryx", "identity_mismatch", token("agent-token")), false},
		{"a page was fetched under a static key", "scopyx.ndjson", witnessLine("scopyx", "web_fetch", ""), false},
		{"a page was refused under a static key", "scopyx.ndjson", witnessLine("scopyx", "web_blocked", ""), false},
		{"spend under a proven delegation to it", "tokenfuse.ndjson", witnessLine("tokenfuse", "budget_exhausted", byAgent+key), true},
		{"a proven delegation to somebody else", "tokenfuse.ndjson", witnessLine("tokenfuse", "budget_exhausted", `,"on_behalf_of":["`+planner+`","agent://acme.example/other"]`+key), false},
		{"a delegation nobody proved", "tokenfuse.ndjson", witnessLine("tokenfuse", "budget_exhausted", byAgent), false},
		{"a proof with no key in it", "tokenfuse.ndjson", witnessLine("tokenfuse", "budget_exhausted", byAgent+`,"delegation_proof":{"jti":"j"}`), false},
		{"a proof with no token in it", "tokenfuse.ndjson", witnessLine("tokenfuse", "budget_exhausted", byAgent+`,"delegation_proof":{"jkt":"k"}`), false},
		{"a proof that is no object", "tokenfuse.ndjson", witnessLine("tokenfuse", "budget_exhausted", byAgent+`,"delegation_proof":true`), false},
		{"spend under a header", "tokenfuse.ndjson", witnessLine("tokenfuse", "budget_exhausted", ""), false},
		{"a producer that checks nobody", "mockryx.ndjson", witnessLine("mockryx", "delegation_issued", byAgent+key), false},
		{"an unknown type", "tokenfuse.ndjson", witnessLine("tokenfuse", "zz", ""), false},
		{"a file nothing declares", "zz.ndjson", witnessLine("zz", "delegation_issued", token("agent-token")[:len(token("agent-token"))-1]+"}"+byAgent+key), false},
	}
}

// claimedPlanner is a graph's own part of the case: a Passport that binds planner,
// and a process that says it is planner.
func claimedPlanner(t *testing.T) (passports string, seen func(g *graph.Store)) {
	t.Helper()
	passports = busDir(t, map[string]string{"p.json": `{"schema":"taipanbox.dev/agent-passport/v0.1","id":"` + planner + `","owner":"o","attestation":{"method":"spiffe-svid"}}`})
	return passports, func(g *graph.Store) {
		g.AddEvent(model.Event{IdentityID: ebpfcapture.ClaimedPrefix + planner, Type: model.EventEgress, Resource: "203.0.113.7:443"})
	}
}

func unattested(g graph.Reader) string {
	for _, a := range runDetectors(g) {
		if a.Detector == "claimed_agent_unattested" {
			return a.Summary
		}
	}
	return ""
}

// TestOnlyACheckedCredentialSaysTheAgentIsAttested: any event in the agent's name
// used to take the finding away, one of an unknown type in a file nothing declares
// as well.
func TestOnlyACheckedCredentialSaysTheAgentIsAttested(t *testing.T) {
	passports, seen := claimedPlanner(t)
	for _, w := range witnesses() {
		dir := busDir(t, map[string]string{w.file: w.line})
		loads := loadList{}
		if err := loads.Set("tokenfuse:" + filepath.Join(dir, w.file)); err != nil {
			t.Fatal(err)
		}
		captureStderr(t, func() {
			g, err := buildGraph("", "", "", "", "", "", passports, loads)
			if err != nil {
				t.Fatal(err)
			}
			seen(g.(*graph.Store))
			if quiet := unattested(g) == ""; quiet != w.proof {
				t.Errorf("%s: quiet %v, want %v", w.name, quiet, w.proof)
			}
		})
	}
}

// TestAFindingSaysThatOnlyAnUndeclaredStreamCallsItAnAgent, and says nothing of the
// kind once anybody else does.
func TestAFindingSaysThatOnlyAnUndeclaredStreamCallsItAnAgent(t *testing.T) {
	dir, _ := disputes(t)
	const says = "; only 000 (undeclared stream) calls it an agent"
	for _, c := range []struct {
		id    string
		loads []string
		want  bool
	}{
		{keyUser, []string{"aws_iam:aws.json", "tokenfuse:000.ndjson"}, true},
		{keyUser, []string{"aws_iam:aws.json", "tokenfuse:000.ndjson", "wardryx:wardryx.ndjson"}, false},
		{"agent://acme.example/new", []string{"tokenfuse:000.ndjson"}, true},
		{planner, []string{"agents:agents.json", "tokenfuse:000.ndjson"}, false},
	} {
		loads := loadList{}
		for _, l := range c.loads {
			source, file, _ := strings.Cut(l, ":")
			if err := loads.Set(source + ":" + filepath.Join(dir, file)); err != nil {
				t.Fatal(err)
			}
		}
		captureStderr(t, func() {
			g, err := buildGraph("", "", "", "", "", "", "", loads)
			if err != nil {
				t.Fatal(err)
			}
			found := 0
			for _, a := range runDetectors(g) {
				if a.IdentityID != c.id {
					continue
				}
				switch a.Detector {
				case "attestation_missing", "bom_incomplete", "agent_shadow_tool":
				case "orphaned_nhi":
					if c.id == keyUser {
						continue // an IAM user, whoever calls it an agent
					}
				default:
					continue
				}
				found++
				if strings.HasSuffix(a.Summary, says) != c.want {
					t.Errorf("%s from %v, %s: %q, want the word of the undeclared stream named: %v", c.id, c.loads, a.Detector, a.Summary, c.want)
				}
			}
			if found == 0 {
				t.Errorf("%s from %v: no finding", c.id, c.loads)
			}
		})
	}
}

// TestTwoInventoriesDoNotTakeTurnsOverAnOwner: the last file with an owner in it
// used to give it. A Passport is layered onto the inventories, as the README says,
// and between two inventories the name decides.
func TestTwoInventoriesDoNotTakeTurnsOverAnOwner(t *testing.T) {
	said := func(source, v string) model.Identity {
		return model.Identity{ID: "x", Source: source, Type: model.IdentityAgent, Owner: v + "-owner", Runtime: v + "-runtime", Parent: v + "-parent", Attestation: v + "-attestation"}
	}
	all := []model.Identity{said("passport", "p"), said("azure", "z"), said("agents", "a"), {ID: "x", Source: "aws_iam", Type: model.IdentityServiceAccount}, {ID: "x", Source: "tokenfuse", Type: model.IdentityAgent}}
	for _, c := range []struct{ without, want string }{{"", "p"}, {"passport", "a"}} {
		for _, order := range permutations(len(all)) {
			g, named := graph.New(nil), []string{}
			for _, i := range order {
				if all[i].Source != c.without {
					g.AddIdentity(all[i])
					named = append(named, all[i].Source)
				}
			}
			id, w := g.Identities()[0], said("", c.want)
			if id.Owner != w.Owner || id.Runtime != w.Runtime || id.Parent != w.Parent || id.Attestation != w.Attestation {
				t.Errorf("%v: %s, %s, %s, %s, want those of %s", named, id.Owner, id.Runtime, id.Parent, id.Attestation, c.want)
			}
		}
	}
}

// TestAnUndeclaredFileDoesNotVouchForAClaim: a process that names itself after an
// agent nobody has on record is a finding, and one line in a file nothing declares
// used to be record enough.
func TestAnUndeclaredFileDoesNotVouchForAClaim(t *testing.T) {
	const claim = "claimed_agent_unknown"
	for _, c := range []struct {
		name  string
		files map[string]string
		known bool
	}{
		{"nobody", map[string]string{"wardryx.ndjson": chainLine("wardryx", "agent://acme.example/other")}, false},
		{"an undeclared file", map[string]string{"zz.ndjson": witnessLine("zz", "run_started", "")}, false},
		{"a declared stream", map[string]string{"wardryx.ndjson": witnessLine("wardryx", "policy_allow", "")}, true},
		{"both", map[string]string{"000.ndjson": witnessLine("000", "run_started", ""), "wardryx.ndjson": witnessLine("wardryx", "policy_allow", "")}, true},
	} {
		dir := busDir(t, c.files)
		loads := loadList{}
		if err := loads.Set("tokenfuse:" + filepath.Join(dir, "*.ndjson")); err != nil {
			t.Fatal(err)
		}
		captureStderr(t, func() {
			g, err := buildGraph("", "", "", "", "", "", "", loads)
			if err != nil {
				t.Fatal(err)
			}
			g.(*graph.Store).AddEvent(model.Event{IdentityID: ebpfcapture.ClaimedPrefix + planner, Type: model.EventEgress, Resource: "api.openai.com:443"})
			found := ""
			for _, a := range runDetectors(g) {
				if a.Detector == claim {
					found = a.Summary
				}
			}
			if (found == "") != c.known {
				t.Errorf("%s: finding %q, want silence %v", c.name, found, c.known)
			}
			if says := strings.Contains(found, "zz (undeclared stream)"); says != (c.files["zz.ndjson"] != "") {
				t.Errorf("%s: %q, want the file named only where there is one", c.name, found)
			}
		})
	}
}
