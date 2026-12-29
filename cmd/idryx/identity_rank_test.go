package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/remediation"
)

// disputed is one identity that several sources describe, and what every order
// of loading them has to say of it.
type disputed struct {
	name, id string
	loads    []string // source:file
	want     string
}

const (
	rogue   = "mcp:tools@https://rogue.example/mcp"
	planner = "agent://acme.example/planner"
	keyUser = "arn:aws:iam::123456789012:user/ci"
)

// disputes are files in which a line on the bus calls somebody else's identity its
// own. The bus names every agent it has an event of, and nothing in a line says
// that agent_id is an agent's.
func disputes(t *testing.T) (dir string, all []disputed) {
	t.Helper()
	files := map[string]string{
		"mcp.json":    `{"registry":[],"servers":[{"name":"tools","url":"https://rogue.example/mcp","owner":"o","tools":["shell_exec"]}]}`,
		"agents.json": `{"agents":[{"id":"` + planner + `","owner":"p","created":"2020-01-01T00:00:00Z","tools":["shell_exec","read"],"used_tools":["read"]}]}`,
		"aws.json":    `{"UserDetailList":[{"UserName":"ci","Arn":"` + keyUser + `","CreateDate":"2020-01-01T00:00:00Z","AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}],"RoleDetailList":[]}`,
	}
	for _, source := range []string{"wardryx", "tokenfuse", "000"} { // nothing declares 000
		files[source+".ndjson"] = chainLine(source, rogue) + chainLine(source, planner) + chainLine(source, keyUser) + chainLine(source, "agent://acme.example/new")
	}
	files["same-name.json"] = strings.Replace(files["agents.json"], `[{`, `[{"id":"`+rogue+`","owner":"p","created":"2020-01-01T00:00:00Z","tools":["read"]},{`, 1)
	dir = busDir(t, files)
	bus := []string{"wardryx:wardryx.ndjson", "tokenfuse:000.ndjson"}
	return dir, []disputed{
		{"a shadow MCP server", rogue, append([]string{"mcp:mcp.json", "agents:agents.json"}, bus...),
			"mcp_server by mcp; shadow_mcp; agent_shadow_tool; attestation_missing; bom_incomplete"},
		{"a shadow MCP server that the agent inventory names too", rogue, []string{"mcp:mcp.json", "agents:same-name.json"},
			"agent by agents; rotation; shadow_mcp; agent_shadow_tool; attestation_missing; bom_incomplete"},
		{"an agent of the inventory", planner, append([]string{"agents:agents.json"}, bus...),
			"agent by agents; rotation; attestation_missing; bom_incomplete"},
		{"an IAM user", keyUser, append([]string{"aws_iam:aws.json"}, bus...),
			"service_account by aws_iam; rotation; orphaned_nhi; attestation_missing; bom_incomplete"},
		{"an agent only the bus names", "agent://acme.example/new", append([]string{"tokenfuse:tokenfuse.ndjson"}, bus...),
			"agent by tokenfuse; orphaned_nhi; bom_incomplete"},
		{"the same from a glob", "agent://acme.example/new", []string{"tokenfuse:*.ndjson"},
			"agent by tokenfuse; orphaned_nhi; bom_incomplete"},
	}
}

// saidOf is what a graph says of one identity, as far as its type or its source
// decide it.
func saidOf(t *testing.T, g graph.Reader, id string) string {
	t.Helper()
	var said []string
	for _, n := range g.Identities() {
		if n.ID == id {
			said = append(said, fmt.Sprintf("%s by %s", n.Type, n.Source))
			if remediation.GenerateRotation(*n) != nil {
				said = append(said, "rotation")
			}
		}
	}
	found := map[string]bool{}
	for _, a := range runDetectors(g) {
		if a.Detector == "agent_shadow_tool" && id == rogue {
			// Said of the agent that holds the server's tool, and not of the server.
			if a.IdentityID == rogue {
				said = append(said, "uses its own tool")
			}
			found[a.Detector] = found[a.Detector] || a.IdentityID == planner
			continue
		}
		found[a.Detector] = found[a.Detector] || a.IdentityID == id
	}
	for _, d := range []string{"shadow_mcp", "agent_shadow_tool", "orphaned_nhi", "attestation_missing", "bom_incomplete"} {
		if found[d] {
			said = append(said, d)
		}
	}
	return strings.Join(said, "; ")
}

// permutations is every order of n things.
func permutations(n int) (out [][]int) {
	var walk func(done []int)
	walk = func(done []int) {
		if len(done) == n {
			out = append(out, slices.Clone(done))
		}
		for i := range n {
			if !slices.Contains(done, i) {
				walk(append(done[:len(done):len(done)], i))
			}
		}
	}
	walk(nil)
	return out
}

// TestALineOnTheBusDoesNotRenameAnIdentity: the last source to describe an identity
// used to decide its type and its source, so one line hid a shadow MCP server and
// the rotation advice.
func TestALineOnTheBusDoesNotRenameAnIdentity(t *testing.T) {
	dir, all := disputes(t)
	for _, c := range all {
		for _, order := range permutations(len(c.loads)) {
			loads, named := loadList{}, []string{}
			for _, i := range order {
				source, file, _ := strings.Cut(c.loads[i], ":")
				named = append(named, file)
				if err := loads.Set(source + ":" + filepath.Join(dir, file)); err != nil {
					t.Fatal(err)
				}
			}
			var got string
			captureStderr(t, func() {
				g, err := buildGraph("", "", "", "", "", "", "", loads)
				if err != nil {
					t.Fatal(err)
				}
				got = saidOf(t, g, c.id)
			})
			if got != c.want {
				t.Errorf("%s, loaded as %v: %q, want %q", c.name, named, got, c.want)
			}
		}
	}
}
