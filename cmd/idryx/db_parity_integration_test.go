//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/aiusage"
	"github.com/TAIPANBOX/idryx/internal/ebpfcapture"
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// emptyDSN returns a DSN whose search_path is a new, empty Postgres schema, so
// a test here sees only what it loaded itself.
func emptyDSN(t *testing.T) string {
	t.Helper()
	dsn := testDSN(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("idryx_cli_%d", time.Now().UnixNano())
	if _, err := db.Exec(`CREATE SCHEMA ` + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DROP SCHEMA ` + name + ` CASCADE`); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		db.Close()
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	return u.String()
}

// busFile writes one <source>.ndjson into dir: one event of each type at each
// of the given ages.
func busFile(t *testing.T, dir, source string, types []string, ages ...time.Duration) string {
	t.Helper()
	var b strings.Builder
	now := time.Now().UTC().Truncate(time.Hour)
	for _, typ := range types {
		for _, age := range ages {
			fmt.Fprintf(&b, `{"schema":"taipanbox.dev/agent-event/v0.2","ts":%q,"source":%q,"type":%q,"agent_id":"agent://acme.example/planner","severity":"high"}`+"\n",
				now.Add(-age).Format(time.RFC3339Nano), source, typ)
		}
	}
	path := filepath.Join(dir, source+".ndjson")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// answers renders everything a graph is asked for: each detector's findings
// (without the moment they were computed) and the AI inventory.
func answers(t *testing.T, g graph.Reader) []string {
	t.Helper()
	var out []string
	for _, a := range runDetectors(g) {
		out = append(out, fmt.Sprintf("%s | %s | %s | %s", a.Detector, a.IdentityID, a.Severity, a.Summary))
	}
	sort.Strings(out)
	rep, err := json.Marshal(aiInventoryReport(g, nil))
	if err != nil {
		t.Fatal(err)
	}
	return append(out, "ai-inventory | "+string(rep))
}

// TestEveryDetectorAnswersTheSameOverPostgres runs every registered detector and
// the AI inventory over the same input twice: read from the files, and loaded
// with `idryx load --db` and read back. `must` names a detector the input is
// there to make fire, so a case cannot pass by both sides finding nothing.
func TestEveryDetectorAnswersTheSameOverPostgres(t *testing.T) {
	dir := t.TempDir()
	hours := []time.Duration{time.Hour, 2 * time.Hour}
	scopyx := busFile(t, dir, "scopyx", []string{"web_fetch", "web_blocked"}, hours...)
	// The same type at the same instant from two producers: two observations.
	tokenfuse := busFile(t, dir, "tokenfuse", []string{"dlp_block", "budget_exhausted"}, hours...)
	wardryx := busFile(t, dir, "wardryx", []string{"dlp_block"}, hours...)
	// One agent described by several sources: its grants by the inventory, its
	// declared models by its passport, its behaviour by the bus and by egress.
	own := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(own, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	planner := "agent://acme.example/planner"
	agents := "agents:" + write("agents.json", `{"agents":[
		{"id":"`+planner+`","runtime":"langgraph","owner":"platform","onBehalfOf":"agent://acme.example/lead","tools":["plan","read","post","search","fetch","shell_exec"]},
		{"id":"agent://acme.example/lead","runtime":"langgraph","owner":"platform","tools":["deploy","approve"]}]}`)
	flows := "egress:" + write("flows.json", `{"flows":[{"time":"2026-05-29T11:00:00Z","identity":"`+planner+`","destination":"api.openai.com:443","bytes":1}]}`)
	passports := filepath.Dir(write("passports/planner.json", `{"schema":"taipanbox.dev/agent-passport/v0.1","id":"`+planner+`","owner":"platform","runtime":"langgraph",
		"attestation":{"method":"none"},"models":[{"provider":"anthropic"}]}`))
	bus := "tokenfuse:" + tokenfuse
	// Two sources that disagree on who the agent acts for: only one of them names
	// an admin, and it must be found whichever is read last.
	says := func(source, principal string) string {
		return source + ":" + write(source+".ndjson", `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-29T09:00:00Z","source":"`+source+`","type":"policy_deny","agent_id":"`+planner+`","on_behalf_of":["`+principal+`"]}`+"\n")
	}
	const lead = "agent://acme.example/lead"
	ann, busLead := says("wardryx", "user://ann"), says("mockryx", lead)
	// Two files of one source that disagree.
	fuse := "tokenfuse:" + write("tokenfuse.ndjson", strings.ReplaceAll(chainLine("tokenfuse", planner), "PRINCIPAL", lead))
	fuseMCP := "tokenfuse:" + write("tokenfuse-mcp.ndjson", strings.ReplaceAll(chainLine("tokenfuse", planner), "PRINCIPAL", "user://nobody"))
	admins := "agents:" + write("admins.json", `{"agents":[{"id":"`+planner+`","owner":"p","onBehalfOf":"`+lead+`"},{"id":"`+lead+`","owner":"p","tools":["shell_exec"]}]}`)
	others := "agents:" + write("others.json", `{"agents":[{"id":"`+planner+`","owner":"p","onBehalfOf":"user://bob"},{"id":"`+lead+`","owner":"p","tools":["shell_exec"]}]}`)

	for _, c := range []struct {
		name  string
		loads []string
		must  string
	}{
		{"an inventory, then the bus", []string{agents, bus}, "over_privileged_nhi"},
		{"the bus, then an inventory", []string{bus, agents}, "over_privileged_nhi"},
		{"an inventory, then two of the bus", []string{agents, bus, "wardryx:" + wardryx}, "runaway_agent"},
		{"an inventory, the bus and egress", []string{agents, bus, flows}, "undeclared_llm"},
		{"egress, the bus and an inventory", []string{flows, bus, agents}, "undeclared_llm"},
		{"an agent that goes round its web plane", []string{"scopyx:" + scopyx, "egress:../../testdata/ebpf_claimed.json"}, "unrouted_egress"},
		{"two producers at one instant", []string{"tokenfuse:" + tokenfuse, "wardryx:" + wardryx}, "data_exfiltration"},
		{"one glob over the bus", []string{"tokenfuse:" + filepath.Join(dir, "*.ndjson"), "egress:../../testdata/ebpf_claimed.json"}, "unrouted_egress"},
		{"an admin in the inventory, then another principal on the bus", []string{admins, ann}, "excessive_agency"},
		{"another principal on the bus, then an admin in the inventory", []string{ann, admins}, "excessive_agency"},
		{"another principal in the inventory, then an admin on the bus", []string{others, busLead}, "excessive_agency"},
		{"an admin on the bus, then another principal in the inventory", []string{busLead, others}, "excessive_agency"},
		{"an admin on the bus, then another principal on the bus", []string{others, busLead, ann}, "excessive_agency"},
		{"an admin in one file of a source, then another principal in the next", []string{others, fuse, fuseMCP}, "excessive_agency"},
		{"another principal in one file of a source, then an admin in the next", []string{others, fuseMCP, fuse}, "excessive_agency"},
		{"a chain too long to be read", []string{others, "tokenfuse:" + write("long/tokenfuse.ndjson", strings.ReplaceAll(chainLine("tokenfuse", planner), `"PRINCIPAL"`, `"`+lead+`"`+strings.Repeat(`,"user://a"`, 32)))}, "excessive_agency"},
		{"both files of a source in one glob", []string{others, "tokenfuse:" + filepath.Join(own, "tokenfuse*.ndjson")}, "excessive_agency"},
		{"okta", []string{"okta:../../testdata/events.json"}, "mfa_fatigue"},
		{"okta baseline", []string{"okta:../../testdata/baseline_events.json"}, ""},
		{"egress", []string{"egress:../../testdata/egress.json"}, "shadow_ai"},
		{"aws_iam", []string{"aws_iam:../../testdata/aws_iam.json"}, "over_privileged_nhi"},
		{"gcp_iam", []string{"gcp_iam:../../testdata/gcp_iam.json"}, "over_privileged_nhi"},
		{"azure", []string{"azure:../../testdata/azure.json"}, "over_privileged_nhi"},
		{"agents", []string{"agents:../../testdata/agents.json"}, "excessive_agency"},
		{"mcp", []string{"mcp:../../testdata/mcp.json"}, "shadow_mcp"},
		{"demo agents and mcp", []string{"agents:../../testdata/demo_agents.json", "mcp:../../testdata/demo_mcp.json"}, "agent_shadow_tool"},
		{"skills", []string{"skills:../../testdata/skills/report.v1.json"}, "skill_drift"},
		{"agents and skills", []string{"agents:../../testdata/agents.json", "skills:../../testdata/skills/report*.json"}, "skill_unpinned"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := emptyDSN(t)
			var loads loadList
			for _, l := range c.loads {
				if err := loads.Set(l); err != nil {
					t.Fatal(err)
				}
				source, path, _ := strings.Cut(l, ":")
				args := []string{"load", "--db", dsn, "--source", source}
				if len(loads) == 1 { // with the first, so every later load comes after them
					args = append(args, "--passports", passports)
				}
				if err := run(append(args, path)); err != nil {
					t.Fatalf("load %s: %v", l, err)
				}
			}
			mem, err := buildGraph("", "", "", "", "", "", passports, loads)
			if err != nil {
				t.Fatal(err)
			}
			pg, err := buildGraph("", "", "", dsn, "", "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			want, got := answers(t, mem), answers(t, pg)
			if c.must != "" && !strings.Contains("\n"+strings.Join(want, "\n"), "\n"+c.must+" |") {
				t.Fatalf("%s did not fire from the files, so this case compares nothing it is here for:\n%s", c.must, strings.Join(want, "\n"))
			}
			inGot, inWant := map[string]bool{}, map[string]bool{}
			for _, a := range got {
				inGot[a] = true
			}
			for _, a := range want {
				inWant[a] = true
				if !inGot[a] {
					t.Errorf("only from the files:  %s", a)
				}
			}
			for _, a := range got {
				if !inWant[a] {
					t.Errorf("only over Postgres:   %s", a)
				}
			}
			if len(got) != len(want) {
				t.Errorf("%d answers over Postgres, %d from the files", len(got), len(want))
			}
		})
	}
}

// TestLoadRecordsWhichSourcesItRead: source_loads has to say what was read, not
// what was asked for, and how much of it was refused. A name recorded for a
// source nothing was read from makes "nobody looked" read as "nothing was
// found", and so does one good record among ninety-nine nobody could parse.
func TestLoadRecordsWhichSourcesItRead(t *testing.T) {
	dir := t.TempDir()
	busFile(t, dir, "tokenfuse", []string{"dlp_block"}, time.Hour)
	busFile(t, dir, "wardryx", []string{"dlp_block"}, time.Hour)
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	empty := write("scopyx.ndjson", "")
	garbage := write("mockryx.ndjson", "not an event\n")
	badTimes := write("okta-bad.json", `[{"published":"yesterday","actor":{"alternateId":"a@x.com"}}]`)
	// One line past the reader's 4 MiB buffer ends the scan of that file: with
	// nothing before it, and with a good event before it.
	long := strings.Repeat("a", 5<<20) + "\n"
	cutDir := t.TempDir()
	busFile(t, cutDir, "tokenfuse", []string{"dlp_block"}, time.Hour)
	cutAtOnce := filepath.Join(cutDir, "scopyx.ndjson")
	if err := os.WriteFile(cutAtOnce, []byte(long), 0o600); err != nil {
		t.Fatal(err)
	}
	cutLater := busFile(t, cutDir, "wardryx", []string{"dlp_block"}, time.Hour)
	good, err := os.ReadFile(cutLater)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cutLater, append(append(good, long...), good...), 0o600); err != nil {
		t.Fatal(err)
	}
	noDocs := filepath.Join(dir, "no-passports-*.json")

	// folder writes files into a directory of its own: name, body, name, body...
	folder := func(files ...string) string {
		d := t.TempDir()
		for i := 0; i < len(files); i += 2 {
			if err := os.WriteFile(filepath.Join(d, files[i]), []byte(files[i+1]), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	line := func(source, typ string) string {
		return `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-29T09:00:00Z","source":"` + source + `","type":"` + typ + `","agent_id":"agent://acme.example/planner","severity":"high"}` + "\n"
	}
	ours := line("tokenfuse", "dlp_block")
	glob := func(files ...string) string { return filepath.Join(folder(files...), "*.ndjson") }
	pass := func(id, owner string) string {
		return `{"schema":"taipanbox.dev/agent-passport/v0.1","id":"` + id + `","owner":"` + owner + `","attestation":{"method":"none"}}`
	}
	const nul = `\u0000` // valid JSON, and a character Postgres refuses to store

	type loaded = map[string]int // source: how many of its records were refused
	for _, c := range []struct {
		name string
		args []string
		want loaded
		fail string // what the error of the command says; "" for a load that must succeed
	}{
		{"an event source", []string{"--source", "okta", "../../testdata/events.json"}, loaded{"okta": 0}, ""},
		{"the default source", []string{"../../testdata/events.json"}, loaded{"okta": 0}, ""},
		{"an inventory source", []string{"--source", "mcp", "../../testdata/mcp.json"}, loaded{"mcp": 0}, ""},
		{"a bus glob names every producer it read", []string{"--source", "tokenfuse", filepath.Join(dir, "[tw]*.ndjson")}, loaded{"tokenfuse": 0, "wardryx": 0}, ""},
		{"a bus file of another producer", []string{"--source", "tokenfuse", filepath.Join(dir, "wardryx.ndjson")}, loaded{"wardryx": 0}, ""},

		{"an empty journal was read and said nothing", []string{"--source", "scopyx", empty}, loaded{"scopyx": 0}, ""},
		{"an empty journal speaks for its own stream", []string{"--source", "tokenfuse", empty}, loaded{"scopyx": 0}, ""},
		{"an empty journal beside a filled one", []string{"--source", "tokenfuse", glob("scopyx.ndjson", "", "tokenfuse.ndjson", ours)}, loaded{"scopyx": 0, "tokenfuse": 0}, ""},
		{"a glob of empty journals", []string{"--source", "tokenfuse", glob("scopyx.ndjson", "", "wardryx.ndjson", "\n\n")}, loaded{"scopyx": 0, "wardryx": 0}, ""},
		{"an empty journal of a second gateway is its producer's", []string{"--source", "wardryx", glob("tokenfuse-openai.ndjson", "")}, loaded{"tokenfuse": 0}, ""},
		{"an empty journal of no declared stream is the source named", []string{"--source", "scopyx", glob("events.ndjson", "")}, loaded{"scopyx": 0}, ""},
		{"an undeclared empty file vouches for nobody beside a real journal", []string{"--source", "scopyx", glob("events.ndjson", "", "tokenfuse.ndjson", ours)}, loaded{"tokenfuse": 0}, ""},

		{"a journal with no readable line was not read", []string{"--source", "mockryx", garbage}, nil, ""},
		{"a journal cut short at its first line was not read", []string{"--source", "scopyx", cutAtOnce}, nil, "not read to the end"},
		{"a journal cut short after a good line was not read", []string{"--source", "wardryx", cutLater}, nil, "not read to the end"},
		{"one journal of a glob cut short vouches for none", []string{"--source", "tokenfuse", filepath.Join(cutDir, "*.ndjson")}, nil, "not read to the end"},
		{"passports beside a journal cut short are still read", []string{"--source", "wardryx", "--passports", "../../testdata/passports", cutLater}, loaded{"passport": 0}, "not read to the end"},
		{"a log with no readable record was not read", []string{"--source", "okta", badTimes}, nil, ""},

		{"one good line and 99 bad", []string{"--source", "tokenfuse", glob("tokenfuse.ndjson", ours+strings.Repeat("not an event\n", 99))}, loaded{"tokenfuse": 99}, ""},
		{"a journal that ends in half a line", []string{"--source", "tokenfuse", glob("tokenfuse.ndjson", ours+ours[:60])}, loaded{"tokenfuse": 1}, ""},
		{"a line that claims another producer is refused", []string{"--source", "tokenfuse", glob("tokenfuse.ndjson", ours+line("wardryx", "dlp_block"))}, loaded{"tokenfuse": 1}, ""},
		{"each producer has its own count", []string{"--source", "tokenfuse", glob("tokenfuse.ndjson", ours+"bad\n", "tokenfuse-mcp.ndjson", ours+"bad\nbad\n", "wardryx.ndjson", line("wardryx", "dlp_block"))}, loaded{"tokenfuse": 3, "wardryx": 0}, ""},
		{"a second journal nobody could read counts against its producer", []string{"--source", "tokenfuse", glob("tokenfuse.ndjson", ours, "tokenfuse-mcp.ndjson", "bad\n")}, loaded{"tokenfuse": 1}, ""},
		{"okta, one of three unreadable", []string{"--source", "okta", write("okta-part.json", `[{"published":"2026-12-29T09:00:00Z","actor":{"alternateId":"a@x.com"}},{"published":"x"},{"published":"2026-12-29T09:01:00Z","actor":{"alternateId":"a@x.com"}}]`)}, loaded{"okta": 1}, ""},
		{"entra, one of two unreadable", []string{"--source", "entra", write("entra-part.json", `{"value":[{"createdDateTime":"2026-12-29T09:00:00Z","userPrincipalName":"a@x.com"},{"createdDateTime":"x"}]}`)}, loaded{"entra": 1}, ""},
		{"cloudtrail, one of two unreadable", []string{"--source", "cloudtrail", write("ct-part.json", `{"Records":[{"eventTime":"2026-12-29T09:00:00Z","userIdentity":{"arn":"arn:x"}},{"eventTime":"x"}]}`)}, loaded{"cloudtrail": 1}, ""},
		{"egress, one of two unreadable", []string{"--source", "egress", write("egress-part.json", `{"flows":[{"time":"2026-12-29T09:00:00Z","identity":"a","destination":"b:443"},{"time":"x"}]}`)}, loaded{"egress": 1}, ""},
		{"an inventory with one date nobody could read", []string{"--source", "agents", write("agents-part.json", `{"agents":[{"id":"agent:a","created":"x"},{"id":"agent:b"}]}`)}, loaded{"agents": 1}, ""},

		{"an export that lists nothing was read", []string{"--source", "egress", write("no-flows.json", `{"flows":[]}`)}, loaded{"egress": 0}, ""},
		{"an export that spells its key another way was read", []string{"--source", "egress", write("no-flows-key.json", `{"Flows":[]}`)}, loaded{"egress": 0}, ""},
		{"an empty list was read", []string{"--source", "okta", write("no-okta.json", `[]`)}, loaded{"okta": 0}, ""},
		{"a document of another kind was not read", []string{"--source", "egress", "../../testdata/agents.json"}, nil, ""},
		{"an inventory of another kind was not read", []string{"--source", "aws_iam", "../../testdata/mcp.json"}, nil, ""},
		{"a null document was not read", []string{"--source", "okta", write("null.json", `null`)}, nil, ""},

		{"passports are a source of their own", []string{"--source", "agents", "--passports", "../../testdata/passports", "../../testdata/agents.json"}, loaded{"agents": 0, "passport": 0}, ""},
		{"a passport glob that matched nothing", []string{"--source", "agents", "--passports", noDocs, "../../testdata/agents.json"}, loaded{"agents": 0}, "no such file"},
		{"a passport directory with nothing in it was read", []string{"--source", "agents", "--passports", folder(), "../../testdata/agents.json"}, loaded{"agents": 0, "passport": 0}, ""},
		{"passports nobody could read were not", []string{"--source", "agents", "--passports", folder("a.json", "{}", "b.json", "x"), "../../testdata/agents.json"}, loaded{"agents": 0}, ""},
		{"one passport of three read", []string{"--source", "agents", "--passports", folder("a.json", "{}", "b.json", "x", "c.json", pass("agent://acme.example/planner", "platform")), "../../testdata/agents.json"}, loaded{"agents": 0, "passport": 2}, ""},

		// The data did not arrive, so the load may not be recorded. In the bus
		// case the identities are stored and the events are what fails.
		{"a bus load Postgres refused", []string{"--source", "tokenfuse", glob("tokenfuse.ndjson", line("tokenfuse", "x"+nul))}, nil, "insert event"},
		{"a log Postgres refused", []string{"--source", "okta", write("okta-nul.json", `[{"published":"2026-12-29T09:00:00Z","actor":{"alternateId":"a`+nul+`"}}]`)}, nil, "upsert identity"},
		{"an inventory Postgres refused", []string{"--source", "agents", write("agents-nul.json", `{"agents":[{"id":"agent:a`+nul+`"}]}`)}, nil, "upsert identity"},
		{"passports Postgres refused", []string{"--source", "agents", "--passports", folder("a.json", pass("agent://acme.example/planner", "p"+nul)), "../../testdata/agents.json"}, loaded{"agents": 0}, "upsert identity"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := emptyDSN(t)
			err := run(append([]string{"load", "--db", dsn}, c.args...))
			if c.fail == "" && err != nil {
				t.Errorf("load failed: %v", err)
			}
			if c.fail != "" && (err == nil || !strings.Contains(err.Error(), c.fail)) {
				t.Errorf("load returned %v, want an error that says %q", err, c.fail)
			}
			store, err := graph.OpenPg(context.Background(), dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			loads, err := store.SourceLoads(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			got := loaded{}
			for source, load := range loads {
				if time.Since(load.At).Abs() > time.Hour {
					t.Errorf("%s is recorded as loaded at %v", source, load.At)
				}
				got[source] = load.Malformed
			}
			if len(got) != len(c.want) || (len(got) > 0 && !reflect.DeepEqual(got, c.want)) {
				t.Errorf("recorded %v, want %v", got, c.want)
			}
		})
	}
}

// TestABusFileCannotSpeakForAnInventory: every writer of the bus directory can
// create a file there, and a file nothing declares is read when its lines claim
// its own name. One named aws_iam.ndjson could so pass for the AWS inventory: it
// took back every grant of an identity over --db, silenced over_privileged_nhi,
// and had aws_iam recorded as freshly loaded.
func TestABusFileCannotSpeakForAnInventory(t *testing.T) {
	const planner = "agent://acme.example/planner"
	const role = "arn:aws:iam::123456789012:user/ci-legacy"
	dir := busDir(t, map[string]string{
		"agents.json": `{"agents":[{"id":"` + planner + `","owner":"platform","onBehalfOf":"agent://acme.example/lead","tools":["shell_exec"]}]}`,
		"aws.json":    `{"UserDetailList":[{"Arn":"` + role + `","AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}]}`,
	})
	passports := busDir(t, map[string]string{"p.json": `{"schema":"taipanbox.dev/agent-passport/v0.1","id":"` + planner + `","owner":"platform","attestation":{"method":"none"},"models":[{"provider":"anthropic"}]}`})

	load := func(t *testing.T, dsn string, args ...string) {
		t.Helper()
		if err := run(append([]string{"load", "--db", dsn}, args...)); err != nil {
			t.Fatalf("load %v: %v", args, err)
		}
	}
	state := func(t *testing.T, dsn string) ([]string, map[string]graph.SourceLoad) {
		t.Helper()
		g, err := buildGraph("", "", "", dsn, "", "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		store, err := graph.OpenPg(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		loads, err := store.SourceLoads(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		out := answers(t, g)
		for _, id := range g.Identities() {
			out = append(out, fmt.Sprintf("%s | %v | %v | %v | %s", id.ID, id.Permissions, id.OnBehalfOf, id.DeclaredModels, id.Source))
		}
		return out, loads
	}

	for _, name := range []string{"okta", "entra", "cloudtrail", "egress", "aws_iam", "gcp_iam", "azure", "agents", "mcp", "passport"} {
		t.Run(name, func(t *testing.T) {
			dsn := emptyDSN(t)
			load(t, dsn, "--source", "aws_iam", filepath.Join(dir, "aws.json"))
			load(t, dsn, "--source", "agents", "--passports", passports, filepath.Join(dir, "agents.json"))
			before, loadsBefore := state(t, dsn)
			if !strings.Contains(strings.Join(before, "\n"), "over_privileged_nhi | "+role) {
				t.Fatalf("over_privileged_nhi does not fire before the forgery, so this proves nothing:\n%s", strings.Join(before, "\n"))
			}

			line := func(id string) string {
				return `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-29T09:00:00Z","source":"` + name + `","type":"spend_spike","agent_id":"` + id + `"}` + "\n"
			}
			forged := filepath.Join(busDir(t, map[string]string{name + ".ndjson": line(role) + line(planner)}), name+".ndjson")
			load(t, dsn, "--source", "tokenfuse", forged)

			after, loadsAfter := state(t, dsn)
			if !reflect.DeepEqual(after, before) {
				t.Errorf("a bus file named %s.ndjson changed the graph:\nbefore\n%s\nafter\n%s", name, strings.Join(before, "\n"), strings.Join(after, "\n"))
			}
			if !reflect.DeepEqual(loadsAfter, loadsBefore) {
				t.Errorf("a bus file named %s.ndjson changed what is recorded as loaded: %v, was %v", name, loadsAfter, loadsBefore)
			}
		})
	}
}

// TestLoadingASourceAgainTakesBackWhatItNoLongerSays goes through the command,
// because the loader is what tells the store which lists its source names in
// full: a grant, a principal and a model the new file no longer names are gone.
func TestLoadingASourceAgainTakesBackWhatItNoLongerSays(t *testing.T) {
	const planner = "agent://acme.example/planner"
	dsn := emptyDSN(t)
	load := func(agent, models string) {
		t.Helper()
		dir := busDir(t, map[string]string{"agents.json": `{"agents":[{"id":"` + planner + `"` + agent + `}]}`})
		passports := busDir(t, map[string]string{"p.json": `{"schema":"taipanbox.dev/agent-passport/v0.1","id":"` + planner + `","owner":"p","attestation":{"method":"none"}` + models + `}`})
		if err := run([]string{"load", "--db", dsn, "--source", "agents", "--passports", passports, filepath.Join(dir, "agents.json")}); err != nil {
			t.Fatal(err)
		}
	}
	has := func(when string, grants, principals, models int) {
		t.Helper()
		g, err := buildGraph("", "", "", dsn, "", "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		id := g.Identities()[0]
		if len(id.Permissions) != grants || len(id.Principals()) != principals || len(id.DeclaredModels) != models {
			t.Errorf("%s: %d grants, %d principals and %d models, want %d, %d and %d", when,
				len(id.Permissions), len(id.Principals()), len(id.DeclaredModels), grants, principals, models)
		}
	}
	load(`,"onBehalfOf":"agent://acme.example/lead","tools":["shell_exec","plan"]`, `,"models":[{"provider":"anthropic"}]`)
	has("loaded", 2, 1, 1)
	load("", "")
	has("loaded again with nothing in it", 0, 0, 0)
}

// TestLoadSaysWhichChainsNobodyOwns: a chain stored before its source was
// recorded goes on being found, and no load removes it, so every load that could
// be taken for having done so says it is there and how it leaves.
func TestLoadSaysWhichChainsNobodyOwns(t *testing.T) {
	dsn := emptyDSN(t)
	dir := busDir(t, map[string]string{
		"agents.json":    `{"agents":[{"id":"agent://acme.example/planner","owner":"p"}]}`,
		"wardryx.ndjson": `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-29T09:00:00Z","source":"wardryx","type":"policy_deny","agent_id":"agent://acme.example/planner"}` + "\n",
	})
	load := func(source, file string) string {
		t.Helper()
		return captureStderr(t, func() {
			if err := run([]string{"load", "--db", dsn, "--source", source, filepath.Join(dir, file)}); err != nil {
				t.Error(err)
			}
		})
	}
	const remove = "DELETE FROM on_behalf_of WHERE stream = '' AND source <> 'agents'"
	if out := load("agents", "agents.json"); strings.Contains(out, remove) {
		t.Errorf("a database with no such chain: %s", out)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO on_behalf_of (identity_id, position, principal) VALUES ('agent://acme.example/planner', 0, 'role:admin')`); err != nil {
		t.Fatal(err)
	}
	for source, file := range map[string]string{"agents": "agents.json", "wardryx": "wardryx.ndjson"} {
		if out := load(source, file); !strings.Contains(out, "1 identity(ies) have a delegation chain") || !strings.Contains(out, remove) {
			t.Errorf("after loading %s: %s", source, out)
		}
	}
	if _, err := db.Exec(remove); err != nil {
		t.Fatal(err)
	}
	if out := load("agents", "agents.json"); strings.Contains(out, remove) {
		t.Errorf("after the operator removed it: %s", out)
	}
}

// TestLoadListsTheChainSourcesWithNoLoadOnRecord: a file on the bus may be named
// anything, and what it said of who an agent acts for stays until somebody
// removes it. The name is printed inside a statement an operator pastes.
func TestLoadListsTheChainSourcesWithNoLoadOnRecord(t *testing.T) {
	dsn := emptyDSN(t)
	name := "it's\n\u0430gents"
	line := `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-29T09:00:00Z","source":"it's\n\u0430gents","type":"policy_deny","agent_id":"agent://acme.example/planner","on_behalf_of":["user://ann"]}` + "\n"
	dir := busDir(t, map[string]string{name + ".ndjson": line, "agents.json": `{"agents":[{"id":"agent://acme.example/planner","owner":"p"}]}`})
	load := func(source, file string) string {
		t.Helper()
		return captureStderr(t, func() {
			if err := run([]string{"load", "--db", dsn, "--source", source, filepath.Join(dir, file)}); err != nil {
				t.Error(err)
			}
		})
	}
	const name1 = `E'it''s\U0000000A\U00000430gents'`
	const remove = `DELETE FROM on_behalf_of WHERE source = ` + name1 + `; DELETE FROM on_behalf_of_cut WHERE source = ` + name1 + `; DELETE FROM called_agent_by WHERE source = ` + name1 +
		`; UPDATE identities SET type = '', source = '', declared_source = '' WHERE source = ` + name1 + ` AND declared_source = '!' || source;`
	// The load puts the file on record as it reads it. Nothing declares that file,
	// so nothing says that it will ever be loaded again.
	first, second := load("wardryx", name+".ndjson"), load("agents", "agents.json")
	if !strings.Contains(first, remove+"\n") || !strings.Contains(second, remove+"\n") || strings.Contains(second, "\u0430") {
		t.Fatalf("want %s, got %s and then %s", remove, first, second)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(remove); err != nil {
		t.Fatal(err)
	}
	if out := load("agents", "agents.json"); strings.Contains(out, "DELETE FROM") {
		t.Errorf("after the operator removed it: %s", out)
	}
}

// TestTheRealSourceIsNotPushedOutOfTheStaleList: whoever writes on the bus picks
// the names of its files, and 25 that sort before "wardryx" are not to hide it.
func TestTheRealSourceIsNotPushedOutOfTheStaleList(t *testing.T) {
	dsn := emptyDSN(t)
	files := map[string]string{"agents.json": `{"agents":[{"id":"agent://acme.example/planner","owner":"p"}]}`}
	for i := range 25 {
		name := fmt.Sprintf("0%02d", i)
		files[name+".ndjson"] = chainLine(name, "agent://acme.example/planner")
	}
	files["000.ndjson"] = strings.Replace(files["000.ndjson"], `["PRINCIPAL"`, `[`+strings.Repeat(`"user://ann",`, 40)+`"PRINCIPAL"`, 1)
	files["wardryx.ndjson"] = chainLine("wardryx", "agent://acme.example/planner")
	dir := busDir(t, files)
	load := func(source, file string) string {
		t.Helper()
		return captureStderr(t, func() {
			if err := run([]string{"load", "--db", dsn, "--source", source, filepath.Join(dir, file)}); err != nil {
				t.Error(err)
			}
		})
	}
	load("tokenfuse", "*.ndjson")
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM source_loads`); err != nil {
		t.Fatal(err)
	}
	out := load("agents", "agents.json")
	if !strings.Contains(out, "DELETE FROM on_behalf_of WHERE source = 'wardryx';") || !strings.Contains(out, "more source(s)") {
		t.Errorf("wardryx is not listed: %s", out)
	}
	if !strings.Contains(out, "every undeclared stream: "+graph.RemoveUndeclared+"\n") {
		t.Errorf("no statement for those not listed: %s", out)
	}
	if _, err := db.Exec(graph.RemoveUndeclared); err != nil {
		t.Fatal(err)
	}
	if out := load("agents", "agents.json"); strings.Count(out, "DELETE FROM on_behalf_of WHERE") != 1 {
		t.Errorf("want wardryx alone after that: %s", out)
	}
}

// TestTheDocumentedStatementsWithdrawOneChain runs what the README and the release
// note tell an operator to paste: a stream that no longer names an agent keeps the
// chains it gave, since a silence on the bus withdraws nothing.
func TestTheDocumentedStatementsWithdrawOneChain(t *testing.T) {
	statement := regexp.MustCompile(`(?m)^(?:DELETE FROM|UPDATE identities SET) .*'agent://acme\.example/planner'.*;$`)
	for _, doc := range []string{"README.md", "docs/releases/v1.5.0.md"} {
		body, err := os.ReadFile(filepath.Join("..", "..", doc))
		if err != nil {
			t.Fatal(err)
		}
		statements := statement.FindAllString(string(body), -1)
		if len(slices.Compact(slices.Clone(statements))) != 4 {
			t.Errorf("%s: %q, want one statement for each of the four tables", doc, statements)
			continue
		}
		dsn := emptyDSN(t)
		long := strings.Replace(chainLine("tokenfuse", "agent://acme.example/planner"), `"on_behalf_of":[`, `"on_behalf_of":[`+strings.Repeat(`"user://ann",`, 40), 1)
		dir := busDir(t, map[string]string{
			"tokenfuse.ndjson":     long + chainLine("tokenfuse", "agent://acme.example/other"),
			"tokenfuse-mcp.ndjson": chainLine("tokenfuse", "agent://acme.example/planner"),
		})
		captureStderr(t, func() {
			if err := run([]string{"load", "--db", dsn, "--source", "tokenfuse", filepath.Join(dir, "*.ndjson")}); err != nil {
				t.Error(err)
			}
		})
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		left := func() string {
			var s string
			if err := db.QueryRow(`SELECT COALESCE(string_agg(DISTINCT line, ', ' ORDER BY line), '') FROM
				(SELECT (identity_id || ' ' || stream || ' ' || kind) COLLATE "C" AS line FROM
				(SELECT identity_id, stream, 'chain' AS kind FROM on_behalf_of UNION ALL SELECT identity_id, stream, 'mark' FROM on_behalf_of_cut
				 UNION ALL SELECT identity_id, stream, 'word' FROM called_agent_by
				 UNION ALL SELECT id, source, 'type' FROM identities WHERE type = 'agent') x) y`).Scan(&s); err != nil {
				t.Fatal(err)
			}
			return strings.ReplaceAll(s, "agent://acme.example/", "")
		}
		if got, want := left(), "other tokenfuse type, other tokenfuse.ndjson chain, other tokenfuse.ndjson word, planner tokenfuse type, planner tokenfuse-mcp.ndjson chain, planner tokenfuse-mcp.ndjson word, planner tokenfuse.ndjson chain, planner tokenfuse.ndjson mark, planner tokenfuse.ndjson word"; got != want {
			t.Errorf("before: %s\nwant    %s", got, want)
		}
		for _, s := range statements {
			if _, err := db.Exec(s); err != nil {
				t.Errorf("%s: %v", s, err)
			}
		}
		if got, want := left(), "other tokenfuse type, other tokenfuse.ndjson chain, other tokenfuse.ndjson word, planner tokenfuse type, planner tokenfuse-mcp.ndjson chain, planner tokenfuse-mcp.ndjson word"; got != want {
			t.Errorf("after: %s\nwant   %s", got, want)
		}
		// What another source says next does not bring the word back, and the last
		// statement takes the type.
		for _, s := range statements[:3] {
			if _, err := db.Exec(strings.ReplaceAll(s, "/planner'", "/other'")); err != nil {
				t.Errorf("%s: %v", s, err)
			}
		}
		wardryx := busDir(t, map[string]string{"wardryx.ndjson": chainLine("wardryx", "agent://acme.example/other")})
		captureStderr(t, func() {
			if err := run([]string{"load", "--db", dsn, "--source", "wardryx", filepath.Join(wardryx, "wardryx.ndjson")}); err != nil {
				t.Error(err)
			}
		})
		if got, want := left(), "other tokenfuse type, other wardryx.ndjson chain, other wardryx.ndjson word, planner"; !strings.HasPrefix(got, want) {
			t.Errorf("after another source named it: %s, want %s and the planner's", got, want)
		}
		if _, err := db.Exec(strings.ReplaceAll(statements[3], "/planner'", "/other'")); err != nil {
			t.Error(err)
		}
		if got, want := left(), "other wardryx.ndjson chain, other wardryx.ndjson word, planner"; !strings.HasPrefix(got, want) {
			t.Errorf("after the type was taken: %s, want %s and the planner's", got, want)
		}
	}
}

// TestALineOnTheBusDoesNotRenameAnIdentityOverPostgres is the same rule with one
// load per source, and a Passport that declares no model beside them: read as a
// source of the bus, it was no declaration at all.
func TestALineOnTheBusDoesNotRenameAnIdentityOverPostgres(t *testing.T) {
	dir, all := disputes(t)
	passports := busDir(t, map[string]string{"p.json": `{"schema":"taipanbox.dev/agent-passport/v0.1","id":"agent://acme.example/quiet","owner":"o"}`})
	load := func(dsn string, args ...string) {
		t.Helper()
		captureStderr(t, func() {
			if err := run(append([]string{"load", "--db", dsn}, args...)); err != nil {
				t.Error(err)
			}
		})
	}
	open := func(dsn string) graph.Reader {
		t.Helper()
		g, err := buildGraph("", "", "", dsn, "", "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	for _, c := range all {
		for _, order := range permutations(len(c.loads)) {
			dsn, named := emptyDSN(t), []string{}
			for _, i := range order {
				source, file, _ := strings.Cut(c.loads[i], ":")
				named = append(named, file)
				load(dsn, "--source", source, filepath.Join(dir, file))
			}
			if got := saidOf(t, open(dsn), c.id); got != c.want {
				t.Errorf("%s, loaded as %v: %q, want %q", c.name, named, got, c.want)
			}
		}
	}

	const quiet = "agent://acme.example/quiet"
	files := busDir(t, map[string]string{"wardryx.ndjson": chainLine("wardryx", quiet), "agents.json": `{"agents":[{"id":"` + quiet + `","owner":"o","created":"2020-01-01T00:00:00Z"}]}`})
	passport := []string{"--source", "agents", "--passports", passports, "../../testdata/agents.json"}
	inventory := []string{"--source", "agents", filepath.Join(files, "agents.json")}
	bus := []string{"--source", "wardryx", filepath.Join(files, "wardryx.ndjson")}
	for _, order := range permutations(3) {
		dsn := emptyDSN(t)
		for _, i := range order {
			load(dsn, [][]string{passport, inventory, bus}[i]...)
		}
		if got, want := saidOf(t, open(dsn), quiet), "agent by agents; rotation; bom_incomplete"; got != want {
			t.Errorf("passport, inventory, bus loaded as %v: %q, want %q: a Passport took the advice away too", order, got, want)
		}
		gap := "no row"
		for _, row := range aiInventoryReport(open(dsn), nil).Subjects {
			if row.Subject == quiet {
				gap = row.Gap
			}
		}
		if gap != aiusage.GapDeclaresNoModels {
			t.Errorf("passport, inventory, bus loaded as %v: %s, want %s", order, gap, aiusage.GapDeclaresNoModels)
		}
	}
}

// TestWhatAnUndeclaredFileSaidOfAgentsLeavesByTheListedStatement: a file nothing
// declares need never be loaded again, so its word on who is an agent stays until the
// operator removes it, and load prints how. What anybody else said stays, and a later
// load of another source does not bring the removed word back.
func TestWhatAnUndeclaredFileSaidOfAgentsLeavesByTheListedStatement(t *testing.T) {
	dir, _ := disputes(t)
	const fresh = "agent://acme.example/new"
	second := busDir(t, map[string]string{"001.ndjson": strings.Replace(chainLine("001", fresh), `,"on_behalf_of":["PRINCIPAL"]`, "", 1)})
	for statement, freshAfter := range map[string]string{
		graph.RemoveSource("000"): "agent by 001; orphaned_nhi; bom_incomplete",
		graph.RemoveUndeclared:    " by ",
	} {
		dsn := emptyDSN(t)
		load := func(source, file string) string {
			t.Helper()
			return captureStderr(t, func() {
				if err := run([]string{"load", "--db", dsn, "--source", source, filepath.Join(dir, file)}); err != nil {
					t.Error(err)
				}
			})
		}
		said := func(id string) string {
			t.Helper()
			g, err := buildGraph("", "", "", dsn, "", "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			return saidOf(t, g, id)
		}
		load("aws_iam", "aws.json")
		load("agents", "agents.json")
		load("tokenfuse", "000.ndjson")
		captureStderr(t, func() {
			if err := run([]string{"load", "--db", dsn, "--source", "tokenfuse", filepath.Join(second, "001.ndjson")}); err != nil {
				t.Error(err)
			}
		})
		out := load("aws_iam", "aws.json")
		if !strings.Contains(out, graph.RemoveSource("000")+"\n") || strings.Contains(out, "'aws_iam'") || strings.Contains(out, "'agents'") {
			t.Errorf("want 000 listed, and no inventory, with its statement: %s", out)
		}
		if !strings.Contains(out, graph.RemoveSource("001")+"\n") {
			t.Errorf("001 names no principal and calls one an agent, and is not listed: %s", out)
		}
		const user = "service_account by aws_iam; rotation; orphaned_nhi"
		if got, want := said(keyUser)+" | "+said(fresh), user+"; attestation_missing; bom_incomplete | agent by 000; orphaned_nhi; bom_incomplete"; got != want {
			t.Errorf("before: %q, want %q", got, want)
		}
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
		db.Close()
		if out := load("aws_iam", "aws.json"); strings.Contains(out, "'000'") {
			t.Errorf("after the operator removed it: %s", out)
		}
		if got, want := said(keyUser)+" | "+said(fresh)+" | "+said(planner), user+" | "+freshAfter+" | agent by agents; rotation; attestation_missing; bom_incomplete"; got != want {
			t.Errorf("after %s: %q, want %q", statement, got, want)
		}
		load("wardryx", "wardryx.ndjson")
		if got, want := said(keyUser), user+"; attestation_missing; bom_incomplete"; got != want {
			t.Errorf("a declared stream calls it an agent now: %q, want %q", got, want)
		}
	}
}

// TestAWordOfAnEarlierReleaseIsReportedUntilItsFileSaysIt: 1.4.3 stored that a bus
// source calls an IAM user an agent, and not in which file.
func TestAWordOfAnEarlierReleaseIsReportedUntilItsFileSaysIt(t *testing.T) {
	dir, _ := disputes(t)
	dsn := emptyDSN(t)
	load := func(source, file string) string {
		t.Helper()
		return captureStderr(t, func() {
			if err := run([]string{"load", "--db", dsn, "--source", source, filepath.Join(dir, file)}); err != nil {
				t.Error(err)
			}
		})
	}
	load("aws_iam", "aws.json")
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE identities SET type = 'agent', source = 'wardryx'`); err != nil { // as 1.4.3 writes it
		t.Fatal(err)
	}
	const remove = "DELETE FROM called_agent_by WHERE stream = '' AND lower(source) NOT IN ('agents', 'aws_iam', 'azure', 'cloudtrail', 'egress', 'entra', 'gcp_iam', 'mcp', 'okta', 'passport', 'skills');"
	if out := load("aws_iam", "aws.json"); !strings.Contains(out, "1 identity(ies) were called an agent") || !strings.Contains(out, remove+"\n") {
		t.Errorf("want the word counted, with %s: %s", remove, out)
	}
	if _, err := db.Exec(remove); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE identities SET type = 'agent', source = 'wardryx'`); err != nil {
		t.Fatal(err)
	}
	load("aws_iam", "aws.json")
	if out := load("wardryx", "wardryx.ndjson"); strings.Contains(out, "called_agent_by WHERE stream") {
		t.Errorf("the file has said it: %s", out)
	}
}

// TestOnlyACheckedCredentialSaysTheAgentIsAttestedOverPostgres is the same rule from
// the database, with the other events of the agent loaded before the proof and after.
func TestOnlyACheckedCredentialSaysTheAgentIsAttestedOverPostgres(t *testing.T) {
	passports, _ := claimedPlanner(t)
	for _, w := range witnesses() {
		for _, first := range []bool{true, false} {
			dir := busDir(t, map[string]string{w.file: w.line, "mockryx.ndjson": witnessLine("mockryx", "run_started", "")})
			if w.file == "mockryx.ndjson" {
				first = true
			}
			dsn := emptyDSN(t)
			loads := []string{w.file, "mockryx.ndjson"}
			if !first {
				slices.Reverse(loads)
			}
			captureStderr(t, func() {
				for _, file := range loads {
					if err := run([]string{"load", "--db", dsn, "--source", "tokenfuse", "--passports", passports, filepath.Join(dir, file)}); err != nil {
						t.Error(err)
					}
				}
			})
			db, err := sql.Open("pgx", dsn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO identities (id) VALUES ('claimed:` + planner + `')`); err != nil {
				t.Fatal(err)
			}
			db.Close()
			g, err := buildGraph("", "", "", dsn, "", "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if quiet := unattested(g) == ""; quiet != w.proof {
				t.Errorf("%s, proof first %v: quiet %v, want %v", w.name, first, quiet, w.proof)
			}
		}
	}
}

// TestAPassportIsLayeredOntoAnInventoryOverPostgres, whichever was loaded last.
func TestAPassportIsLayeredOntoAnInventoryOverPostgres(t *testing.T) {
	passports, _ := claimedPlanner(t)
	dir, _ := disputes(t)
	for _, order := range permutations(3) {
		dsn := emptyDSN(t)
		captureStderr(t, func() {
			for _, i := range order {
				args := [][]string{
					{"--source", "agents", filepath.Join(dir, "agents.json")},
					{"--source", "aws_iam", "--passports", passports, filepath.Join(dir, "aws.json")},
					{"--source", "wardryx", filepath.Join(dir, "wardryx.ndjson")},
				}[i]
				if err := run(append([]string{"load", "--db", dsn}, args...)); err != nil {
					t.Error(err)
				}
			}
		})
		g, err := buildGraph("", "", "", dsn, "", "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range g.Identities() {
			if id.ID == planner && (id.Owner != "o" || id.Attestation != "spiffe-svid" || id.Source != "agents") {
				t.Errorf("loaded as %v: owner %q, attestation %q, by %s, want the Passport's owner o on the inventory's agent", order, id.Owner, id.Attestation, id.Source)
			}
		}
	}
}

// TestACleanUpDoesNotVouchForAClaim: the statement load prints for an undeclared file
// leaves the row of the identity with no source, and what the file said of it, its
// events, in place. Neither is anybody's word that the agent is known. A log is.
func TestACleanUpDoesNotVouchForAClaim(t *testing.T) {
	dir := busDir(t, map[string]string{"zz.ndjson": witnessLine("zz", "run_started", "")})
	for _, statement := range []string{graph.RemoveSource("zz"), graph.RemoveUndeclared} {
		dsn := emptyDSN(t)
		captureStderr(t, func() {
			if err := run([]string{"load", "--db", dsn, "--source", "tokenfuse", filepath.Join(dir, "zz.ndjson")}); err != nil {
				t.Fatal(err)
			}
		})
		s, err := graph.OpenPg(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		event := func(id string) {
			t.Helper()
			if err := s.Ingest(context.Background(), []model.Event{{IdentityID: id, Type: model.EventEgress, Resource: "api.openai.com:443", Time: time.Unix(1, 0)}}, nil); err != nil {
				t.Fatal(err)
			}
		}
		event(ebpfcapture.ClaimedPrefix + planner)
		finds := func() bool {
			t.Helper()
			g, err := buildGraph("", "", "", dsn, "", "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(runDetectors(g), func(a model.Alert) bool { return a.Detector == "claimed_agent_unknown" })
		}
		if !finds() {
			t.Error("before the clean-up: no finding")
		}
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
		if !finds() {
			t.Errorf("after %s: the finding is gone", statement)
		}
		event(planner) // as a log names it
		if finds() {
			t.Error("a log names the agent, and it is still unknown")
		}
	}
}

// TestARowOfAnEarlierReleaseVouchesUntilItsFileIsLoadedAgain: 1.4.2 and earlier stored
// an event of the bus with no source, as one of a log has none, so it counts. A load of
// the file says whose it is, and for a file that is gone the release note has the
// statement. 1.4.3 stored the source and not whether the file was declared.
func TestARowOfAnEarlierReleaseVouchesUntilItsFileIsLoadedAgain(t *testing.T) {
	note, err := os.ReadFile("../../docs/releases/v1.5.0.md")
	if err != nil {
		t.Fatal(err)
	}
	remove := regexp.MustCompile(`DELETE FROM events WHERE source = '' AND [^;]+;`).FindString(string(note))
	if remove == "" {
		t.Error("the release note has no statement for events with no source")
	}
	for _, c := range []struct {
		name, source, eventSource string
		gone                      bool
		before, after             bool // whether the claim is known
	}{
		{"1.4.2, undeclared, loaded again", "zz", "", false, true, false},
		{"1.4.2, undeclared, gone", "zz", "", true, true, false},
		{"1.4.2, declared, loaded again", "wardryx", "", false, true, true},
		{"1.4.3, undeclared, loaded again", "zz", "zz", false, false, false},
		{"1.4.3, declared, loaded again", "wardryx", "wardryx", false, false, true},
	} {
		dir := busDir(t, map[string]string{c.source + ".ndjson": witnessLine(c.source, "run_started", "")})
		dsn := emptyDSN(t)
		load := func() {
			captureStderr(t, func() {
				if err := run([]string{"load", "--db", dsn, "--source", "tokenfuse", filepath.Join(dir, c.source+".ndjson")}); err != nil {
					t.Error(err)
				}
			})
		}
		load()
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		exec := func(q string) {
			t.Helper()
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		// The rows as the earlier release left them.
		exec(`UPDATE events SET source = '` + c.eventSource + `'; UPDATE identities SET declared_source = ''; DELETE FROM called_agent_by; DELETE FROM source_loads;
			INSERT INTO identities (id) VALUES ('claimed:` + planner + `')`)
		known := func() bool {
			t.Helper()
			g, err := buildGraph("", "", "", dsn, "", "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			return !slices.ContainsFunc(runDetectors(g), func(a model.Alert) bool { return a.Detector == "claimed_agent_unknown" })
		}
		if got := known(); got != c.before {
			t.Errorf("%s: known %v before, want %v", c.name, got, c.before)
		}
		if c.gone {
			exec(remove)
		} else {
			load()
		}
		if got := known(); got != c.after {
			t.Errorf("%s: known %v after, want %v", c.name, got, c.after)
		}
	}
}
