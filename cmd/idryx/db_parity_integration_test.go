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
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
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

	for _, c := range []struct {
		name  string
		loads []string
		must  string
	}{
		{"an agent that goes round its web plane", []string{"scopyx:" + scopyx, "egress:../../testdata/ebpf_claimed.json"}, "unrouted_egress"},
		{"two producers at one instant", []string{"tokenfuse:" + tokenfuse, "wardryx:" + wardryx}, "data_exfiltration"},
		{"one glob over the bus", []string{"tokenfuse:" + filepath.Join(dir, "*.ndjson"), "egress:../../testdata/ebpf_claimed.json"}, "unrouted_egress"},
		{"okta", []string{"okta:../../testdata/events.json"}, "mfa_fatigue"},
		{"okta baseline", []string{"okta:../../testdata/baseline_events.json"}, ""},
		{"egress", []string{"egress:../../testdata/egress.json"}, "shadow_ai"},
		{"aws_iam", []string{"aws_iam:../../testdata/aws_iam.json"}, "over_privileged_nhi"},
		{"gcp_iam", []string{"gcp_iam:../../testdata/gcp_iam.json"}, "over_privileged_nhi"},
		{"azure", []string{"azure:../../testdata/azure.json"}, "over_privileged_nhi"},
		{"agents", []string{"agents:../../testdata/agents.json"}, "excessive_agency"},
		{"mcp", []string{"mcp:../../testdata/mcp.json"}, "shadow_mcp"},
		{"demo agents and mcp", []string{"agents:../../testdata/demo_agents.json", "mcp:../../testdata/demo_mcp.json"}, "agent_shadow_tool"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := emptyDSN(t)
			var loads loadList
			for _, l := range c.loads {
				if err := loads.Set(l); err != nil {
					t.Fatal(err)
				}
				source, path, _ := strings.Cut(l, ":")
				if err := run([]string{"load", "--db", dsn, "--source", source, path}); err != nil {
					t.Fatalf("load %s: %v", l, err)
				}
			}
			mem, err := buildGraph("", "", "", "", "", "", "", loads)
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
// what was asked for. A name recorded for a source nothing was read from makes
// "nobody looked" read as "nothing was found".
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

	for _, c := range []struct {
		name string
		args []string
		want []string
	}{
		{"an event source", []string{"--source", "okta", "../../testdata/events.json"}, []string{"okta"}},
		{"the default source", []string{"../../testdata/events.json"}, []string{"okta"}},
		{"an inventory source", []string{"--source", "mcp", "../../testdata/mcp.json"}, []string{"mcp"}},
		{"a bus glob names every producer it read", []string{"--source", "tokenfuse", filepath.Join(dir, "[tw]*.ndjson")}, []string{"tokenfuse", "wardryx"}},
		{"a bus file of another producer", []string{"--source", "tokenfuse", filepath.Join(dir, "wardryx.ndjson")}, []string{"wardryx"}},
		{"an empty journal was read and said nothing", []string{"--source", "scopyx", empty}, []string{"scopyx"}},
		{"a journal with no readable line was not read", []string{"--source", "mockryx", garbage}, nil},
		{"a journal cut short at its first line was not read", []string{"--source", "scopyx", cutAtOnce}, nil},
		{"a journal cut short after a good line was not read", []string{"--source", "wardryx", cutLater}, nil},
		{"one journal of a glob cut short vouches for none", []string{"--source", "tokenfuse", filepath.Join(cutDir, "*.ndjson")}, nil},
		{"a log with no readable record was not read", []string{"--source", "okta", badTimes}, nil},
		{"an export that lists nothing was read", []string{"--source", "egress", write("no-flows.json", `{"flows":[]}`)}, []string{"egress"}},
		{"an empty list was read", []string{"--source", "okta", write("no-okta.json", `[]`)}, []string{"okta"}},
		{"a document of another kind was not read", []string{"--source", "egress", "../../testdata/agents.json"}, nil},
		{"an inventory of another kind was not read", []string{"--source", "aws_iam", "../../testdata/mcp.json"}, nil},
		{"a null document was not read", []string{"--source", "okta", write("null.json", `null`)}, nil},
		{"passports are a source of their own", []string{"--source", "agents", "--passports", "../../testdata/passports", "../../testdata/agents.json"}, []string{"agents", "passport"}},
		{"a passport glob that matched nothing", []string{"--source", "agents", "--passports", noDocs, "../../testdata/agents.json"}, []string{"agents"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dsn := emptyDSN(t)
			if err := run(append([]string{"load", "--db", dsn}, c.args...)); err != nil {
				t.Logf("load: %v", err)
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
			var got []string
			for source, at := range loads {
				if time.Since(at).Abs() > time.Hour {
					t.Errorf("%s is recorded as loaded at %v", source, at)
				}
				got = append(got, source)
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("recorded %q, want %q", got, c.want)
			}
		})
	}
}
