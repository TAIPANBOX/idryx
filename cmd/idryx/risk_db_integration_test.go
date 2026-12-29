//go:build integration

package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// loadRiskEstate loads the files of an estate, one source at a time.
func loadRiskEstate(t *testing.T, dsn string, e estate) {
	t.Helper()
	loadOne(t, dsn, "agents", e.agents, "--passports", e.passports)
	loadOne(t, dsn, "aws_iam", e.iam)
	loadOne(t, dsn, "tokenfuse", e.bus)
	loadOne(t, dsn, "egress", e.egress)
	loadOne(t, dsn, "mcp", e.mcp)
}

func loadOne(t *testing.T, dsn, source, path string, extra ...string) {
	t.Helper()
	args := append([]string{"load", "--db", dsn, "--source", source}, extra...)
	if err := run(append(args, path)); err != nil {
		t.Fatalf("load %s: %v", source, err)
	}
}

// The levels over the database are the levels from the files, byte for byte.
func TestRiskOverPostgresIsTheRiskFromTheFiles(t *testing.T) {
	dsn := emptyDSN(t)
	e := writeEstate(t, nil)
	loadRiskEstate(t, dsn, e)

	files := riskOut(t, e.args(nil, "--format", "json"))
	db := riskOut(t, []string{"--db", dsn, "--format", "json"})
	if string(db) != string(files) {
		t.Errorf("over --db:\n%s\nfrom the files:\n%s", db, files)
	}
}

func TestRiskOverPostgresGoesByTheLatestLoadOfEachFile(t *testing.T) {
	dsn := emptyDSN(t)
	e := writeEstate(t, nil)
	loadRiskEstate(t, dsn, e)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	calm := func() string {
		for _, row := range levels(t, riskOut(t, []string{"--db", dsn, "--format", "json"})) {
			if strings.HasPrefix(row, "calm ") {
				return row
			}
		}
		return ""
	}
	want := func(step, row string) {
		t.Helper()
		if got := calm(); got != row {
			t.Errorf("%s: %q, want %q", step, got, row)
		}
	}
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.ReadFile(e.agents)
	if err != nil {
		t.Fatal(err)
	}
	want("as loaded", "calm baseline ")

	// The graph keeps what an earlier load said of calm. The inventory that no
	// longer lists it has not seen it. Its Passport still does.
	write(e.agents, `{"agents":[{"id":"`+td+`other","owner":"team","runtime":"k8s"}]}`)
	loadOne(t, dsn, "agents", e.agents)
	want("the inventory lists another", "calm unknown not_observed:permissions")
	// The passport still describes it, and permissions have no word left.
	write(e.agents, `{"agents":[]}`)
	loadOne(t, dsn, "agents", e.agents)
	want("an empty inventory", "calm unknown not_read:registry not_read:permissions")
	write(e.agents, string(original))
	loadOne(t, dsn, "agents", e.agents)
	want("loaded again", "calm baseline ")

	// Another file of the same name in another directory replaces nothing.
	other := filepath.Join(t.TempDir(), "tokenfuse.ndjson")
	write(other, "{\n")
	loadOne(t, dsn, "tokenfuse", other)
	loadOne(t, dsn, "tokenfuse", e.bus)
	want("a torn file beside a whole one", "calm unknown not_read:spend_firewall")
	if _, err := db.Exec(`DELETE FROM coverage_loads WHERE file = $1`, other); err != nil {
		t.Fatal(err)
	}
	want("the torn file gone", "calm baseline ")

	if _, err := db.Exec(`UPDATE coverage_loads SET last_loaded = last_loaded - interval '49 hours' WHERE source = 'egress'`); err != nil {
		t.Fatal(err)
	}
	want("egress loaded two days ago", "calm unknown not_read:egress")
	loadOne(t, dsn, "egress", e.egress)
	want("egress loaded again", "calm baseline ")

	// A database a release without this record filled: nothing is vouched for.
	if _, err := db.Exec(`DELETE FROM coverage_loads`); err != nil {
		t.Fatal(err)
	}
	want("no record of any load", "calm unknown not_read:registry not_read:permissions not_read:spend_firewall not_read:egress not_read:mcp")
}

// Passports read by the run itself count beside what the database records.
func TestRiskOverPostgresReadsPassportsGivenToTheRun(t *testing.T) {
	dsn := emptyDSN(t)
	e := writeEstate(t, nil)
	loadOne(t, dsn, "tokenfuse", e.bus)
	out := levels(t, riskOut(t, []string{"--db", dsn, "--passports", e.passports, "--planes", "registry,spend_firewall", "--format", "json"}))
	if len(out) == 0 || out[0] != "calm baseline " {
		t.Errorf("levels = %q, want calm baseline first", out)
	}
}
