//go:build integration

package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// loadRiskEstate loads the files of an estate, one source at a time.
func loadRiskEstate(t *testing.T, dsn string, e estate) {
	t.Helper()
	loadOne(t, dsn, "agents", e.agents, "--passports", e.passports)
	loadOne(t, dsn, "aws_iam", e.iam)
	loadOne(t, dsn, "tokenfuse", e.bus)
	loadOne(t, dsn, "egress", e.egress)
	loadOne(t, dsn, "mcp", e.mcp)
	loadOne(t, dsn, "skills", e.skills)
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

	// The latest load of an inventory is the inventory: an export under a new name
	// leaves the old one nobody to vouch for.
	dated := filepath.Join(filepath.Dir(e.agents), "agents-2.json")
	write(dated, `{"agents":[{"id":"`+td+`other","owner":"team","runtime":"k8s"}]}`)
	loadOne(t, dsn, "agents", dated)
	want("an export under a new name lists another", "calm unknown not_observed:permissions")
	loadOne(t, dsn, "agents", e.agents)
	want("the first name again", "calm baseline ")

	// A journal of the same name in another directory takes the place of a whole
	// one, and one of another name is another stream, which is waited for.
	write(other, string(mustRead(t, e.bus)))
	loadOne(t, dsn, "tokenfuse", other)
	if _, err := db.Exec(`UPDATE coverage_loads SET last_loaded = last_loaded - interval '49 hours' WHERE file = $1`, other); err != nil {
		t.Fatal(err)
	}
	loadOne(t, dsn, "tokenfuse", e.bus)
	want("yesterday's directory", "calm baseline ")
	stream := filepath.Join(filepath.Dir(e.bus), "tokenfuse-openai.ndjson")
	write(stream, string(mustRead(t, e.bus)))
	loadOne(t, dsn, "tokenfuse", stream)
	want("two streams", "calm baseline ")
	if _, err := db.Exec(`UPDATE coverage_loads SET last_loaded = last_loaded - interval '49 hours' WHERE file = $1`, stream); err != nil {
		t.Fatal(err)
	}
	loadOne(t, dsn, "tokenfuse", e.bus)
	want("one stream of two is no longer loaded", "calm unknown not_read:spend_firewall")
	if _, err := db.Exec(`DELETE FROM coverage_loads WHERE file = $1`, stream); err != nil {
		t.Fatal(err)
	}

	// Loaded this minute, and written three days ago.
	fresh := mustRead(t, e.bus)
	redate(e.bus, 72*time.Hour)
	loadOne(t, dsn, "tokenfuse", e.bus)
	want("a journal that stopped", "calm unknown not_read:spend_firewall")
	write(e.bus, string(fresh))
	loadOne(t, dsn, "tokenfuse", e.bus)
	want("a journal that goes on", "calm baseline ")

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
	want("no record of any load", "calm unknown not_read:registry not_read:permissions not_read:spend_firewall not_read:egress not_read:mcp not_read:skills")
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// A load that ends anywhere between its first write and its last leaves its file
// not read: the row of the load before would vouch for a graph that is not the one
// it was written for.
func TestALoadThatEndsHalfWayVouchesForNothing(t *testing.T) {
	dsn := emptyDSN(t)
	e := writeEstate(t, nil)
	loadRiskEstate(t, dsn, e)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`CREATE FUNCTION ends() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the load ends here'; END $$`)
	calm := func() string {
		for _, row := range levels(t, riskOut(t, []string{"--db", dsn, "--format", "json"})) {
			if strings.HasPrefix(row, "calm ") {
				return row
			}
		}
		return ""
	}
	for _, c := range []struct {
		source, path string
		extra        []string
		want         string
	}{
		{"tokenfuse", e.bus, nil, "calm unknown not_read:spend_firewall"},
		{"egress", e.egress, nil, "calm unknown not_read:egress"},
		{"agents", e.agents, nil, "calm unknown not_read:registry not_read:permissions"},
		{"mcp", e.mcp, []string{"--passports", e.passports}, "calm unknown not_read:registry"},
	} {
		// Before the data is in, and after it is in and before the load is on record.
		for _, table := range []string{"identities", "source_loads"} {
			row := "TRUE"
			if c.source == "mcp" { // the inventory passes and its Passports do not
				row = map[string]string{"identities": "NEW.id LIKE '" + td + "%'", "source_loads": "NEW.source = 'passport'"}[table]
			}
			exec(`CREATE TRIGGER ends BEFORE INSERT OR UPDATE ON ` + table + ` FOR EACH ROW WHEN (` + row + `) EXECUTE FUNCTION ends()`)
			args := append([]string{"load", "--db", dsn, "--source", c.source}, c.extra...)
			if err := run(append(args, c.path)); err == nil || !strings.Contains(err.Error(), "the load ends here") {
				t.Errorf("%s stopped at %s: %v", c.source, table, err)
			}
			exec(`DROP TRIGGER ends ON ` + table)
			if got := calm(); got != c.want {
				t.Errorf("%s stopped at %s: %q, want %q", c.source, table, got, c.want)
			}
			loadOne(t, dsn, c.source, c.path, c.extra...)
			if got := calm(); got != "calm baseline " {
				t.Errorf("%s loaded again: %q, want calm baseline", c.source, got)
			}
		}
	}
}

// A writer on the bus picks the names of its files. One called as an inventory is
// takes nothing from that inventory's record, wherever it lies and however short.
func TestABusFileNamedAsAnInventoryLeavesItsRecordAlone(t *testing.T) {
	dsn := emptyDSN(t)
	e := writeEstate(t, nil)
	loadRiskEstate(t, dsn, e)
	dir := t.TempDir()
	line := string(mustRead(t, e.bus))
	for _, name := range model.OffBusNames() {
		// One good line, and one no reader gets to the end of.
		if err := os.WriteFile(filepath.Join(dir, name+".ndjson"), []byte(line+strings.Repeat("x", 5<<20)), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = run([]string{"load", "--db", dsn, "--source", "wardryx", filepath.Join(dir, name+".ndjson")})
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var strange, whole int
	if err := db.QueryRow(`SELECT count(*) FILTER (WHERE file LIKE $1 || '%' AND source NOT IN ('tokenfuse', 'wardryx')),
		count(*) FILTER (WHERE file NOT LIKE $1 || '%' AND records > 0 AND refused = 0) FROM coverage_loads`, dir).Scan(&strange, &whole); err != nil {
		t.Fatal(err)
	}
	if strange != 0 || whole != 7 {
		t.Errorf("%d rows of the bus files stand under an inventory, and %d of the estate's 7 files are on record whole", strange, whole)
	}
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
