//go:build integration

// The tests in this file hold one property: a graph read back from Postgres is
// the graph the in-memory Store would have held for the same input. See the
// header of pgstore_integration_test.go for how to run them.
package graph

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"maps"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// schema142 is the schema idryx 1.4.2 applied, byte for byte: the last release
// whose events table had no source column. It is what an upgrade starts from
// and what a rollback runs again.
//
//go:embed testdata/schema-1.4.2.sql
var schema142 string

// emptySchema returns a DSN whose search_path is a new, empty Postgres schema,
// so a test can start from "no idryx tables at all", or from an old release's
// tables, without touching the ones the other tests share.
func emptySchema(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	name := fmt.Sprintf("idryx_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE SCHEMA ` + name); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP SCHEMA ` + name + ` CASCADE`); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		admin.Close()
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("DATABASE_URL must be a URL: %v", err)
	}
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	return u.String()
}

func openRaw(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func openStore(t *testing.T, dsn string) *PgStore {
	t.Helper()
	s, err := OpenPg(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func snapshotIdentities(t *testing.T, s *PgStore) []model.Identity {
	t.Helper()
	store, err := s.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return comparable(store)
}

// comparableGraph renders a graph in a form two backends can be compared in with
// reflect.DeepEqual: permissions by name, events by every field they have.
func comparable(r Reader) []model.Identity {
	var out []model.Identity
	for _, id := range r.Identities() {
		c := *id
		c.Created, c.LastUsed = c.Created.UTC(), c.LastUsed.UTC()
		c.Permissions = append([]model.Permission(nil), id.Permissions...)
		sortPermissions(c.Permissions)
		c.Events = append([]model.Event(nil), id.Events...)
		sort.Slice(c.Events, func(i, j int) bool {
			return fmt.Sprintf("%#v", c.Events[i]) < fmt.Sprintf("%#v", c.Events[j])
		})
		out = append(out, c)
	}
	return out
}

// fill sets every exported field of a struct to a non-zero value derived from
// seed, walking the type rather than a list of names, so a field added to the
// model later is filled here without anybody remembering to. A kind it does not
// know fails the test: that field needs a decision, not a silent zero.
func fill(t *testing.T, v reflect.Value, path string, seed int) {
	t.Helper()
	if v.Type() == reflect.TypeOf(time.Time{}) {
		v.Set(reflect.ValueOf(time.Date(2026, 5, 30, 9, 0, seed, 123456000, time.UTC)))
		return
	}
	// What a CHECK of agent_skills lets in.
	if strings.HasSuffix(path, ".Digest") {
		v.SetString(fmt.Sprintf("%064x", seed))
		return
	}
	if v.Type() == reflect.TypeOf(model.SeverityNone) {
		v.SetInt(int64(seed%5) + 1)
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			fill(t, v.Field(i), path+"."+v.Type().Field(i).Name, seed+i)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := 0; i < 2; i++ {
			fill(t, v.Index(i), fmt.Sprintf("%s[%d]", path, i), seed+100*(i+1))
		}
	case reflect.Map:
		// SaidBy is the one map, and only the fields it is kept for are its keys.
		v.Set(reflect.MakeMap(v.Type()))
		for _, key := range slices.Sorted(maps.Keys(fieldValues(model.Identity{}))) {
			v.SetMapIndex(reflect.ValueOf(key), reflect.ValueOf(path+"."+key))
		}
	case reflect.String:
		v.SetString(fmt.Sprintf("%s#%d", path, seed))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Float64:
		v.SetFloat(float64(seed) + 0.25)
	case reflect.Int, reflect.Int64:
		v.SetInt(int64(seed) + 1)
	default:
		t.Fatalf("%s is a %s, which this test cannot fill: teach it to, or the field is not compared at all", path, v.Kind())
	}
}

// TestPgSnapshotKeepsEverythingADetectorReads puts one identity with every
// field set, and events with every field set, through both backends and
// compares what comes back field by field. Event.Source had no column: every
// event came back with an empty one, so unrouted_egress found no enforcement
// point, claimed_agent_unattested found no bus, and the AI inventory called the
// bus absent, each of them silently and only over --db.
func TestPgSnapshotKeepsEverythingADetectorReads(t *testing.T) {
	s := openStore(t, emptySchema(t))
	ctx := context.Background()

	var id model.Identity
	fill(t, reflect.ValueOf(&id).Elem(), "Identity", 1)
	// A mark that a chain was left out is a chain with Cut and no principals, so
	// no one chain has every field.
	id.OnBehalfOf[0].Cut = false
	id.OnBehalfOf[1].Principals = nil
	events := id.Events
	id.Events = nil
	for i := range events {
		events[i].IdentityID = id.ID
	}

	mem := New(nil)
	mem.AddIdentity(id)
	for _, e := range events {
		mem.AddEvent(e)
	}
	if err := s.IngestIdentities(ctx, []model.Identity{id}, everyList); err != nil {
		t.Fatalf("ingest identities: %v", err)
	}
	if err := s.Ingest(ctx, events, nil); err != nil {
		t.Fatalf("ingest events: %v", err)
	}

	want, got := comparable(mem), snapshotIdentities(t, s)
	if len(want) != 1 || len(got) != 1 {
		t.Fatalf("got %d identities from Postgres and %d in memory, want 1 each", len(got), len(want))
	}
	compareFields(t, "Identity", reflect.ValueOf(got[0]), reflect.ValueOf(want[0]))
}

func compareFields(t *testing.T, path string, got, want reflect.Value) {
	t.Helper()
	_, isTime := want.Interface().(time.Time)
	switch {
	case want.Kind() == reflect.Struct && !isTime:
		for i := 0; i < want.NumField(); i++ {
			compareFields(t, path+"."+want.Type().Field(i).Name, got.Field(i), want.Field(i))
		}
	case want.Kind() == reflect.Slice && got.Len() == want.Len():
		for i := 0; i < want.Len(); i++ {
			compareFields(t, fmt.Sprintf("%s[%d]", path, i), got.Index(i), want.Index(i))
		}
	default:
		if want.IsZero() && path != "Identity.OnBehalfOf[0].Cut" {
			t.Errorf("%s is zero in memory, so this comparison proves nothing about it", path)
		}
		if !reflect.DeepEqual(got.Interface(), want.Interface()) {
			t.Errorf("%s came back from Postgres as %v, and the in-memory store holds %v", path, got.Interface(), want.Interface())
		}
	}
}

// TestPgKeepsEventsThatDifferInOneField takes each field of model.Event in turn
// and stores two events that agree on everything else. The in-memory store
// keeps both, because its key is the whole event. Postgres has a named natural
// key, so a field missing from it folds two observations into one, and a
// threshold detector counts fewer than there were. Two producers reporting the
// same type at the same instant for one agent is the Source case.
func TestPgKeepsEventsThatDifferInOneField(t *testing.T) {
	typ := reflect.TypeOf(model.Event{})
	for i := 0; i < typ.NumField(); i++ {
		t.Run(typ.Field(i).Name, func(t *testing.T) {
			s := testDB(t)
			var a, other model.Event
			fill(t, reflect.ValueOf(&a).Elem(), "Event", 1)
			fill(t, reflect.ValueOf(&other).Elem(), "Event", 30)
			b := a
			reflect.ValueOf(&b).Elem().Field(i).Set(reflect.ValueOf(other).Field(i))

			mem := New(nil)
			for _, e := range []model.Event{a, b, a, b} { // and a replay adds nothing
				mem.AddEvent(e)
				if err := s.Ingest(context.Background(), []model.Event{e}, nil); err != nil {
					t.Fatalf("ingest: %v", err)
				}
			}
			want, got := comparable(mem), snapshotIdentities(t, s)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("two events that differ only in %s:\n  Postgres  %+v\n  in memory %+v", typ.Field(i).Name, got, want)
			}
		})
	}
}

// TestPgAndMemoryAgreeOnWhichInstantsAreOne: a timestamp has an offset and
// nanoseconds, TIMESTAMPTZ keeps neither, and both stores decide "the same
// event again" by it. The in-memory store used to compare time.Time values,
// where one instant written with two offsets is two values.
func TestPgAndMemoryAgreeOnWhichInstantsAreOne(t *testing.T) {
	s := testDB(t)
	base := time.Date(2026, 5, 30, 9, 0, 0, 123456100, time.UTC)
	var events []model.Event
	for _, ts := range []time.Time{
		base,
		base.In(time.FixedZone("", 2*60*60)),
		base.In(time.FixedZone("", 2*60*60)), // a second parse is a second *Location
		base.Add(300 * time.Nanosecond),
		base.Add(time.Microsecond),
	} {
		events = append(events, model.Event{IdentityID: "agent://x/bot", Time: ts, Type: model.EventDLPBlock, Source: "tokenfuse"})
	}
	mem := New(nil)
	for _, e := range events {
		mem.AddEvent(e)
	}
	if err := s.Ingest(context.Background(), events, nil); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	want, got := comparable(mem), snapshotIdentities(t, s)
	if n := len(got[0].Events); n != 2 {
		t.Errorf("Postgres holds %d events, want 2: two instants one microsecond apart", n)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the stores disagree:\n  Postgres  %+v\n  in memory %+v", got, want)
	}
}

// TestPgReplayStoresNothingTwice counts rows rather than events: the snapshot
// folds a repeated producer away, so a table that grows with every reload of the
// same file would not show in any answer until it was the size of a problem.
func TestPgReplayStoresNothingTwice(t *testing.T) {
	s := openStore(t, emptySchema(t))
	events := []model.Event{oldEvent(model.EventDLPBlock, "tokenfuse"), oldEvent(model.EventDLPBlock, "wardryx"), oldEvent(model.EventDLPBlock, "typryx")}
	for i := 0; i < 3; i++ {
		if err := s.Ingest(context.Background(), events, nil); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
	var rows, further int
	if err := s.db.QueryRow(`SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM event_sources)`).Scan(&rows, &further); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || further != 2 {
		t.Errorf("three producers of one event, loaded three times, left %d row(s) in events and %d in event_sources, want 1 and 2", rows, further)
	}
}

const insert142 = `INSERT INTO events (identity_id, ts, type, outcome, ip, city, country, lat, lon, device, resource, severity)
	 VALUES ($1,$2,$3,'','','','',0,0,'','','high')
	 ON CONFLICT (identity_id, ts, type, outcome, ip, city, country, lat, lon, device, resource, severity) DO NOTHING`

var oldTS = time.Date(2026, 5, 30, 9, 0, 0, 0, time.UTC)

// database142 builds what an idryx 1.4.2 install leaves behind: its schema and
// two events whose producer it did not record.
func database142(t *testing.T) (dsn string, db *sql.DB) {
	t.Helper()
	dsn = emptySchema(t)
	db = openRaw(t, dsn)
	if _, err := db.Exec(schema142); err != nil {
		t.Fatalf("apply the 1.4.2 schema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO identities (id, type, source, owner) VALUES ('agent://x/bot', 'agent', 'tokenfuse', 'platform')`); err != nil {
		t.Fatalf("insert identity: %v", err)
	}
	for _, typ := range []string{"web_blocked", "dlp_block"} {
		if _, err := db.Exec(insert142, "agent://x/bot", oldTS, typ); err != nil {
			t.Fatalf("insert event: %v", err)
		}
	}
	return dsn, db
}

// sourcesByType reads the graph's events as "type" -> sorted sources.
func sourcesByType(t *testing.T, s *PgStore) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, id := range snapshotIdentities(t, s) {
		for _, e := range id.Events {
			out[string(e.Type)] = append(out[string(e.Type)], e.Source)
		}
	}
	for _, v := range out {
		sort.Strings(v)
	}
	return out
}

func wantSources(t *testing.T, when string, s *PgStore, want map[string][]string) {
	t.Helper()
	if got := sourcesByType(t, s); !reflect.DeepEqual(got, want) {
		t.Errorf("%s: sources by type = %q, want %q", when, got, want)
	}
}

func oldEvent(typ model.EventType, source string) model.Event {
	return model.Event{IdentityID: "agent://x/bot", Time: oldTS, Type: typ, Severity: "high", Source: source}
}

// TestPgUpgradeFrom142KeepsRowsAndInventsNoSource upgrades a real 1.4.2 shape in
// place. An old row's producer is unknown and has to read as unknown: the
// identity's own source is not evidence of who wrote one event. Loading the
// file again is what names it, once, without a second copy of the event.
func TestPgUpgradeFrom142KeepsRowsAndInventsNoSource(t *testing.T) {
	dsn, _ := database142(t)
	s := openStore(t, dsn)
	ctx := context.Background()

	wantSources(t, "after the upgrade", s, map[string][]string{"web_blocked": {""}, "dlp_block": {""}})
	ids := snapshotIdentities(t, s)
	if len(ids) != 1 || ids[0].Owner != "platform" || ids[0].Source != "tokenfuse" {
		t.Errorf("the identity did not survive the upgrade: %+v", ids)
	}
	if loads, err := s.SourceLoads(ctx); err != nil || len(loads) != 0 {
		t.Errorf("SourceLoads after an upgrade = %v, %v: nothing recorded when the old rows were loaded, so nothing may be claimed", loads, err)
	}

	for i := 0; i < 2; i++ {
		if err := s.Ingest(ctx, []model.Event{oldEvent(model.EventWebBlocked, "scopyx")}, nil); err != nil {
			t.Fatalf("reload: %v", err)
		}
	}
	wantSources(t, "after loading scopyx's file again", s, map[string][]string{"web_blocked": {"scopyx"}, "dlp_block": {""}})

	// An event with no producer must not erase one that is known.
	if err := s.Ingest(ctx, []model.Event{oldEvent(model.EventWebBlocked, "")}, nil); err != nil {
		t.Fatalf("ingest without a source: %v", err)
	}
	wantSources(t, "after the same event with no source", s, map[string][]string{"web_blocked": {"scopyx"}, "dlp_block": {""}})
}

// TestPgRollbackTo142AndForwardAgain: 1.4.2 applies its own schema at start, and
// that schema deletes events equal on the twelve columns it knows. A second
// producer's copy must not be a row it would delete.
func TestPgRollbackTo142AndForwardAgain(t *testing.T) {
	dsn, old := database142(t)
	ctx := context.Background()
	s := openStore(t, dsn)
	if err := s.Ingest(ctx, []model.Event{
		oldEvent(model.EventDLPBlock, "tokenfuse"),
		oldEvent(model.EventDLPBlock, "wardryx"),
	}, nil); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if _, err := old.Exec(schema142); err != nil {
		t.Fatalf("1.4.2 cannot start on the upgraded database: %v", err)
	}
	for _, typ := range []string{"dlp_block", "taint_block"} {
		if _, err := old.Exec(insert142, "agent://x/bot", oldTS, typ); err != nil {
			t.Fatalf("1.4.2 cannot load into the upgraded database: %v", err)
		}
	}

	wantSources(t, "after a rollback and an upgrade", openStore(t, dsn), map[string][]string{
		"web_blocked": {""},
		"dlp_block":   {"tokenfuse", "wardryx"},
		"taint_block": {""},
	})
}

// TestPgManyInstancesMigrateAtOnce starts several instances on one database in
// the same moment, on an empty one and on a 1.4.2 one. CREATE TABLE IF NOT
// EXISTS is not safe against itself: two sessions can both find no table, and
// the slower one fails on the catalog's own unique index.
func TestPgManyInstancesMigrateAtOnce(t *testing.T) {
	const instances = 6
	start := func(t *testing.T, dsn string) {
		t.Helper()
		var wg sync.WaitGroup
		gate := make(chan struct{})
		errs := make(chan error, instances)
		for i := 0; i < instances; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-gate
				s, err := OpenPg(context.Background(), dsn)
				if err != nil {
					errs <- err
					return
				}
				errs <- s.Close()
			}()
		}
		close(gate)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Errorf("an instance failed to start: %v", err)
			}
		}
	}
	for round := 0; round < 5; round++ {
		t.Run(fmt.Sprintf("empty/%d", round), func(t *testing.T) {
			dsn := emptySchema(t)
			start(t, dsn)
			start(t, dsn) // and again over a migrated database
		})
		t.Run(fmt.Sprintf("from-1.4.2/%d", round), func(t *testing.T) {
			dsn, _ := database142(t)
			start(t, dsn)
			wantSources(t, "after the start", openStore(t, dsn), map[string][]string{"web_blocked": {""}, "dlp_block": {""}})
		})
	}
}

// TestPgSourceLoadsKeepsTheLatestLoadOfEach: what was loaded, when, and how much
// of it was refused is the only way a reader of the database can tell "this
// source found nothing" from "nobody has loaded this source" and from "most of
// it could not be read".
func TestPgSourceLoadsKeepsTheLatestLoadOfEach(t *testing.T) {
	s := openStore(t, emptySchema(t))
	ctx := context.Background()
	record := func(malformed map[string]int) map[string]SourceLoad {
		t.Helper()
		if err := s.RecordLoad(ctx, malformed); err != nil {
			t.Fatalf("record: %v", err)
		}
		loads, err := s.SourceLoads(ctx)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return loads
	}
	var now time.Time
	if err := s.db.QueryRow(`SELECT now()`).Scan(&now); err != nil {
		t.Fatal(err)
	}

	first := record(map[string]int{"agents": 99, "mcp": 3})
	if len(first) != 2 || first["agents"].At.Before(now) || first["mcp"].At.Before(now) {
		t.Fatalf("SourceLoads = %v, want agents and mcp at or after %v", first, now)
	}
	if first["agents"].Malformed != 99 || first["mcp"].Malformed != 3 {
		t.Errorf("SourceLoads = %v, want 99 refused records of agents and 3 of mcp", first)
	}

	second := record(map[string]int{"agents": 0})
	if len(second) != 2 || !second["agents"].At.After(first["agents"].At) || second["mcp"] != first["mcp"] {
		t.Errorf("after loading agents again: %v, was %v; only agents may move, and forward", second, first)
	}
	if n := second["agents"].Malformed; n != 0 {
		t.Errorf("the latest load of agents refused nothing, and %d is recorded: that is an earlier load's number", n)
	}

	// A clock that stepped back must not make a source look older than it is.
	future := now.Add(time.Hour)
	if _, err := s.db.Exec(`UPDATE source_loads SET last_loaded = $1 WHERE source = 'mcp'`, future); err != nil {
		t.Fatal(err)
	}
	if third := record(map[string]int{"mcp": 0}); !third["mcp"].At.Equal(future.Truncate(time.Microsecond)) {
		t.Errorf("mcp moved back from %v to %v", future, third["mcp"].At)
	}

	if err := s.RecordLoad(ctx, map[string]int{"": 0}); err == nil || !strings.Contains(err.Error(), "source") {
		t.Errorf("RecordLoad with an empty name returned %v, want a refusal: a row nobody can match is not a record", err)
	}
}

// waitsForALock returns once a session named app waits for a lock in Postgres,
// and fails if done is closed first: whatever was to be blocked went past.
func waitsForALock(t *testing.T, db *sql.DB, app string, done <-chan struct{}) {
	t.Helper()
	for start := time.Now(); time.Since(start) < 30*time.Second; time.Sleep(5 * time.Millisecond) {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock'`, app).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		select {
		case <-done:
			t.Fatalf("%s finished without waiting for the lock another session holds", app)
		default:
		}
	}
	t.Fatalf("%s neither waited for the lock nor finished", app)
}

// named returns dsn with its sessions named app.
func named(t *testing.T, dsn, app string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("application_name", app)
	u.RawQuery = q.Encode()
	return u.String()
}

// TestPgAnInstanceWaitsForAnothersMigration is the lock itself, with no race in
// it: while another session holds the migration lock an instance may not touch
// the schema, and once it is released the instance starts.
func TestPgAnInstanceWaitsForAnothersMigration(t *testing.T) {
	dsn := emptySchema(t)
	db := openRaw(t, dsn)
	other, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := other.Exec(`SELECT pg_advisory_xact_lock($1)`, migrationLock); err != nil {
		t.Fatal(err)
	}

	app := fmt.Sprintf("idryx_wait_%d", time.Now().UnixNano())
	done := make(chan struct{})
	var opened error
	go func() {
		defer close(done)
		s, err := OpenPg(context.Background(), named(t, dsn, app))
		if err != nil {
			opened = err
			return
		}
		opened = s.Close()
	}()
	waitsForALock(t, db, app, done)
	var tables int
	if err := db.QueryRow(`SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Errorf("%d tables exist while another instance holds the migration lock", tables)
	}
	if err := other.Commit(); err != nil {
		t.Fatal(err)
	}
	<-done
	if opened != nil {
		t.Errorf("the instance did not start once the lock was free: %v", opened)
	}
}

// TestPgSnapshotIsOneMoment: a load that commits while a snapshot is being read
// is in it whole or not at all. Read statement by statement, a snapshot that had
// already read event_sources returned the new event for one of its two
// producers, which neither store ever held.
func TestPgSnapshotIsOneMoment(t *testing.T) {
	dsn := emptySchema(t)
	loader := openStore(t, dsn)
	app := fmt.Sprintf("idryx_snapshot_%d", time.Now().UnixNano())
	reader := openStore(t, named(t, dsn, app))

	load, err := loader.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer load.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := load.Exec(`LOCK TABLE events IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := load.Exec(`INSERT INTO identities (id) VALUES ('agent://x/bot')`); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"tokenfuse", "wardryx"} {
		if err := insertEvent(context.Background(), load, oldEvent(model.EventDLPBlock, source)); err != nil {
			t.Fatal(err)
		}
	}

	done := make(chan struct{})
	var got *Store
	var failed error
	go func() {
		defer close(done)
		got, failed = reader.Snapshot(context.Background())
	}()
	waitsForALock(t, loader.db, app, done)
	if err := load.Commit(); err != nil {
		t.Fatal(err)
	}
	<-done
	if failed != nil {
		t.Fatalf("snapshot: %v", failed)
	}
	if ids := comparable(got); len(ids) != 0 {
		t.Errorf("a snapshot begun before the load holds a part of it: %+v", ids)
	}
	wantSources(t, "a snapshot after the load", loader, map[string][]string{"dlp_block": {"tokenfuse", "wardryx"}})
}

// reports are what four connectors say about one agent: only the inventory can
// name its grants, only the passport its models, and two of the four say who it
// acts for.
func reports() map[string]model.Identity {
	id := "agent://x/bot"
	return map[string]model.Identity{
		"agents": {ID: id, Type: model.IdentityAgent, Source: "agents", Owner: "platform", OnBehalfOf: model.ChainFrom("agents", "agent://x/lead"),
			Permissions: []model.Permission{{Name: "shell_exec", Admin: true}, {Name: "plan", Actions: []string{"a:B"}}, {Name: "ci"}}},
		"tokenfuse": {ID: id, Type: model.IdentityAgent, Source: "tokenfuse"},
		"wardryx":   {ID: id, Type: model.IdentityAgent, Source: "wardryx", OnBehalfOf: model.ChainFrom("wardryx", "user://ann", "agent://x/lead")},
		"passport": {ID: id, Type: model.IdentityAgent, Source: "passport", Runtime: "langgraph",
			DeclaredModels: []model.DeclaredModel{{Provider: "anthropic"}, {Provider: "openai"}}},
	}
}

// listedBy is what the loader of each of those sources may take back. A source of
// the bus is not in it: its loader may take back nothing.
var listedBy = map[string]Lists{"agents": {Grants: true, Chain: true}, "passport": {Models: true}}

// TestPgARecordCannotClaimTheRightToEraseAList: the source inside a record is a
// name its writer chose. Whether an empty list means "none" is for the loader
// to say, so a record that calls itself an inventory takes back nothing.
func TestPgARecordCannotClaimTheRightToEraseAList(t *testing.T) {
	s := testDB(t)
	ctx := context.Background()
	for _, source := range []string{"agents", "passport"} {
		if err := s.IngestIdentities(ctx, []model.Identity{reports()[source]}, listedBy[source]); err != nil {
			t.Fatal(err)
		}
	}
	for _, claim := range []string{"agents", "mcp", "aws_iam", "gcp_iam", "azure", "passport"} {
		if err := s.IngestIdentities(ctx, []model.Identity{{ID: "agent://x/bot", Source: claim}}, Lists{}); err != nil {
			t.Fatal(err)
		}
		id := snapshotIdentities(t, s)[0]
		if len(id.Permissions) != 3 || principalsOf(id) != 1 || len(id.DeclaredModels) != 2 {
			t.Errorf("after a record that calls itself %s: %d grants, %d principals, %d models, want 3, 1 and 2",
				claim, len(id.Permissions), principalsOf(id), len(id.DeclaredModels))
		}
	}
}

// TestPgSourcesLoadedInTurnMergeAsInMemory loads the four in every order, one
// load each, as "idryx load" does. A load used to replace the grants, the chain
// and the declared models with its own, so a bus load after the inventory
// erased every grant of the agent.
func TestPgSourcesLoadedInTurnMergeAsInMemory(t *testing.T) {
	var orders [][]string
	var walk func(done, rest []string)
	walk = func(done, rest []string) {
		if len(rest) == 0 {
			orders = append(orders, done)
		}
		for i := range rest {
			left := append(append([]string{}, rest[:i]...), rest[i+1:]...)
			walk(append(append([]string{}, done...), rest[i]), left)
		}
	}
	walk(nil, []string{"agents", "tokenfuse", "wardryx", "passport"})
	if len(orders) != 24 {
		t.Fatalf("%d orders, want 24", len(orders))
	}
	for _, order := range orders {
		t.Run(strings.Join(order, "-"), func(t *testing.T) {
			s, mem := testDB(t), New(nil)
			for _, source := range order {
				mem.AddLoad([]model.Identity{reports()[source]}, listedBy[source])
				if err := s.IngestIdentities(context.Background(), []model.Identity{reports()[source]}, listedBy[source]); err != nil {
					t.Fatalf("load %s: %v", source, err)
				}
			}
			// Not through comparable: the order of the grants counts too, since
			// it is the order they are printed in.
			got, err := s.Snapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Identities(), mem.Identities()) {
				t.Errorf("Postgres  %+v\nin memory %+v", *got.Identities()[0], *mem.Identities()[0])
			}
		})
	}
}

// TestPgOneLoadMergesTheIdentityItNamesTwice: one load can describe an identity
// more than once (a claimed subject in two files of a glob, a role listed
// twice), and the in-memory store merges those too.
func TestPgOneLoadMergesTheIdentityItNamesTwice(t *testing.T) {
	s, mem := testDB(t), New(nil)
	twice := []model.Identity{
		{ID: "a", Source: "aws_iam", OnBehalfOf: model.ChainFrom("aws_iam", "root"), Permissions: []model.Permission{{Name: "p", Admin: true, Actions: []string{"iam:PassRole"}}, {Name: "q"}}},
		{ID: "a", Source: "aws_iam", Permissions: []model.Permission{{Name: "p", Used: true, ARN: "arn:p"}}},
	}
	mem.AddLoad(twice, listedBy["agents"])
	if err := s.IngestIdentities(context.Background(), twice, listedBy["agents"]); err != nil {
		t.Fatal(err)
	}
	if got, want := snapshotIdentities(t, s), comparable(mem); !reflect.DeepEqual(got, want) {
		t.Errorf("Postgres  %+v\nin memory %+v", got, want)
	}
}

// TestPgAReloadTakesBackOnlyWhatItsSourceSaid: a source loaded again replaces
// what it said before, so a grant, a principal or a model it no longer names
// goes away, and nothing another source said does.
func TestPgAReloadTakesBackOnlyWhatItsSourceSaid(t *testing.T) {
	load := func(s *PgStore, id model.Identity) {
		t.Helper()
		if err := s.IngestIdentities(context.Background(), []model.Identity{id}, listedBy[id.Source]); err != nil {
			t.Fatal(err)
		}
	}
	bare := func(source string) model.Identity {
		id := reports()[source]
		id.Permissions, id.OnBehalfOf, id.DeclaredModels = nil, nil, nil
		return id
	}
	has := func(when string, s *PgStore, grants, principals, models int) {
		t.Helper()
		id := snapshotIdentities(t, s)[0]
		if len(id.Permissions) != grants || principalsOf(id) != principals || len(id.DeclaredModels) != models {
			t.Errorf("%s: %d grants, %d principals and %d models, want %d, %d and %d", when,
				len(id.Permissions), principalsOf(id), len(id.DeclaredModels), grants, principals, models)
		}
	}

	s := testDB(t)
	load(s, reports()["agents"])
	load(s, reports()["passport"])
	has("both loaded", s, 3, 1, 2)
	fewer := reports()["agents"]
	fewer.Permissions = fewer.Permissions[:1]
	load(s, fewer)
	has("an inventory with one grant left", s, 1, 1, 2)
	load(s, bare("agents"))
	has("an inventory with no grant and no principal left", s, 0, 0, 2)
	load(s, bare("passport"))
	has("a passport with no model left", s, 0, 0, 0)

	s = testDB(t)
	load(s, reports()["agents"])
	load(s, reports()["wardryx"])
	has("an inventory and a bus that name one and two", s, 3, 3, 0)
	load(s, bare("tokenfuse"))
	load(s, bare("wardryx"))
	has("the bus again, naming nobody", s, 3, 3, 0)
	load(s, bare("agents"))
	has("an inventory with no principal, after a bus that named two", s, 0, 2, 0)
	shorter := reports()["wardryx"]
	shorter.OnBehalfOf = model.ChainFrom("wardryx", "user://bob")
	load(s, reports()["agents"])
	load(s, shorter)
	has("the bus again, naming one", s, 3, 2, 0)
}

// principalsOf counts the principals of an identity over all its chains.
func principalsOf(id model.Identity) int {
	n := 0
	for _, c := range id.OnBehalfOf {
		n += len(c.Principals)
	}
	return n
}

// schema143 is the schema idryx 1.4.3 applied, byte for byte: the last release
// that kept one delegation chain per identity.
//
//go:embed testdata/schema-1.4.3.sql
var schema143 string

func wantChains(t *testing.T, when string, s *PgStore, want ...model.Chain) {
	t.Helper()
	ids := snapshotIdentities(t, s)
	if len(ids) != 1 || !reflect.DeepEqual(ids[0].OnBehalfOf, want) {
		t.Errorf("%s: %+v, want one identity with the chains %v", when, ids, want)
	}
}

// onFile puts the chains of an identity in the bus file a load reads them from.
func onFile(id model.Identity, stream string) model.Identity {
	for i := range id.OnBehalfOf {
		id.OnBehalfOf[i].Stream = stream
	}
	return id
}

// TestPgEveryChainOfEveryFileAsInMemory: the rule of a load is the same in both
// stores, whatever it holds and whatever was there before.
func TestPgEveryChainOfEveryFileAsInMemory(t *testing.T) {
	bot := func(stream string, principals ...string) model.Identity {
		id := model.Identity{ID: "agent://x/bot", Type: model.IdentityAgent, Source: "tokenfuse"}
		for _, p := range principals {
			id.OnBehalfOf = append(id.OnBehalfOf, model.Chain{Source: "tokenfuse", Stream: stream, Undeclared: stream == "zz", Principals: []string{"user://root", p}})
		}
		return id
	}
	flood := make([]string, model.MaxChains+3)
	for i := range flood {
		flood[i] = fmt.Sprintf("user://%03d", i)
	}
	inventory := reports()["agents"]
	silent := reports()["agents"]
	silent.OnBehalfOf = nil
	long := bot("tokenfuse-mcp")
	long.OnBehalfOf = []model.Chain{{Source: "tokenfuse", Stream: "tokenfuse-mcp", Undeclared: true, Principals: append([]string{"role:admin"}, slices.Repeat([]string{"user://z"}, 32)...)}}
	type load struct {
		ids   []model.Identity
		lists Lists
	}
	s, mem := testDB(t), New(nil)
	for i, l := range []load{
		{[]model.Identity{bot("tokenfuse", "b", "a"), bot("tokenfuse-mcp", "c"), bot("tokenfuse", "a", "d")}, Lists{}}, // one load, three words
		{[]model.Identity{inventory}, listedBy["agents"]},
		{[]model.Identity{bot("zz", "e")}, Lists{}},             // another file
		{[]model.Identity{bot("tokenfuse", "a", "f")}, Lists{}}, // the first again: b and d are withdrawn
		{[]model.Identity{bot("tokenfuse")}, Lists{}},           // and silent
		{[]model.Identity{silent}, listedBy["agents"]},
		{[]model.Identity{bot("tokenfuse-mcp", flood...)}, Lists{}},
		{[]model.Identity{bot("tokenfuse-mcp", "c")}, Lists{}}, // the flood is over
		{[]model.Identity{long}, Lists{}},                      // a chain too long, and no other
		{[]model.Identity{bot("tokenfuse-mcp")}, Lists{}},      // silence does not clear the mark
		{[]model.Identity{bot("zz", "e")}, Lists{}},            // nor does another file
		{[]model.Identity{bot("tokenfuse-mcp", "c")}, Lists{}}, // the same file does
	} {
		mem.AddLoad(l.ids, l.lists)
		if err := s.IngestIdentities(context.Background(), l.ids, l.lists); err != nil {
			t.Fatalf("load %d: %v", i, err)
		}
		got, want := snapshotIdentities(t, s)[0].OnBehalfOf, mem.Identities()[0].OnBehalfOf
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("after load %d: Postgres %v, in memory %v", i, got, want)
		}
		if marked := slices.ContainsFunc(want, func(c model.Chain) bool { return c.Cut }); marked != (i == 6 || i >= 8 && i <= 10) {
			t.Errorf("after load %d: order lost %v: %v", i, marked, want)
		}
		if kept := []int{4, 5, 6, 5, 5, 4, 3 + model.MaxChains + 1 + 4, 4, 6, 6, 6, 4}[i]; len(want) != kept {
			t.Errorf("after load %d: %d chains, want %d: %v", i, len(want), kept, want)
		}
	}
}

// TestPgASourceWithNoLoadOnRecordIsListed, and so is one that nothing declares,
// whether it is on record or not. They come in stream.Order, and the statement for
// one removes that source and no other, whatever its name does to a quoted string.
func TestPgASourceWithNoLoadOnRecordIsListed(t *testing.T) {
	s := testDB(t)
	ctx := context.Background()
	hostile := []string{`it's`, `\' OR true; --`, "a\nDELETE FROM identities;", "\u0430gents", "tab\tbell\a", `back\slash`, "agents ", "\U0001F600", "zz"}
	sort.Strings(hostile)
	var chains []model.Chain
	loaded := map[string]int{"wardryx": 0}
	for _, source := range append([]string{"wardryx", "", "typryx", "mcp"}, hostile...) {
		chains = append(chains, model.Chain{Source: source, Stream: source, Principals: []string{"p"}}, model.Chain{Source: source, Stream: source, Cut: true})
	}
	for i := range chains[8:] { // of the first the chain says it, of the next the mark
		chains[8+i].Undeclared = i%4 == 0 || i%4 == 3
		loaded[chains[8+i].Source] = 0
	}
	if err := s.IngestIdentities(ctx, []model.Identity{{ID: "bot", OnBehalfOf: chains}}, Lists{}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordLoad(ctx, loaded); err != nil {
		t.Fatal(err)
	}
	left := []model.Chain{{Source: "mcp"}, {Source: "typryx"}}
	for _, source := range hostile {
		left = append(left, model.Chain{Source: source, Undeclared: true})
	}
	for {
		got, err := s.UnloadedChainSources(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(left) || len(left) > 0 && !reflect.DeepEqual(got, left) {
			t.Fatalf("listed %v, want %v", got, left)
		}
		if len(left) == 0 {
			break
		}
		literal := QuoteLiteral(left[0].Source)
		if strings.ContainsFunc(literal, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("%q is written as %q, which a terminal would not show as it is", left[0].Source, literal)
		}
		if _, err := s.db.Exec(RemoveSource(left[0].Source)); err != nil {
			t.Fatalf("%s: %v", literal, err)
		}
		left = left[1:]
	}
	if got := snapshotIdentities(t, s)[0].OnBehalfOf; len(got) != 4 {
		t.Errorf("left %v, want the loaded source's and the one with no source", got)
	}
}

// TestPgAChainWithNoRecordedSourceIsKeptAndCounted: a chain stored before its
// source was recorded may be anybody's, so no load takes it back, not the
// inventory's either. It used to, and erased what the bus had said. The count
// is what tells an operator it is still there.
func TestPgAChainWithNoRecordedSourceIsKeptAndCounted(t *testing.T) {
	for _, release := range []struct{ name, schema string }{{"1.4.2", schema142}, {"1.4.3", schema143}} {
		t.Run(release.name, func(t *testing.T) {
			dsn := emptySchema(t)
			old := openRaw(t, dsn)
			for _, q := range []string{release.schema,
				`INSERT INTO identities (id, type) VALUES ('agent://x/bot', 'agent')`,
				`INSERT INTO on_behalf_of (identity_id, position, principal) VALUES ('agent://x/bot', 0, 'user://ann'), ('agent://x/bot', 1, 'role:admin')`} {
				if _, err := old.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			openStore(t, dsn)
			s := openStore(t, dsn) // and a second start changes nothing
			unowned := model.Chain{Principals: []string{"user://ann", "role:admin"}}
			wantChains(t, "after the upgrade", s, unowned)

			wardryx := onFile(reports()["wardryx"], "wardryx")
			for source, id := range map[string]model.Identity{"agents": reports()["agents"], "wardryx": wardryx} {
				if err := s.IngestIdentities(context.Background(), []model.Identity{id}, listedBy[source]); err != nil {
					t.Fatal(err)
				}
			}
			wantChains(t, "after an inventory and a bus", s, unowned, reports()["agents"].OnBehalfOf[0], wardryx.OnBehalfOf[0])
			none := reports()["agents"]
			none.OnBehalfOf = nil
			if err := s.IngestIdentities(context.Background(), []model.Identity{none}, listedBy["agents"]); err != nil {
				t.Fatal(err)
			}
			wantChains(t, "after an inventory that names nobody", s, unowned, wardryx.OnBehalfOf[0])

			if n, err := s.UnownedChains(context.Background()); err != nil || n != 1 {
				t.Errorf("UnownedChains = %d, %v, want 1 identity", n, err)
			}
			if _, err := s.db.Exec(`DELETE FROM on_behalf_of WHERE ` + UnownedWhere); err != nil {
				t.Fatal(err)
			}
			wantChains(t, "after the operator removed it", s, wardryx.OnBehalfOf[0])
			if n, err := s.UnownedChains(context.Background()); err != nil || n != 0 {
				t.Errorf("UnownedChains = %d, %v, want none", n, err)
			}
		})
	}
}

// TestPgEarlierReleasesRunOnAChainPerSource runs what 1.4.2 and 1.4.3 run, their
// schema at start and their statements for a load and a read, on a database that
// holds a chain per source. They start, read every principal, and load; a load
// that names a chain leaves only that one, which was their rule.
func TestPgEarlierReleasesRunOnAChainPerSource(t *testing.T) {
	const bot = "agent://x/bot"
	for _, release := range []struct {
		name, schema, insert string
		left                 model.Chain
	}{
		{"1.4.2", schema142, `INSERT INTO on_behalf_of (identity_id, position, principal) VALUES ($1, $2, $3)`, model.Chain{Principals: []string{"user://bob"}}},
		{"1.4.3", schema143, `INSERT INTO on_behalf_of (identity_id, position, principal, source) VALUES ($1, $2, $3, 'typryx')`, model.Chain{Source: "typryx", Principals: []string{"user://bob"}}},
	} {
		t.Run(release.name, func(t *testing.T) {
			dsn := emptySchema(t)
			s := openStore(t, dsn)
			for _, source := range []string{"agents", "wardryx"} {
				if err := s.IngestIdentities(context.Background(), []model.Identity{reports()[source]}, listedBy[source]); err != nil {
					t.Fatal(err)
				}
			}
			old := openRaw(t, dsn)
			if _, err := old.Exec(release.schema); err != nil {
				t.Fatalf("%s cannot start: %v", release.name, err)
			}
			var read []string
			rows, err := old.Query(`SELECT principal FROM on_behalf_of WHERE identity_id = $1 ORDER BY identity_id, position`, bot)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var p string
				if err := rows.Scan(&p); err != nil {
					t.Fatal(err)
				}
				read = append(read, p)
			}
			if len(read) != 3 {
				t.Errorf("%s reads %v, want all three principals", release.name, read)
			}
			wantChains(t, "after it started and read", openStore(t, dsn), reports()["agents"].OnBehalfOf[0], reports()["wardryx"].OnBehalfOf[0])

			if _, err := old.Exec(`DELETE FROM on_behalf_of WHERE identity_id = $1`, bot); err != nil {
				t.Fatal(err)
			}
			if _, err := old.Exec(release.insert, bot, 0, "user://bob"); err != nil {
				t.Fatalf("%s cannot load: %v", release.name, err)
			}
			s = openStore(t, dsn)
			wantChains(t, "after it loaded", s, release.left)
			if err := s.IngestIdentities(context.Background(), []model.Identity{reports()["agents"]}, listedBy["agents"]); err != nil {
				t.Fatalf("this release cannot load after it: %v", err)
			}
			if got := principalsOf(snapshotIdentities(t, s)[0]); got != 2 {
				t.Errorf("%d principals after going forward and loading the inventory, want its own and the one left", got)
			}
		})
	}
}

// ordersOf is every order of n things.
func ordersOf(n int) (out [][]int) {
	var walk func(done []int)
	walk = func(done []int) {
		if len(done) == n {
			out = append(out, done)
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

// TestPgWhoseWordAnIdentityIsAsInMemory loads five sources in every order, an
// identity to each order, and compares the stores after every load.
func TestPgWhoseWordAnIdentityIsAsInMemory(t *testing.T) {
	words := []model.Identity{
		{Source: "mcp", Type: model.IdentityMCPServer, Shadow: true, Owner: "m", Runtime: "m"},
		{Source: "passport", Type: model.IdentityAgent, Owner: "p", Attestation: "oidc"},
		{Source: "tokenfuse"},
		{Source: "wardryx", Type: model.IdentityAgent},
		{Source: "000", Undeclared: true, Type: model.IdentityAgent},
	}
	orders := ordersOf(len(words))
	s, mem := testDB(t), New(nil)
	for step := range words {
		var load []model.Identity
		for i, order := range orders {
			id := words[order[step]]
			id.ID = fmt.Sprintf("id%03d", i)
			load = append(load, id)
		}
		mem.AddLoad(load, Lists{})
		if err := s.IngestIdentities(context.Background(), load, Lists{}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for i, want := range mem.Identities() {
			if id := got.Identities()[i]; !reflect.DeepEqual(id, want) {
				t.Errorf("%v after load %d: Postgres %+v, in memory %+v", orders[i], step, *id, *want)
			}
		}
	}
	for _, id := range mem.Identities() {
		if id.Type != model.IdentityMCPServer || id.Source != "mcp" || len(id.CalledAgentBy) != 3 || !id.InPassport() || id.Owner != "p" || id.Runtime != "m" {
			t.Errorf("%s: %s by %s, an agent by %v, owner %s, runtime %s", id.ID, id.Type, id.Source, id.CalledAgentBy, id.Owner, id.Runtime)
		}
	}
}

// TestPgTwoLoadsAtOnceSettleWhoseWordItIs: a load that waited for another one's row
// has to go by what that one left there and not by what it saw before. Then the
// same without a hand on the row, many times.
func TestPgTwoLoadsAtOnceSettleWhoseWordItIs(t *testing.T) {
	ctx := context.Background()
	server := func(id string) model.Identity {
		return model.Identity{ID: id, Source: "mcp", Type: model.IdentityMCPServer}
	}
	bus := func(id string) model.Identity {
		return model.Identity{ID: id, Source: "wardryx", Type: model.IdentityAgent}
	}
	s := testDB(t)
	if err := s.IngestIdentities(ctx, []model.Identity{{ID: "a", Source: "zz", Undeclared: true, Type: model.IdentityAgent}}, Lists{}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.Exec(`UPDATE identities SET type = 'mcp_server', source = 'mcp', declared_source = '' WHERE id = 'a'`); err != nil {
		t.Fatal(err)
	}
	loaded := make(chan error, 1)
	go func() { loaded <- s.IngestIdentities(ctx, []model.Identity{bus("a")}, Lists{}) }()
	select {
	case err := <-loaded:
		t.Fatalf("the load did not wait for the row: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-loaded; err != nil {
		t.Fatal(err)
	}
	if id := snapshotIdentities(t, s)[0]; id.Type != model.IdentityMCPServer || id.Source != "mcp" {
		t.Errorf("after waiting: %s by %s, want mcp_server by mcp", id.Type, id.Source)
	}

	for round := range 10 {
		var servers, agents []model.Identity
		for i := range 20 {
			id := fmt.Sprintf("r%d-%d", round, i)
			servers, agents = append(servers, server(id)), append(agents, bus(id))
		}
		errs := make(chan error, 2)
		for _, load := range [][]model.Identity{servers, agents} {
			go func() { errs <- s.IngestIdentities(ctx, load, Lists{}) }()
		}
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, id := range snapshotIdentities(t, s) {
		if id.Type != model.IdentityMCPServer || id.Source != "mcp" {
			t.Errorf("%s: %s by %s, want mcp_server by mcp", id.ID, id.Type, id.Source)
		}
	}
}

// upsert143 is how 1.4.3 and earlier store whose word an identity is: the last one.
const upsert143 = `INSERT INTO identities (id, privileged, type, source, owner, created, last_used, runtime, parent, attestation, shadow)
	VALUES ($1, FALSE, $2, $3, '', NULL, NULL, '', '', '', FALSE)
	ON CONFLICT (id) DO UPDATE SET
		type = CASE WHEN EXCLUDED.type <> '' THEN EXCLUDED.type ELSE identities.type END,
		source = CASE WHEN EXCLUDED.source <> '' THEN EXCLUDED.source ELSE identities.source END`

// TestPgWhoseWordAnIdentityIsAcrossReleases: rows of 1.4.3 answer as they did until
// the next load, which puts them right; 1.4.3 starts and loads after a rollback,
// and what it wrote is not taken for a word of the rank that stood there before.
func TestPgWhoseWordAnIdentityIsAcrossReleases(t *testing.T) {
	dsn := emptySchema(t)
	old := openRaw(t, dsn)
	if _, err := old.Exec(schema143); err != nil {
		t.Fatal(err)
	}
	write := func(id, typ, source string) {
		t.Helper()
		if _, err := old.Exec(upsert143, id, typ, source); err != nil {
			t.Fatalf("1.4.3 cannot load: %v", err)
		}
	}
	var s *PgStore
	load := func(id, source string, typ model.IdentityType, undeclared bool) {
		t.Helper()
		if err := s.IngestIdentities(context.Background(), []model.Identity{{ID: id, Source: source, Type: typ, Undeclared: undeclared}}, Lists{}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when string, all ...string) {
		t.Helper()
		var got []string
		for _, id := range snapshotIdentities(t, s) {
			said := fmt.Sprintf("%s: %s by %s", id.ID, id.Type, id.Source)
			if id.Undeclared {
				said += " (least)"
			}
			for _, w := range id.CalledAgentBy {
				said += " +" + w.Source
				if w.Undeclared {
					said += "?"
				}
			}
			got = append(got, said)
		}
		if !reflect.DeepEqual(got, all) {
			t.Errorf("%s:\n got %q\nwant %q", when, got, all)
		}
	}
	const agent, server = model.IdentityAgent, model.IdentityMCPServer
	write("a", "mcp_server", "mcp") // and nothing after it
	write("b", "mcp_server", "mcp")
	write("b", "agent", "wardryx") // renamed
	write("c", "agent", "passport")
	write("d", "agent", "wardryx")

	openStore(t, dsn)
	s = openStore(t, dsn) // a second start changes nothing
	want("after the upgrade", "a: mcp_server by mcp", "b: agent by wardryx (least)", "c: agent by passport", "d: agent by wardryx (least)")
	load("a", "wardryx", agent, false)
	load("b", "mcp", server, false)
	load("c", "agents", agent, false)
	load("d", "wardryx", agent, false)
	want("after each was loaded again", "a: mcp_server by mcp +wardryx", "b: mcp_server by mcp +wardryx", "c: agent by agents +agents +passport", "d: agent by wardryx +wardryx")
	if n, err := s.UnownedWords(context.Background()); err != nil || n != 3 {
		t.Errorf("%d identities with a word of no file, %v, want 3: a loader names the file", n, err)
	}

	if _, err := old.Exec(schema143); err != nil {
		t.Fatalf("1.4.3 cannot start after a rollback: %v", err)
	}
	write("a", "agent", "tokenfuse")
	write("d", "agent", "aa") // would stay if it had the rank of a declared stream
	write("e", "agent", "zz")
	s = openStore(t, dsn)
	want("after 1.4.3 loaded", "a: agent by tokenfuse (least) +wardryx", "b: mcp_server by mcp +wardryx", "c: agent by agents +agents +passport", "d: agent by aa (least) +wardryx", "e: agent by zz (least)")
	load("a", "mcp", server, false)
	load("d", "wardryx", agent, false)
	load("e", "zz", agent, true)
	want("and forward again", "a: mcp_server by mcp +tokenfuse +wardryx", "b: mcp_server by mcp +wardryx", "c: agent by agents +agents +passport", "d: agent by wardryx +aa +wardryx", "e: agent by zz (least) +zz?")
	load("e", "zz", agent, false) // declared since
	want("after a declaration", "a: mcp_server by mcp +tokenfuse +wardryx", "b: mcp_server by mcp +wardryx", "c: agent by agents +agents +passport", "d: agent by wardryx +aa +wardryx", "e: agent by zz +zz")
}

// TestPgWhoseWordAnOwnerIsAcrossReleases: 1.4.3 writes an owner and not whose word
// it is, so the source on record from before says nothing about it.
func TestPgWhoseWordAnOwnerIsAcrossReleases(t *testing.T) {
	ctx := context.Background()
	dsn := emptySchema(t)
	old := openRaw(t, dsn)
	if _, err := old.Exec(schema143); err != nil {
		t.Fatal(err)
	}
	write := func(owner string) {
		t.Helper()
		if _, err := old.Exec(`INSERT INTO identities (id, owner, created) VALUES ('x', $1, '2020-01-01Z') ON CONFLICT (id) DO UPDATE SET owner = EXCLUDED.owner, created = EXCLUDED.created`, owner); err != nil {
			t.Fatal(err)
		}
	}
	write("old")
	s := openStore(t, dsn)
	load := func(source, owner string, created time.Time) {
		t.Helper()
		if err := s.IngestIdentities(ctx, []model.Identity{{ID: "x", Source: source, Type: model.IdentityAgent, Owner: owner, Created: created}}, Lists{}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(when, owner, by, createdBy string) {
		t.Helper()
		id := snapshotIdentities(t, s)[0]
		if id.Owner != owner || id.SaidBy[model.FieldOwner] != by || id.SaidBy[model.FieldCreated] != createdBy {
			t.Errorf("%s: %q by %q, created by %q, want %q by %q and %q", when, id.Owner, id.SaidBy[model.FieldOwner], id.SaidBy[model.FieldCreated], owner, by, createdBy)
		}
	}
	at := time.Date(2021, 1, 1, 0, 0, 0, 1500, time.UTC) // more than Postgres keeps
	want("after the upgrade", "old", "", "")
	load("passport", "p", time.Time{})
	load("mcp", "m", at)
	want("a Passport and an inventory", "p", "passport", "mcp")
	load("mcp", "m", at)
	want("the inventory again", "p", "passport", "mcp")

	if _, err := old.Exec(schema143); err != nil {
		t.Fatalf("1.4.3 cannot start after a rollback: %v", err)
	}
	write("rolled back")
	s = openStore(t, dsn)
	want("after 1.4.3 loaded", "rolled back", "", "")
	load("mcp", "m", at)
	want("whichever comes first now", "m", "mcp", "mcp")
	load("passport", "p", time.Time{})
	load("agents", "a", at)
	want("and the Passport", "p", "passport", "agents")
}

// TestPgALoadOfThousandsIsSettledWhole: a load settles its identities a thousand at a
// time, and each has its own word, owner and time whichever round it was in, also
// where another source spoke first.
func TestPgALoadOfThousandsIsSettledWhole(t *testing.T) {
	s, mem := openStore(t, emptySchema(t)), New(nil)
	for _, source := range []string{"mcp", "agents", "passport"} {
		var ids []model.Identity
		for i := range 2*attributeChunk + 7 {
			id := model.Identity{ID: fmt.Sprintf("id%05d", i), Source: source, Type: model.IdentityAgent, Owner: fmt.Sprint(source, i)}
			if source == "mcp" {
				id.Type = model.IdentityMCPServer
			}
			if i%2 == 0 {
				id.Created = time.Unix(int64(i+1), 0).UTC()
			}
			if source == "passport" && i%3 != 0 {
				id.Owner = ""
			}
			ids = append(ids, id)
		}
		if err := s.IngestIdentities(context.Background(), ids, Lists{}); err != nil {
			t.Fatal(err)
		}
		mem.AddLoad(ids, Lists{})
		got, want := snapshotIdentities(t, s), comparable(mem)
		if len(got) != len(want) {
			t.Fatalf("after %s: %d identities, want %d", source, len(got), len(want))
		}
		for i := range got {
			if !reflect.DeepEqual(got[i], want[i]) {
				t.Fatalf("after %s: Postgres %+v, in memory %+v", source, got[i], want[i])
			}
		}
	}
}

// TestPgAProvenEventAsInMemory: that a credential was checked is kept for each
// producer, by the copy that says so, whatever was loaded first, and it does not
// make a second event of the same one.
func TestPgAProvenEventAsInMemory(t *testing.T) {
	event := func(source string, proven bool) model.Event {
		return model.Event{Type: "t", Source: source, Proven: proven, Time: time.Unix(1, 0).UTC()}
	}
	copies := []model.Event{event("", false), event("wardryx", false), event("wardryx", true), event("scopyx", false), event("scopyx", true), event("keyryx", false)}
	orders := ordersOf(len(copies)) // an identity to each
	s, mem := testDB(t), New(nil)
	for step := range copies {
		var load []model.Event
		for i, order := range orders {
			e := copies[order[step]]
			e.IdentityID = fmt.Sprintf("id%03d", i)
			load = append(load, e)
			mem.AddEvent(e)
		}
		if err := s.Ingest(context.Background(), load, nil); err != nil {
			t.Fatal(err)
		}
		mem.Identities() // a reader in between
	}
	for name, g := range map[string]Reader{"Postgres": mustSnapshot(t, s), "in memory": mem} {
		for i, id := range g.Identities() {
			got := map[string]int{}
			for _, e := range id.Events {
				if e.Source != "" {
					got[fmt.Sprint(e.Source, " ", e.Proven)]++
				}
			}
			if want := map[string]int{"keyryx false": 1, "wardryx true": 1, "scopyx true": 1}; !reflect.DeepEqual(got, want) {
				t.Errorf("%s, loaded as %v: %v, want %v", name, orders[i], got, want)
			}
		}
	}
}

func mustSnapshot(t *testing.T, s *PgStore) Reader {
	t.Helper()
	g, err := s.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return g
}
