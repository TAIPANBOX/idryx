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
	"net/url"
	"os"
	"reflect"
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
	if err := s.IngestIdentities(ctx, []model.Identity{id}); err != nil {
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
		if want.IsZero() {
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

// TestPgSourceLoadsKeepsTheLatestLoadOfEach: what was loaded and when is the
// only way a reader of the database can tell "this source found nothing" from
// "nobody has loaded this source".
func TestPgSourceLoadsKeepsTheLatestLoadOfEach(t *testing.T) {
	s := openStore(t, emptySchema(t))
	ctx := context.Background()
	var now time.Time
	if err := s.db.QueryRow(`SELECT now()`).Scan(&now); err != nil {
		t.Fatal(err)
	}

	if err := s.RecordLoad(ctx, "agents", "mcp"); err != nil {
		t.Fatalf("record: %v", err)
	}
	first, err := s.SourceLoads(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(first) != 2 || first["agents"].Before(now) || first["mcp"].Before(now) {
		t.Fatalf("SourceLoads = %v, want agents and mcp at or after %v", first, now)
	}

	if err := s.RecordLoad(ctx, "agents"); err != nil {
		t.Fatalf("record again: %v", err)
	}
	second, err := s.SourceLoads(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(second) != 2 || !second["agents"].After(first["agents"]) || !second["mcp"].Equal(first["mcp"]) {
		t.Errorf("after loading agents again: %v, was %v; only agents may move, and forward", second, first)
	}

	// A clock that stepped back must not make a source look older than it is.
	future := now.Add(time.Hour)
	if _, err := s.db.Exec(`UPDATE source_loads SET last_loaded = $1 WHERE source = 'mcp'`, future); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordLoad(ctx, "mcp"); err != nil {
		t.Fatal(err)
	}
	third, err := s.SourceLoads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !third["mcp"].Equal(future.Truncate(time.Microsecond)) {
		t.Errorf("mcp moved back from %v to %v", future, third["mcp"])
	}

	if err := s.RecordLoad(ctx, ""); err == nil || !strings.Contains(err.Error(), "source") {
		t.Errorf("RecordLoad with an empty name returned %v, want a refusal: a row nobody can match is not a record", err)
	}
}
