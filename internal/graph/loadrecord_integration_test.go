//go:build integration

package graph

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func covered(t *testing.T, s *PgStore) map[string]CoverageLoad {
	t.Helper()
	_, loads, err := s.SnapshotWithCoverage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]CoverageLoad{}
	for _, l := range loads {
		out[l.Source+" "+l.File] = l
	}
	return out
}

// Two loads of one source follow each other whole: while one is open the other has
// not begun, so the word that stays is that of the load whose data came last.
func TestPgLoadsOfOneSourceFollowEachOther(t *testing.T) {
	dsn := emptySchema(t)
	first := openStore(t, dsn)
	app := fmt.Sprintf("idryx_cover_%d", time.Now().UnixNano())
	second := openStore(t, named(t, dsn, app))
	ctx := context.Background()

	one, err := first.BeginCoverage(ctx, []CoverageLoad{{Source: "agents", File: "/a.json", Records: 1}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var two *CoverageWrite
	var failed error
	go func() {
		defer close(done)
		two, failed = second.BeginCoverage(ctx, []CoverageLoad{{Source: "agents", File: "/a.json", Records: 7}})
	}()
	waitsForALock(t, first.db, app, done)
	if got := covered(t, first)["agents /a.json"]; got.Records != 0 {
		t.Errorf("an open load is on record with %d records, want none", got.Records)
	}
	if err := one.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	if got := covered(t, first)["agents /a.json"]; got.Records != 1 {
		t.Errorf("a finished load is on record with %d records, want 1", got.Records)
	}
	one.Close()
	<-done
	if failed != nil {
		t.Fatal(failed)
	}
	if got := covered(t, first)["agents /a.json"]; got.Records != 0 {
		t.Errorf("the second load is open and the record says %d", got.Records)
	}
	if err := two.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	two.Close()
	if got := covered(t, first)["agents /a.json"]; got.Records != 7 {
		t.Errorf("the record says %d, want the 7 of the last load", got.Records)
	}
	// A load of another source waits for neither.
	three, err := first.BeginCoverage(ctx, []CoverageLoad{{Source: "", File: "x"}})
	if err == nil {
		three.Close()
		t.Error("a source with no name was recorded")
	}
}

// The record and the graph are read at one moment.
func TestPgCoverageAndSnapshotAreOneMoment(t *testing.T) {
	dsn := emptySchema(t)
	loader := openStore(t, dsn)
	app := fmt.Sprintf("idryx_cover_%d", time.Now().UnixNano())
	reader := openStore(t, named(t, dsn, app))
	ctx := context.Background()
	w, err := loader.BeginCoverage(ctx, []CoverageLoad{{Source: "agents", File: "/a.json", Records: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	w.Close()

	load, err := loader.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer load.Rollback() //nolint:errcheck // no-op after Commit
	for _, q := range []string{
		`LOCK TABLE identities IN ACCESS EXCLUSIVE MODE`,
		`INSERT INTO identities (id) VALUES ('agent://x/bot')`,
		`UPDATE coverage_loads SET records = 0`,
	} {
		if _, err := load.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	var got *Store
	var loads []CoverageLoad
	var failed error
	go func() {
		defer close(done)
		got, loads, failed = reader.SnapshotWithCoverage(ctx)
	}()
	waitsForALock(t, loader.db, app, done)
	if err := load.Commit(); err != nil {
		t.Fatal(err)
	}
	<-done
	if failed != nil {
		t.Fatal(failed)
	}
	if ids := comparable(got); len(ids) != 0 || len(loads) != 1 || loads[0].Records != 1 {
		t.Errorf("read before the load: %d identities beside %+v, want none beside one record", len(ids), loads)
	}
}
