//go:build integration

package graph

import (
	"context"
	"fmt"
	"strings"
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
	setCoverageWait(t, 20*time.Second, coverageWait)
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
	<-done
	one.Close() // as the callers do, whatever became of the load: it is over
	one.Close()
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

// A process that has recorded a load holds nobody up, itself first: it may load
// the same source again, and what it still means to close is over.
func TestPgARecordedLoadLetsItsOwnProcessLoadAgain(t *testing.T) {
	s := openStore(t, emptySchema(t))
	setCoverageWait(t, 2*time.Second, coverageWait)
	ctx := context.Background()
	loads := []CoverageLoad{{Source: "passport", File: "/p", Records: 1}}
	for range 2 {
		w, err := s.BeginCoverage(ctx, loads)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if err := w.Finish(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := covered(t, s)["passport /p"]; got.Records != 1 {
		t.Errorf("the record says %d, want 1", got.Records)
	}
}

// A load waits for another of its source for so long and no longer. It then has
// written nothing, and the one it waited for is still on record as not read.
func TestPgALoadDoesNotWaitForEver(t *testing.T) {
	s := openStore(t, emptySchema(t))
	setCoverageWait(t, 200*time.Millisecond, coverageWait)
	ctx := context.Background()
	open, err := s.BeginCoverage(ctx, []CoverageLoad{{Source: "agents", File: "/a.json", Records: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	began := time.Now()
	w, err := s.BeginCoverage(ctx, []CoverageLoad{{Source: "agents", File: "/b.json", Records: 1}})
	if err == nil {
		w.Close()
		t.Fatal("two loads of one source are open at once")
	}
	if !strings.Contains(err.Error(), `another load of "agents"`) || !strings.Contains(err.Error(), "nothing was written") {
		t.Errorf("the error does not say what it waited for: %v", err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("it waited %v", took)
	}
	got := covered(t, s)
	if len(got) != 1 || got["agents /a.json"].Records != 0 {
		t.Errorf("on record: %+v, want the open load alone, as not read", got)
	}
	// The session that gave up is not handed on with a lock or a limit.
	open.Close()
	again, err := s.BeginCoverage(ctx, []CoverageLoad{{Source: "agents", File: "/b.json", Records: 1}})
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

func setCoverageWait(t *testing.T, d, was time.Duration) {
	t.Helper()
	coverageWait = d
	t.Cleanup(func() { coverageWait = was })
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
		// The record is read first, so a graph read after it, at a moment of its
		// own, would hold what this load brings.
		`LOCK TABLE coverage_loads IN ACCESS EXCLUSIVE MODE`,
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
