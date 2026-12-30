package graph

import (
	"cmp"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"
)

// CoverageLoad is what one file of one source gave at its latest load.
type CoverageLoad struct {
	Source, File string
	// Journal is set for a log of events, and not for an inventory. It is read
	// when written, and says which earlier files the load replaces.
	Journal bool
	// Age is how long ago that was, on the database's own clock. It is read, and
	// ignored when written.
	Age              time.Duration
	Records, Refused int
	// Newest is the time of the newest record of a journal, or zero.
	Newest time.Time
	// Identities are those an inventory or a Passport described.
	Identities []string
}

// CoverageWrite is the record of one load, open while its data is written.
type CoverageWrite struct {
	conn  *sql.Conn
	loads []CoverageLoad
}

// coverageLock is the first half of the advisory lock key of a source; the second
// is a hash of its name.
const coverageLock int32 = 0x69647278 // "idrx"

// coverageWait is how long a load waits for another of the same source.
var coverageWait = 5 * time.Minute

// BeginCoverage marks the files of a load as having given no record, before its
// data is written, and Finish puts what they gave in place once that data is
// committed. A load that ends in between leaves the mark, so nothing said before it
// vouches for a graph it may have changed.
//
// Loads of one source follow each other: the write holds a lock on its sources
// until Finish or Close, so what two loads of a file leave in the graph and what they leave
// here are in one order. The lock is the session's and goes with it. A load that
// waits longer than coverageWait gives up before it has written anything.
func (s *PgStore) BeginCoverage(ctx context.Context, loads []CoverageLoad) (*CoverageWrite, error) {
	// One order for every instance, so two cannot deadlock.
	loads = slices.SortedFunc(slices.Values(loads), func(a, b CoverageLoad) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.File, b.File))
	})
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	w := &CoverageWrite{conn: conn, loads: loads}
	wait, cancel := context.WithTimeout(ctx, coverageWait)
	defer cancel()
	for i, l := range loads {
		if l.Source == "" {
			w.Close()
			return nil, errors.New("record coverage: a source needs a name")
		}
		if i > 0 && loads[i-1].Source == l.Source {
			continue
		}
		if _, err := conn.ExecContext(wait, `SELECT pg_advisory_lock($1::int, hashtext($2))`, coverageLock, l.Source); err != nil {
			w.Close()
			if wait.Err() != nil && ctx.Err() == nil {
				return nil, fmt.Errorf("another load of %q is still open after %v: nothing was written, load this again once it is over", l.Source, coverageWait)
			}
			return nil, fmt.Errorf("wait for another load of %q: %w", l.Source, err)
		}
	}
	marks := make([]CoverageLoad, len(loads))
	for i, l := range loads {
		marks[i] = CoverageLoad{Source: l.Source, File: l.File}
	}
	if err := w.put(ctx, marks, nil); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

// Refuse counts n more records of the first file as refused, for what is only found out
// against the database.
func (w *CoverageWrite) Refuse(n int) { w.loads[0].Refused += n }

// Finish records what the files gave, and lets the next load of the same sources
// in, which may be this process's own. Call it after the data is committed.
//
// It also takes out the rows this load replaces. The latest load of an inventory
// is the inventory, so every other file of its source goes: a dated export under a
// new name does not leave the old one to say whom it described. A journal replaces
// only a file of its own name in another directory, since another name is another
// stream; and only one that was whole, since what a short one lost is still not in
// the graph.
func (w *CoverageWrite) Finish(ctx context.Context) error {
	if w.conn == nil {
		return errors.New("record coverage: the load is closed")
	}
	err := w.put(ctx, w.loads, func(tx *sql.Tx) error {
		files := map[string][]string{}
		for _, l := range w.loads {
			files[l.Source] = append(files[l.Source], l.File)
		}
		for _, l := range w.loads {
			query, args := `DELETE FROM coverage_loads WHERE source = $1 AND file <> ALL($2::text[])`, []any{l.Source, files[l.Source]}
			if l.Journal {
				query += ` AND name = $3 AND records > 0 AND refused = 0`
				args = append(args, filepath.Base(l.File))
			}
			if _, err := tx.ExecContext(ctx, query, args...); err != nil {
				return fmt.Errorf("record coverage of %q: %w", l.Source, err)
			}
		}
		return nil
	})
	if err == nil {
		w.Close()
	}
	return err
}

// Close lets the next load of the same sources in. A write that was not finished
// stays a file that gave no record. After Finish, or a second time, it does nothing.
func (w *CoverageWrite) Close() {
	if w.conn == nil {
		return
	}
	if _, err := w.conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock_all()`); err != nil {
		// A session that may still hold the lock does not go back to the pool.
		_ = w.conn.Raw(func(any) error { return driver.ErrBadConn })
	}
	_ = w.conn.Close()
	w.conn = nil
}

// put writes the rows of loads in one transaction, and runs then in it.
func (w *CoverageWrite) put(ctx context.Context, loads []CoverageLoad, then func(*sql.Tx) error) error {
	tx, err := w.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	for _, l := range loads {
		newest := sql.NullTime{Time: l.Newest.UTC(), Valid: !l.Newest.IsZero()}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO coverage_loads (source, file, name, last_loaded, records, refused, newest) VALUES ($1, $2, $3, clock_timestamp(), $4, $5, $6)
			 ON CONFLICT (source, file) DO UPDATE SET last_loaded = EXCLUDED.last_loaded, records = EXCLUDED.records,
			 	refused = EXCLUDED.refused, newest = EXCLUDED.newest`,
			l.Source, l.File, filepath.Base(l.File), l.Records, l.Refused, newest); err != nil {
			return fmt.Errorf("record coverage of %q: %w", l.Source, err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM coverage_identities WHERE source = $1 AND file = $2`, l.Source, l.File); err != nil {
			return fmt.Errorf("record coverage of %q: %w", l.Source, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO coverage_identities (source, file, identity_id) SELECT $1, $2, unnest($3::text[]) ON CONFLICT DO NOTHING`,
			l.Source, l.File, l.Identities); err != nil {
			return fmt.Errorf("record coverage of %q: %w", l.Source, err)
		}
	}
	if then != nil {
		if err := then(tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// coverage returns what every file of every source gave at its latest load.
func coverage(ctx context.Context, tx *sql.Tx) ([]CoverageLoad, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT l.source, l.file, l.records, l.refused, l.newest,
		        EXTRACT(EPOCH FROM clock_timestamp() - l.last_loaded)::bigint, i.identity_id
		   FROM coverage_loads l
		   LEFT JOIN coverage_identities i ON i.source = l.source AND i.file = l.file
		  ORDER BY l.source, l.file, i.identity_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CoverageLoad
	for rows.Next() {
		var l CoverageLoad
		var newest sql.NullTime
		var seconds int64
		var id *string
		if err := rows.Scan(&l.Source, &l.File, &l.Records, &l.Refused, &newest, &seconds, &id); err != nil {
			return nil, err
		}
		if n := len(out); n == 0 || out[n-1].Source != l.Source || out[n-1].File != l.File {
			l.Age = time.Duration(seconds) * time.Second
			l.Newest = newest.Time
			out = append(out, l)
		}
		if id != nil {
			out[len(out)-1].Identities = append(out[len(out)-1].Identities, *id)
		}
	}
	return out, rows.Err()
}
