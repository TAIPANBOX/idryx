package graph

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// SourceLoad is the latest load of one source.
type SourceLoad struct {
	// At is when it was recorded, on the database's own clock.
	At time.Time
	// Malformed is how many of the source's records that load refused. The
	// source was read, and this many of its records are not in the graph.
	Malformed int
}

// RecordLoad notes that each named source has just been loaded into this
// database, with the number of its records the load refused. The clock is the
// database's own, so loads from several machines are comparable, and a recorded
// time never moves back.
//
// Call it after the data is committed. A load that dies in between leaves the
// source looking older than it is, which makes a reader ask again; the other
// order would vouch for data that never arrived.
func (s *PgStore) RecordLoad(ctx context.Context, malformed map[string]int) error {
	sources := make([]string, 0, len(malformed))
	for source := range malformed {
		if source == "" {
			return errors.New("record load: a source needs a name")
		}
		sources = append(sources, source)
	}
	sort.Strings(sources) // one order for every instance, so two cannot deadlock

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	for _, source := range sources {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO source_loads (source, last_loaded, malformed) VALUES ($1, clock_timestamp(), $2)
			 ON CONFLICT (source) DO UPDATE SET malformed = EXCLUDED.malformed,
			 	last_loaded = GREATEST(source_loads.last_loaded, EXCLUDED.last_loaded)`,
			source, malformed[source]); err != nil {
			return fmt.Errorf("record load of %q: %w", source, err)
		}
	}
	return tx.Commit()
}

// SourceLoads returns the latest load of each source. A source that is absent
// has no recorded load: either nobody loaded it, or it was loaded by a release
// that did not record loads. Neither is evidence that the source was read and
// had nothing to say.
func (s *PgStore) SourceLoads(ctx context.Context) (map[string]SourceLoad, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, last_loaded, malformed FROM source_loads`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]SourceLoad{}
	for rows.Next() {
		var source string
		var load SourceLoad
		if err := rows.Scan(&source, &load.At, &load.Malformed); err != nil {
			return nil, err
		}
		load.At = load.At.UTC()
		out[source] = load
	}
	return out, rows.Err()
}
