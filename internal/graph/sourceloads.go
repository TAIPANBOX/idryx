package graph

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// RecordLoad notes that each named source has just been loaded into this
// database. The clock is the database's own, so loads from several machines are
// comparable, and a recorded time never moves back.
//
// Call it after the data is committed. A load that dies in between leaves the
// source looking older than it is, which makes a reader ask again; the other
// order would vouch for data that never arrived.
func (s *PgStore) RecordLoad(ctx context.Context, sources ...string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	for _, source := range sources {
		if source == "" {
			return errors.New("record load: a source needs a name")
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO source_loads (source, last_loaded) VALUES ($1, clock_timestamp())
			 ON CONFLICT (source) DO UPDATE SET last_loaded = GREATEST(source_loads.last_loaded, EXCLUDED.last_loaded)`,
			source); err != nil {
			return fmt.Errorf("record load of %q: %w", source, err)
		}
	}
	return tx.Commit()
}

// SourceLoads returns when each source was last loaded into this database. A
// source that is absent has no recorded load: either nobody loaded it, or it
// was loaded by a release that did not record loads. Neither is evidence that
// the source was read and had nothing to say.
func (s *PgStore) SourceLoads(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, last_loaded FROM source_loads`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]time.Time{}
	for rows.Next() {
		var source string
		var at time.Time
		if err := rows.Scan(&source, &at); err != nil {
			return nil, err
		}
		out[source] = at.UTC()
	}
	return out, rows.Err()
}
