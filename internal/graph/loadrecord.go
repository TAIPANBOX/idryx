package graph

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// CoverageLoad is what one file of one source gave at its latest load.
type CoverageLoad struct {
	Source, File string
	// Age is how long ago that was, on the database's own clock. It is read, and
	// ignored when written.
	Age              time.Duration
	Records, Refused int
	// Identities are those an inventory or a Passport described.
	Identities []string
}

// RecordCoverage replaces what the same files of the same sources gave before.
// Call it after the data is committed, as RecordLoad.
func (s *PgStore) RecordCoverage(ctx context.Context, loads []CoverageLoad) error {
	loads = slices.SortedFunc(slices.Values(loads), func(a, b CoverageLoad) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.File, b.File))
	}) // one order for every instance, so two cannot deadlock

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	for _, l := range loads {
		if l.Source == "" {
			return errors.New("record coverage: a source needs a name")
		}
		// The upsert takes the row's lock, so two loads of one file follow each
		// other and the identities are those of one of them.
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO coverage_loads (source, file, last_loaded, records, refused) VALUES ($1, $2, clock_timestamp(), $3, $4)
			 ON CONFLICT (source, file) DO UPDATE SET last_loaded = EXCLUDED.last_loaded, records = EXCLUDED.records, refused = EXCLUDED.refused`,
			l.Source, l.File, l.Records, l.Refused); err != nil {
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
	return tx.Commit()
}

// Coverage returns what every file of every source gave at its latest load.
func (s *PgStore) Coverage(ctx context.Context) ([]CoverageLoad, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT l.source, l.file, l.records, l.refused,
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
		var seconds int64
		var id *string
		if err := rows.Scan(&l.Source, &l.File, &l.Records, &l.Refused, &seconds, &id); err != nil {
			return nil, err
		}
		if n := len(out); n == 0 || out[n-1].Source != l.Source || out[n-1].File != l.File {
			l.Age = time.Duration(seconds) * time.Second
			out = append(out, l)
		}
		if id != nil {
			out[len(out)-1].Identities = append(out[len(out)-1].Identities, *id)
		}
	}
	return out, rows.Err()
}
