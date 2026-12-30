package graph

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
	"github.com/TAIPANBOX/idryx/internal/model"
	_ "github.com/jackc/pgx/v5/stdlib" // register the "pgx" database/sql driver
)

//go:embed schema.sql
var schema string

// eventsOrderBy orders Snapshot's events query chronologically per identity,
// with the surrogate id as an explicit tiebreaker. Postgres does not
// guarantee any particular order for rows with equal ts beyond the ORDER BY
// clause given, while the in-memory Store's Identities sorts with
// sort.SliceStable, which preserves append (insertion) order for equal
// timestamps. Without the id tiebreaker here, two events with identical ts
// could order differently across backends (and across repeated snapshots of
// the same data), flipping which one new_device/impossible_travel treats as
// the baseline versus the anomaly. id is BIGSERIAL, so ordering by it
// matches insertion order, the same tiebreak the in-memory Store gives.
const eventsOrderBy = `ORDER BY identity_id, ts, id`

// PgStore is a Postgres-backed persistence layer for the identity graph. It is
// the durable counterpart to the in-memory Store: Ingest writes events,
// Snapshot reads them all back into an in-memory Store, which implements Reader.
// Detectors therefore run unchanged against either backend.
type PgStore struct {
	db *sql.DB
}

// OpenPg opens a Postgres connection using the pgx driver, verifies it, and
// applies the schema. The DSN is a standard Postgres URL or key/value string.
func OpenPg(ctx context.Context, dsn string) (*PgStore, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	s := &PgStore{db: db}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the underlying connection pool.
func (s *PgStore) Close() error { return s.db.Close() }

// migrationLock is the advisory lock key every instance takes before applying
// the schema. The value means nothing; it only has to be the same in every
// release and unlikely to be used by anything else in the same database.
const migrationLock int64 = 0x6964727978 // "idryx"

// migrate applies the schema in one transaction, one instance at a time.
// CREATE TABLE IF NOT EXISTS is not safe against itself: two sessions can both
// find no table, and the slower one fails on the catalog's own unique index, so
// one of two instances starting together refused to start. The lock is released
// with the transaction, whichever way it ends.
func (s *PgStore) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLock); err != nil {
		return fmt.Errorf("wait for another instance's migration: %w", err)
	}
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	return nil
}

// Ingest writes events and the privileged flags in a single transaction.
// Identities are upserted; the privileged flag is updated when the set marks
// them so re-ingesting with an updated set is idempotent.
func (s *PgStore) Ingest(ctx context.Context, events []model.Event, privileged map[string]bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	seen := map[string]bool{}
	for _, e := range events {
		if !seen[e.IdentityID] {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO identities (id, privileged) VALUES ($1, $2)
				 ON CONFLICT (id) DO UPDATE SET privileged = identities.privileged OR EXCLUDED.privileged`,
				e.IdentityID, privileged[e.IdentityID]); err != nil {
				return fmt.Errorf("upsert identity %q: %w", e.IdentityID, err)
			}
			seen[e.IdentityID] = true
		}
		if err := insertEvent(ctx, tx, e); err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
	}
	return tx.Commit()
}

// producer is one that reported an event another is named for (event_sources).
type producer struct {
	source string
	proven bool
}

// insertEvent stores one event, once per producer that reported it.
//
// The producer is not part of events' natural key. A row written before the
// source column existed has an empty source, and with the source in the key,
// loading the same file again would add a second copy of every such event. So
// a conflict with a row whose producer is unknown names the producer instead. One
// with the same producer adds that the event is proven, if this copy says so.
//
// A conflict with a row that already names a different producer is a second
// observation, which the in-memory Store keeps as an event of its own. It goes
// to event_sources, and Snapshot returns one event per producer. Dropping it
// would make a threshold detector count fewer events over --db than over the
// files, and lose an enforcement point's record if another producer's copy
// happened to be loaded first.
func insertEvent(ctx context.Context, tx *sql.Tx, e model.Event) error {
	args := []any{e.IdentityID, e.Time, string(e.Type), e.Outcome,
		e.IP, e.City, e.Country, e.Lat, e.Lon, e.Device, e.Resource, e.Severity, e.Source, e.Proven}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO events (identity_id, ts, type, outcome, ip, city, country, lat, lon, device, resource, severity, source, proven)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		 ON CONFLICT (identity_id, ts, type, outcome, ip, city, country, lat, lon, device, resource, severity)
		 DO UPDATE SET source = EXCLUDED.source, proven = EXCLUDED.proven
		 WHERE (events.source = '' AND EXCLUDED.source <> '')
		    OR (events.source = EXCLUDED.source AND EXCLUDED.proven AND NOT events.proven)`, args...)
	if err != nil {
		return err
	}
	stored, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if stored > 0 || e.Source == "" {
		return nil
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO event_sources (event_id, source, proven)
		 SELECT id, $13::text, $14 FROM events
		 WHERE identity_id = $1 AND ts = $2 AND type = $3 AND outcome = $4 AND ip = $5 AND city = $6 AND country = $7
		   AND lat = $8 AND lon = $9 AND device = $10 AND resource = $11 AND severity = $12 AND source <> $13::text
		 ON CONFLICT (event_id, source) DO UPDATE SET proven = TRUE WHERE EXCLUDED.proven AND NOT event_sources.proven`, args...)
	return err
}

// undeclaredMark stands before the source in declared_source where a file nothing
// declares said it. No source an operator can load has it at the start of its name
// and is equal to another with it.
const undeclaredMark = "!"

// leastWord reads declared_source: the word is an undeclared file's, or one nobody
// recorded, where it is not equal to source. An inventory's is known by its name.
func leastWord(source, declared string) bool { return source != declared && !model.OffBus(source) }

// declaredSource is what the column of that name holds for an identity.
func declaredSource(id model.Identity) string {
	if id.Undeclared {
		return undeclaredMark + id.Source
	}
	return id.Source
}

// stored is an identity as its row has it, which the load holds locked, and what
// the load says of it.
type stored struct {
	is, said model.Identity
	declared string // declared_source
}

// attributeChunk is how many identities one round of statements settles. Reading
// whose word each was one identity at a time is what a load would then spend its
// time on.
const attributeChunk = 1000

// attribute settles what a load says of identities whose rows it holds locked, by
// model.Identity.Attribute, and stores what changed.
func attribute(ctx context.Context, tx *sql.Tx, all []stored) error {
	ids := make([]string, len(all))
	for i, id := range all {
		ids[i] = id.is.ID
	}
	words, err := calledAgentBy(ctx, tx, ids)
	if err != nil {
		return err
	}
	fields, err := saidBy(ctx, tx, ids)
	if err != nil {
		return err
	}

	var rows, by, said columns
	var created []*time.Time
	var undeclared []bool
	var reworded []string
	for _, s := range all {
		is, declared := s.is, s.declared
		is.CalledAgentBy, is.SaidBy = words[is.ID], fields[is.ID].of(is)
		is.TypeByWord()
		was := is
		// An earlier release kept no word beside the type, and the type may go now. A
		// row of this release has every word it was given, and one that is missing was
		// removed by the operator.
		//
		// Nobody recorded whether that file was declared, and the word is not marked
		// undeclared: a finding would then say so as a fact, and RemoveUndeclared
		// would take what an operator's own producer said. It has no file, so it is
		// one of UnownedWords, and load counts those out loud until they are gone.
		recorded := declared == is.Source || declared == undeclaredMark+is.Source
		if is.Type == model.IdentityAgent && !recorded && !slices.ContainsFunc(is.CalledAgentBy, func(w model.Word) bool { return w.Source == is.Source }) {
			is.CalledAgentBy = append(slices.Clone(is.CalledAgentBy), model.Word{Source: is.Source})
		}
		is.Attribute(s.said)

		values, before := fieldValues(is), fieldValues(was)
		if is.Type != was.Type || declaredSource(is) != declared || is.Source != was.Source || !maps.Equal(values, before) {
			rows.add(is.ID, string(is.Type), is.Source, declaredSource(is), is.Owner, is.Runtime, is.Parent, is.Attestation)
			at := &is.Created
			if is.Created.IsZero() {
				at = nil
			}
			created = append(created, at)
		}
		if !slices.Equal(is.CalledAgentBy, was.CalledAgentBy) {
			reworded = append(reworded, is.ID)
			for _, w := range is.CalledAgentBy {
				by.add(is.ID, w.Source, w.Stream)
				undeclared = append(undeclared, w.Undeclared)
			}
		}
		for field, source := range is.SaidBy {
			if source == was.SaidBy[field] && values[field] == before[field] {
				continue
			}
			said.add(is.ID, field, source, values[field])
		}
	}

	for _, w := range []struct {
		query string
		args  []any
	}{
		{`UPDATE identities i SET type = n.type, source = n.source, declared_source = n.declared, owner = n.owner,
		  runtime = n.runtime, parent = n.parent, attestation = n.attestation, created = n.created
		  FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::timestamptz[])
		    AS n(id, type, source, declared, owner, runtime, parent, attestation, created) WHERE i.id = n.id`,
			append(rows.args(), created)},
		{`DELETE FROM called_agent_by WHERE identity_id = ANY($1::text[])`, []any{reworded}},
		{`INSERT INTO called_agent_by (identity_id, source, stream, undeclared)
		  SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::boolean[])`,
			append(by.args(), undeclared)},
		{`INSERT INTO field_sources (identity_id, field, source, value)
		  SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[])
		  ON CONFLICT (identity_id, field) DO UPDATE SET source = EXCLUDED.source, value = EXCLUDED.value`,
			said.args()},
	} {
		if first, _ := w.args[0].([]string); len(first) == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, w.query, w.args...); err != nil {
			return err
		}
	}
	return nil
}

// columns are rows of text to write, column by column, as unnest takes them.
type columns [][]string

func (c *columns) add(row ...string) {
	if *c == nil {
		*c = make(columns, len(row))
	}
	for i, v := range row {
		(*c)[i] = append((*c)[i], v)
	}
}

func (c columns) args() []any {
	if c == nil {
		return []any{[]string(nil)}
	}
	out := make([]any, len(c))
	for i := range c {
		out[i] = c[i]
	}
	return out
}

// fieldValues is what field_sources.value holds for each field. The time is as
// Postgres keeps it, to the microsecond.
func fieldValues(id model.Identity) map[string]string {
	created := ""
	if !id.Created.IsZero() {
		created = id.Created.Truncate(time.Microsecond).UTC().Format(time.RFC3339Nano)
	}
	return map[string]string{
		model.FieldOwner: id.Owner, model.FieldRuntime: id.Runtime, model.FieldParent: id.Parent,
		model.FieldAttestation: id.Attestation, model.FieldCreated: created,
	}
}

// fieldRow is a row of field_sources without its keys.
type fieldRow struct{ source, value string }

// fieldRows are those of one identity, by field.
type fieldRows map[string]fieldRow

// of is model.Identity.SaidBy for an identity as its row has it: whose word a value
// is counts for that value only.
func (rows fieldRows) of(id model.Identity) map[string]string {
	values := fieldValues(id)
	var out map[string]string
	for field, row := range rows {
		if values[field] != row.value {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[field] = row.source
	}
	return out
}

// of is the condition that reads the rows of these identities, or of every one where
// ids is nil, and its arguments. Two statements and not one with an OR in it, which
// no index serves.
func of(ids []string) (where string, args []any) {
	if ids == nil {
		return "", nil
	}
	return " WHERE identity_id = ANY($1::text[])", []any{ids}
}

// calledAgentBy reads who calls these identities an agent, or every identity where ids
// is nil, sorted as the model keeps it whatever the collation is.
func calledAgentBy(ctx context.Context, tx *sql.Tx, ids []string) (map[string][]model.Word, error) {
	where, args := of(ids)
	rows, err := tx.QueryContext(ctx,
		`SELECT identity_id, source, stream, undeclared FROM called_agent_by`+where+`
		 ORDER BY identity_id, source COLLATE "C", stream COLLATE "C"`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]model.Word{}
	for rows.Next() {
		var identityID string
		var w model.Word
		if err := rows.Scan(&identityID, &w.Source, &w.Stream, &w.Undeclared); err != nil {
			return nil, err
		}
		out[identityID] = append(out[identityID], w)
	}
	return out, rows.Err()
}

// saidBy reads field_sources the same way.
func saidBy(ctx context.Context, tx *sql.Tx, ids []string) (map[string]fieldRows, error) {
	where, args := of(ids)
	rows, err := tx.QueryContext(ctx, `SELECT identity_id, field, source, value FROM field_sources`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]fieldRows{}
	for rows.Next() {
		var identityID, field string
		var row fieldRow
		if err := rows.Scan(&identityID, &field, &row.source, &row.value); err != nil {
			return nil, err
		}
		if out[identityID] == nil {
			out[identityID] = fieldRows{}
		}
		out[identityID][field] = row
	}
	return out, rows.Err()
}

// Lists says which lists of an identity the source being loaded names in full,
// so that an empty one means "none" and takes back what the source said before.
// From any other source an empty list means it does not know, and the stored
// one stays.
//
// The caller says so, because the caller chose the loader. The source inside a
// record cannot: on the bus it is a name the writer of the file picked, and a
// line that called itself an inventory used to erase every grant of an identity.
// A loader that forgets to say so leaves a removed grant in place, which is
// visible; erasing one is silent.
type Lists struct {
	Grants bool // the permissions: every inventory
	Chain  bool // its own delegation chains: the agent inventory
	Models bool // the declared models: the passport
}

// IngestIdentities writes fully-described identities and their permissions to the database.
//
// Sources are loaded one at a time, and the result has to be the graph the
// in-memory Store holds after reading them all. So a list a source did not
// report is left as another source reported it. A source loaded again replaces
// what it reported before, which is how a removed grant goes away; lists says
// what it may replace with nothing.
//
// To handle the recursive self-reference the delegation chain can create (an
// agent's principal is often another agent row in the same batch), we
// insert/upsert the base identity fields first, then write each identity's
// on_behalf_of chain in a second pass. This avoids ordering issues if a
// principal referenced by ID isn't inserted yet.
func (s *PgStore) IngestIdentities(ctx context.Context, reported []model.Identity, lists Lists) error {
	// One load may describe an identity more than once. The in-memory Store has
	// the rules for that, so it applies them here too.
	batch := New(nil)
	batch.AddLoad(reported, lists)
	identities := batch.Identities()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Pass 1: Upsert identities without on_behalf_of to establish the rows.
	locked := make([]stored, 0, attributeChunk)
	settle := func() error {
		if len(locked) == 0 {
			return nil
		}
		if err := attribute(ctx, tx, locked); err != nil {
			return fmt.Errorf("upsert identity %q or one of the %d after it: %w", locked[0].is.ID, len(locked)-1, err)
		}
		locked = locked[:0]
		return nil
	}
	for _, id := range identities {
		var lastUsedVal any
		if !id.LastUsed.IsZero() {
			lastUsedVal = id.LastUsed
		}

		// The statement locks the row and leaves alone whose word it is, which
		// is for model.Identity.Attribute to settle, here as in memory. Until the
		// transaction ends no other load reads what this one is about to change.
		is := model.Identity{ID: id.ID}
		var typ, declared string
		var created sql.NullTime
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO identities (id, privileged, type, source, owner, created, last_used, runtime, parent, attestation, shadow, declared_source)
			 VALUES ($1, $2, '', '', '', NULL, $3, '', '', '', $4, '')
			 ON CONFLICT (id) DO UPDATE SET
			 	privileged = identities.privileged OR EXCLUDED.privileged,
			 	last_used = CASE WHEN EXCLUDED.last_used > identities.last_used OR identities.last_used IS NULL THEN EXCLUDED.last_used ELSE identities.last_used END,
			 	shadow = identities.shadow OR EXCLUDED.shadow
			 RETURNING type, source, owner, created, runtime, parent, attestation, declared_source`,
			id.ID, id.Privileged, lastUsedVal, id.Shadow).
			Scan(&typ, &is.Source, &is.Owner, &created, &is.Runtime, &is.Parent, &is.Attestation, &declared); err != nil {
			return fmt.Errorf("upsert identity %q: %w", id.ID, err)
		}
		is.Type, is.Undeclared, is.Created = model.IdentityType(typ), leastWord(is.Source, declared), created.Time
		if locked = append(locked, stored{is, *id, declared}); len(locked) == attributeChunk {
			if err := settle(); err != nil {
				return err
			}
		}
	}
	if err := settle(); err != nil {
		return err
	}
	for _, id := range identities {
		// Delete existing permissions and insert the new ones.
		if len(id.Permissions) > 0 || lists.Grants {
			if _, err := tx.ExecContext(ctx, "DELETE FROM permissions WHERE identity_id = $1", id.ID); err != nil {
				return fmt.Errorf("clear permissions for %q: %w", id.ID, err)
			}
		}
		for _, p := range id.Permissions {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO permissions (identity_id, name, admin, used, arn)
				 VALUES ($1, $2, $3, $4, $5)
				 ON CONFLICT (identity_id, name) DO UPDATE SET admin = EXCLUDED.admin, used = EXCLUDED.used, arn = EXCLUDED.arn`,
				id.ID, p.Name, p.Admin, p.Used, p.ARN); err != nil {
				return fmt.Errorf("insert permission %q for %q: %w", p.Name, id.ID, err)
			}
			// The actions the grant allows (from an AWS policy document or a
			// GCP/Azure role definition). The DELETE above cascades the old
			// rows away; the ON CONFLICT path above does not, so clear them
			// explicitly and rewrite, which keeps a re-ingest idempotent
			// either way.
			if _, err := tx.ExecContext(ctx,
				"DELETE FROM permission_actions WHERE identity_id = $1 AND permission_name = $2",
				id.ID, p.Name); err != nil {
				return fmt.Errorf("clear actions for permission %q of %q: %w", p.Name, id.ID, err)
			}
			for i, action := range p.Actions {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO permission_actions (identity_id, permission_name, position, action) VALUES ($1, $2, $3, $4)`,
					id.ID, p.Name, i, action); err != nil {
					return fmt.Errorf("insert action[%d] for permission %q of %q: %w", i, p.Name, id.ID, err)
				}
			}
		}
	}

	// Pass 2: Write each identity's delegation chains now that all identities
	// are present, by the rule of Store.AddLoad: what a file of a source said
	// before is deleted, and all it says now is inserted. No load touches the
	// chains of another file or source, or those whose file is not recorded,
	// since nobody can say whose they are (see UnownedChains). The row of the
	// identity is locked by the first pass, so two loads do not pick the same
	// chain number.
	for _, id := range identities {
		files := id.OnBehalfOf
		if lists.Chain {
			// The source lists every chain it knows, so its own go even when it
			// names none now.
			files = append([]model.Chain{{Source: id.Source}}, files...)
		}
		for i, c := range files {
			if i > 0 && c.Source == files[i-1].Source && c.Stream == files[i-1].Stream {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				"DELETE FROM on_behalf_of WHERE identity_id = $1 AND source = $2 AND stream = $3", id.ID, c.Source, c.Stream); err != nil {
				return fmt.Errorf("clear on_behalf_of of %q for %q: %w", c.Source, id.ID, err)
			}
			if _, err := tx.ExecContext(ctx,
				"DELETE FROM on_behalf_of_cut WHERE identity_id = $1 AND source = $2 AND stream = $3", id.ID, c.Source, c.Stream); err != nil {
				return fmt.Errorf("clear on_behalf_of_cut of %q for %q: %w", c.Source, id.ID, err)
			}
		}
		next := 0
		for i, c := range id.OnBehalfOf {
			if i == 0 || c.Source != id.OnBehalfOf[i-1].Source {
				if err := tx.QueryRowContext(ctx,
					`SELECT COALESCE(MAX(chain) + 1, 0) FROM on_behalf_of WHERE identity_id = $1 AND source = $2`,
					id.ID, c.Source).Scan(&next); err != nil {
					return fmt.Errorf("number on_behalf_of of %q for %q: %w", c.Source, id.ID, err)
				}
			}
			if c.Cut {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO on_behalf_of_cut (identity_id, source, stream, undeclared) VALUES ($1, $2, $3, $4)`,
					id.ID, c.Source, c.Stream, c.Undeclared); err != nil {
					return fmt.Errorf("insert on_behalf_of_cut of %q for %q: %w", c.Source, id.ID, err)
				}
				continue
			}
			for position, principal := range c.Principals {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO on_behalf_of (identity_id, source, chain, position, principal, stream, undeclared)
					 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
					id.ID, c.Source, next, position, principal, c.Stream, c.Undeclared); err != nil {
					return fmt.Errorf("insert on_behalf_of[%d] of %q for %q: %w", position, c.Source, id.ID, err)
				}
			}
			next++
		}

		// The Passport's declared models (SPEC §4.5), same replace-in-place
		// treatment and same reason: a re-ingest must refresh the
		// declaration, never append a second copy of it.
		if len(id.DeclaredModels) > 0 || lists.Models {
			if _, err := tx.ExecContext(ctx, "DELETE FROM declared_models WHERE identity_id = $1", id.ID); err != nil {
				return fmt.Errorf("clear declared_models for %q: %w", id.ID, err)
			}
		}
		for i, m := range id.DeclaredModels {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO declared_models (identity_id, position, provider, model, endpoint) VALUES ($1, $2, $3, $4, $5)`,
				id.ID, i, m.Provider, m.Model, m.Endpoint); err != nil {
				return fmt.Errorf("insert declared_models[%d] for %q: %w", i, id.ID, err)
			}
		}

		if err := replaceSkills(ctx, tx, id); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// replaceSkills writes the skills scan reports named, by the rule of Store.AddLoad: what
// this load says of the agent is all there is, unless its scan is an older one. A load of
// another source leaves them. The caller holds the row of the identity.
func replaceSkills(ctx context.Context, tx *sql.Tx, id *model.Identity) error {
	if len(id.Skills) == 0 {
		return nil
	}
	var held sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT max(scanned_at) FROM agent_skills WHERE identity_id = $1`, id.ID).Scan(&held); err != nil {
		return fmt.Errorf("read agent_skills of %q: %w", id.ID, err)
	}
	if model.NewestScan(id.Skills).Before(held.Time) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM agent_skills WHERE identity_id = $1", id.ID); err != nil {
		return fmt.Errorf("clear agent_skills for %q: %w", id.ID, err)
	}
	n := len(id.Skills)
	names, digests, states := make([]string, n), make([]string, n), make([]string, n)
	worst, uncovered, changed := make([]int, n), make([]int, n), make([]int, n)
	complete, run, scanned := make([]bool, n), make([]bool, n), make([]time.Time, n)
	for i, k := range id.Skills {
		names[i], digests[i], states[i] = k.ID, k.Digest, string(k.State)
		worst[i], uncovered[i], changed[i] = int(k.MaxFinding), k.Uncovered, k.Changed
		complete[i], run[i], scanned[i] = k.Complete, k.RunComplete, k.ScannedAt
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO agent_skills (identity_id, skill_id, digest, state, max_finding, uncovered, changed, complete, run_complete, scanned_at, position)
		 SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::int[], $6::int[], $7::int[], $8::bool[], $9::bool[], $10::timestamptz[]) WITH ORDINALITY`,
		id.ID, names, digests, states, worst, uncovered, changed, complete, run, scanned); err != nil {
		return fmt.Errorf("insert agent_skills for %q: %w", id.ID, err)
	}
	return nil
}

// OlderSkills are those of ids whose latest scan is older than the one the graph holds,
// which IngestIdentities leaves out. Ask before the load, with its coverage begun.
func (s *PgStore) OlderSkills(ctx context.Context, ids []model.Identity) ([]string, error) {
	var older []string
	for _, id := range ids {
		var held sql.NullTime
		if err := s.db.QueryRowContext(ctx, `SELECT max(scanned_at) FROM agent_skills WHERE identity_id = $1`, id.ID).Scan(&held); err != nil {
			return nil, fmt.Errorf("read agent_skills of %q: %w", id.ID, err)
		}
		if len(id.Skills) > 0 && model.NewestScan(id.Skills).Before(held.Time) {
			older = append(older, id.ID)
		}
	}
	return older, nil
}

// UnownedChains counts the identities with a delegation chain whose file is not
// recorded: every one stored before 1.5.0 except the inventory's own, which has
// no file. Such a chain is walked like any other. No load takes it back, because
// a load cannot tell that it is its own: treating it as the inventory's erased
// what the bus had said, in silence. It leaves by an operator's hand, once every
// source has been loaded again and has its own copy of what it says.
func (s *PgStore) UnownedChains(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(DISTINCT identity_id) FROM on_behalf_of WHERE `+UnownedWhere).Scan(&n)
	return n, err
}

// UnownedWords counts the identities that a bus source an earlier release stored is
// still on record as calling an agent, with no file recorded. A file of that source
// that names the identity takes the word's place, and otherwise it leaves by an
// operator's hand, as such a chain does.
func (s *PgStore) UnownedWords(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(DISTINCT identity_id) FROM called_agent_by WHERE `+UnownedWordsWhere()).Scan(&n)
	return n, err
}

// UnownedWordsWhere is the condition UnownedWords counts by: an inventory's word has
// no file to record.
func UnownedWordsWhere() string {
	return "stream = '' AND lower(source) NOT IN ('" + strings.Join(model.OffBusNames(), "', '") + "')"
}

// UnownedWhere is the condition UnownedChains counts by, for the statement an
// operator is shown.
const UnownedWhere = `stream = '' AND source <> 'agents'`

// RemoveSource is the statements that remove all a source said of who acts for
// whom and of who is an agent, for an operator to paste. An identity whose type is
// by a file nothing declares is then what the rest say it is (Identity.TypeByWord).
func RemoveSource(source string) string {
	name := QuoteLiteral(source)
	is := " WHERE source = " + name + ";"
	return "DELETE FROM on_behalf_of" + is + " DELETE FROM on_behalf_of_cut" + is + " DELETE FROM called_agent_by" + is +
		" UPDATE identities SET type = '', source = '', declared_source = '' WHERE source = " + name + " AND declared_source = '" + undeclaredMark + "' || source;"
}

// RemoveUndeclared is the same for all that files nothing declares said.
const RemoveUndeclared = "DELETE FROM on_behalf_of WHERE undeclared; DELETE FROM on_behalf_of_cut WHERE undeclared; DELETE FROM called_agent_by WHERE undeclared;" +
	" UPDATE identities SET type = '', source = '', declared_source = '' WHERE declared_source = '" + undeclaredMark + "' || source;"

// UnloadedChainSources lists, in stream.Order, the sources with a chain in the
// graph, or with a word on who is an agent, that no load has to come and replace:
// those with no load on record, and every one that nothing declares, on record or not. Reading a file once puts it
// on record, and whoever dropped that file on the bus need not write it again. The
// names are as whoever wrote them left them.
func (s *PgStore) UnloadedChainSources(ctx context.Context) ([]model.Chain, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT o.source, bool_or(o.undeclared) FROM
		   (SELECT source, undeclared FROM on_behalf_of UNION SELECT source, undeclared FROM on_behalf_of_cut
		    UNION SELECT source, undeclared FROM called_agent_by) o
		 WHERE o.source <> '' GROUP BY o.source
		 HAVING bool_or(o.undeclared) OR NOT EXISTS (SELECT 1 FROM source_loads l WHERE l.source = o.source)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Chain
	for rows.Next() {
		var c model.Chain
		if err := rows.Scan(&c.Source, &c.Undeclared); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	slices.SortFunc(out, stream.Order)
	return out, rows.Err()
}

// QuoteLiteral writes s as a Postgres string literal of ASCII characters, one
// line long, for a statement an operator pastes. Whoever can create a file on the
// bus picks a source's name, so it may hold a quote, a backslash, a line break or
// a letter that looks like another; the literal names exactly that source and
// can end nowhere but at its end.
func QuoteLiteral(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' || r == '\\' || r == '\'' }) {
		return "'" + s + "'"
	}
	var b strings.Builder
	b.WriteString("E'")
	for _, r := range s {
		switch {
		case r == '\'':
			b.WriteString("''")
		case r == '\\':
			b.WriteString(`\\`)
		case r < ' ' || r > '~':
			fmt.Fprintf(&b, `\U%08X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString("'")
	return b.String()
}

// Snapshot reads the whole graph into an in-memory Store. The Store sorts events
// chronologically and implements Reader, so detectors consume it unchanged.
//
// Every table is read in one transaction that sees one moment of the database.
// An event and its further producers are in two tables, and a load committed
// between the two statements would otherwise return the event without them.
func (s *PgStore) Snapshot(ctx context.Context) (*Store, error) {
	tx, err := s.db.BeginTx(ctx, oneMoment)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // nothing was written
	return snapshot(ctx, tx)
}

// SnapshotWithCoverage is Snapshot with what every file gave at its latest load,
// both as of one moment: read apart, a load between the two could change the graph
// under a record that vouches for what it was.
func (s *PgStore) SnapshotWithCoverage(ctx context.Context) (*Store, []CoverageLoad, error) {
	tx, err := s.db.BeginTx(ctx, oneMoment)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback() //nolint:errcheck // nothing was written
	loads, err := coverage(ctx, tx)
	if err != nil {
		return nil, nil, fmt.Errorf("read what was loaded: %w", err)
	}
	store, err := snapshot(ctx, tx)
	return store, loads, err
}

// oneMoment is a transaction whose every read sees the database as it was at the
// first of them.
var oneMoment = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}

func snapshot(ctx context.Context, tx *sql.Tx) (*Store, error) {
	priv := map[string]bool{}
	idRows, err := tx.QueryContext(ctx, `SELECT id, privileged FROM identities`)
	if err != nil {
		return nil, err
	}
	defer idRows.Close()
	for idRows.Next() {
		var id string
		var p bool
		if err := idRows.Scan(&id, &p); err != nil {
			return nil, err
		}
		if p {
			priv[id] = true
		}
	}
	if err := idRows.Err(); err != nil {
		return nil, err
	}

	store := New(priv)

	// Retrieve all full identities (including NHIs and agents; delegation
	// chains are loaded separately below)
	rows, err := tx.QueryContext(ctx,
		`SELECT id, type, source, owner, created, last_used, runtime, privileged, parent, attestation, shadow, declared_source
		 FROM identities`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id model.Identity
		var typStr, declared string
		var createdVal, lastUsedVal sql.NullTime
		if err := rows.Scan(&id.ID, &typStr, &id.Source, &id.Owner, &createdVal, &lastUsedVal, &id.Runtime, &id.Privileged, &id.Parent, &id.Attestation, &id.Shadow, &declared); err != nil {
			return nil, err
		}
		id.Type, id.Undeclared = model.IdentityType(typStr), leastWord(id.Source, declared)
		if createdVal.Valid {
			id.Created = createdVal.Time
		}
		if lastUsedVal.Valid {
			id.LastUsed = lastUsedVal.Time
		}
		id.Privileged = id.Privileged || priv[id.ID]
		store.identities[id.ID] = &id
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	words, err := calledAgentBy(ctx, tx, nil)
	if err != nil {
		return nil, err
	}
	for identityID, by := range words {
		node := store.ensure(identityID)
		node.CalledAgentBy = by
		node.TypeByWord()
	}
	said, err := saidBy(ctx, tx, nil)
	if err != nil {
		return nil, err
	}
	for identityID, by := range said {
		node := store.ensure(identityID)
		node.SaidBy = by.of(*node)
	}

	// Retrieve every identity's delegation chains (agent-passport SPEC §5:
	// ordered root-first), each in position order. The set puts them in one order
	// whatever the database's collation, and keeps no two alike.
	chains := map[string]*model.ChainSet{}
	add := func(identityID string, c model.Chain) {
		if chains[identityID] == nil {
			chains[identityID] = &model.ChainSet{}
		}
		chains[identityID].Add(c)
	}
	oboRows, err := tx.QueryContext(ctx,
		`SELECT identity_id, source, chain, principal, stream, undeclared FROM on_behalf_of ORDER BY identity_id, source, chain, position`)
	if err != nil {
		return nil, err
	}
	defer oboRows.Close()
	type key struct {
		identityID, source string
		chain              int
	}
	var at key
	var c model.Chain
	done := func() {
		if len(c.Principals) > 0 {
			add(at.identityID, c)
		}
	}
	for oboRows.Next() {
		var k key
		var principal string
		row := model.Chain{}
		if err := oboRows.Scan(&k.identityID, &k.source, &k.chain, &principal, &row.Stream, &row.Undeclared); err != nil {
			return nil, err
		}
		if k != at {
			done()
			row.Source = k.source
			at, c = k, row
		}
		c.Principals = append(c.Principals, principal)
	}
	if err := oboRows.Err(); err != nil {
		return nil, err
	}
	done()

	cutRows, err := tx.QueryContext(ctx, `SELECT identity_id, source, stream, undeclared FROM on_behalf_of_cut`)
	if err != nil {
		return nil, err
	}
	defer cutRows.Close()
	for cutRows.Next() {
		var identityID string
		mark := model.Chain{Cut: true}
		if err := cutRows.Scan(&identityID, &mark.Source, &mark.Stream, &mark.Undeclared); err != nil {
			return nil, err
		}
		add(identityID, mark)
	}
	if err := cutRows.Err(); err != nil {
		return nil, err
	}
	for identityID, set := range chains {
		store.ensure(identityID).OnBehalfOf = set.Sorted()
	}

	// Retrieve every agent's Passport-declared models (SPEC §4.5) in
	// declaration order. Without this the undeclared_llm detector saw an
	// empty declaration on every agent over --db and skipped all of them,
	// which reads exactly like an estate with no drift.
	dmRows, err := tx.QueryContext(ctx,
		`SELECT identity_id, provider, model, endpoint FROM declared_models ORDER BY identity_id, position`)
	if err != nil {
		return nil, err
	}
	defer dmRows.Close()
	for dmRows.Next() {
		var identityID string
		var m model.DeclaredModel
		if err := dmRows.Scan(&identityID, &m.Provider, &m.Model, &m.Endpoint); err != nil {
			return nil, err
		}
		if idNode := store.ensure(identityID); idNode != nil {
			idNode.DeclaredModels = append(idNode.DeclaredModels, m)
		}
	}
	if err := dmRows.Err(); err != nil {
		return nil, err
	}

	// Retrieve the skills scan reports named, in the order they were stored, which is
	// the one both stores keep them in.
	skillRows, err := tx.QueryContext(ctx,
		`SELECT identity_id, skill_id, digest, state, max_finding, uncovered, changed, complete, run_complete, scanned_at
		 FROM agent_skills ORDER BY identity_id, position`)
	if err != nil {
		return nil, err
	}
	defer skillRows.Close()
	for skillRows.Next() {
		var identityID string
		var k model.Skill
		if err := skillRows.Scan(&identityID, &k.ID, &k.Digest, &k.State, &k.MaxFinding, &k.Uncovered, &k.Changed, &k.Complete, &k.RunComplete, &k.ScannedAt); err != nil {
			return nil, err
		}
		k.ScannedAt = k.ScannedAt.UTC()
		node := store.ensure(identityID)
		node.Skills = append(node.Skills, k)
	}
	if err := skillRows.Err(); err != nil {
		return nil, err
	}

	// Retrieve the actions each grant allows BEFORE the permissions
	// themselves, so each Permission can be built complete: Permissions is a
	// slice, and appending to it moves the elements, so there is nothing
	// stable to attach to afterwards.
	actionsByPerm := map[string]map[string][]string{}
	actRows, err := tx.QueryContext(ctx,
		`SELECT identity_id, permission_name, action FROM permission_actions ORDER BY identity_id, permission_name, position`)
	if err != nil {
		return nil, err
	}
	defer actRows.Close()
	for actRows.Next() {
		var identityID, permName, action string
		if err := actRows.Scan(&identityID, &permName, &action); err != nil {
			return nil, err
		}
		if actionsByPerm[identityID] == nil {
			actionsByPerm[identityID] = map[string][]string{}
		}
		actionsByPerm[identityID][permName] = append(actionsByPerm[identityID][permName], action)
	}
	if err := actRows.Err(); err != nil {
		return nil, err
	}

	// Retrieve all permissions and attach them to their identities in the store
	permRows, err := tx.QueryContext(ctx,
		`SELECT identity_id, name, admin, used, arn FROM permissions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer permRows.Close()
	for permRows.Next() {
		var identityID string
		var p model.Permission
		if err := permRows.Scan(&identityID, &p.Name, &p.Admin, &p.Used, &p.ARN); err != nil {
			return nil, err
		}
		p.Actions = actionsByPerm[identityID][p.Name]
		if idNode := store.ensure(identityID); idNode != nil {
			idNode.Permissions = append(idNode.Permissions, p)
		}
	}
	if err := permRows.Err(); err != nil {
		return nil, err
	}

	// Further producers of an event that events.source already names one for.
	alsoFrom := map[int64][]producer{}
	srcRows, err := tx.QueryContext(ctx,
		`SELECT event_id, source, proven FROM event_sources ORDER BY event_id, source`)
	if err != nil {
		return nil, err
	}
	defer srcRows.Close()
	for srcRows.Next() {
		var eventID int64
		var from producer
		if err := srcRows.Scan(&eventID, &from.source, &from.proven); err != nil {
			return nil, err
		}
		alsoFrom[eventID] = append(alsoFrom[eventID], from)
	}
	if err := srcRows.Err(); err != nil {
		return nil, err
	}

	// Retrieve all events and attach them, one per producer
	evRows, err := tx.QueryContext(ctx,
		`SELECT id, identity_id, ts, type, outcome, ip, city, country, lat, lon, device, resource, severity, source, proven
		 FROM events `+eventsOrderBy)
	if err != nil {
		return nil, err
	}
	defer evRows.Close()
	for evRows.Next() {
		var e model.Event
		var rowID int64
		var typ string
		if err := evRows.Scan(&rowID, &e.IdentityID, &e.Time, &typ, &e.Outcome,
			&e.IP, &e.City, &e.Country, &e.Lat, &e.Lon, &e.Device, &e.Resource, &e.Severity, &e.Source, &e.Proven); err != nil {
			return nil, err
		}
		e.Type = model.EventType(typ)
		store.AddEvent(e)
		for _, from := range alsoFrom[rowID] {
			e.Source, e.Proven = from.source, from.proven
			store.AddEvent(e)
		}
	}
	if err := evRows.Err(); err != nil {
		return nil, err
	}
	return store, nil
}
