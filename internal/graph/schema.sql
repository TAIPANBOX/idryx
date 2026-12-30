CREATE TABLE IF NOT EXISTS identities (
    id           TEXT PRIMARY KEY,
    privileged   BOOLEAN NOT NULL DEFAULT FALSE,
    type         TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT '',
    owner        TEXT NOT NULL DEFAULT '',
    created      TIMESTAMPTZ,
    last_used    TIMESTAMPTZ,
    runtime      TEXT NOT NULL DEFAULT '',
    parent       TEXT NOT NULL DEFAULT '',
    attestation  TEXT NOT NULL DEFAULT '',
    shadow       BOOLEAN NOT NULL DEFAULT FALSE
);

-- Ensure existing database instances are migrated if they only have the Phase 0/1 columns.
ALTER TABLE identities ADD COLUMN IF NOT EXISTS type TEXT NOT NULL DEFAULT '';
ALTER TABLE identities ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '';
ALTER TABLE identities ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT '';
ALTER TABLE identities ADD COLUMN IF NOT EXISTS created TIMESTAMPTZ;
ALTER TABLE identities ADD COLUMN IF NOT EXISTS last_used TIMESTAMPTZ;
ALTER TABLE identities ADD COLUMN IF NOT EXISTS runtime TEXT NOT NULL DEFAULT '';

-- Passport-file ingestion (agent-passport SPEC §4.2/§4.3): the agent's
-- static provisioning parent and its attestation posture. Both are
-- capture-only metadata from a Passport document, distinct from the dynamic
-- on_behalf_of chain below (§5).
ALTER TABLE identities ADD COLUMN IF NOT EXISTS parent TEXT NOT NULL DEFAULT '';
ALTER TABLE identities ADD COLUMN IF NOT EXISTS attestation TEXT NOT NULL DEFAULT '';

-- Whose word type and source are (model.Identity.Attribute). declared_source is
-- the source the word was recorded for, with a '!' before it if a file nothing
-- declares said it. So the word is an inventory's where source is the name of one, a
-- declared stream's while the two are equal, and otherwise the least there is. A
-- rank of its own would go stale: release
-- 1.4.3 and earlier write source and do not know this column, and it then no
-- longer equals it. A row from before has the least rank unless an inventory
-- named it, so whatever is loaded next puts it right.
ALTER TABLE identities ADD COLUMN IF NOT EXISTS declared_source TEXT NOT NULL DEFAULT '';

-- Every file of every source that calls the identity an agent, whichever source its
-- type is by; a Passport is the source 'passport'. stream and undeclared are those
-- of on_behalf_of below. stream is empty for an inventory, and for what an earlier
-- release stored, which goes once a file of the same source says it.
CREATE TABLE IF NOT EXISTS called_agent_by (
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    source      TEXT NOT NULL,
    stream      TEXT NOT NULL,
    undeclared  BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (identity_id, source, stream)
);

-- Whose word the owner, runtime, parent, attestation and created of an identity
-- are. A row counts while value is what the column of that name holds: release 1.4.3
-- and earlier write the column and not this table, and nobody then knows whose word
-- it is.
CREATE TABLE IF NOT EXISTS field_sources (
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    field       TEXT NOT NULL,
    source      TEXT NOT NULL,
    value       TEXT NOT NULL,
    PRIMARY KEY (identity_id, field)
);

-- MCP inventory (OWASP MCP Top 10, Shadow MCP Servers): a server observed in
-- use but absent from the sanctioned registry. Without this column the
-- Postgres backend returned every MCP server with Shadow false, so shadow_mcp
-- and agent_shadow_tool found nothing over --db no matter what was ingested,
-- and "no shadow servers" was indistinguishable from "the flag was never
-- stored".
ALTER TABLE identities ADD COLUMN IF NOT EXISTS shadow BOOLEAN NOT NULL DEFAULT FALSE;

-- Passport-declared LLM providers/models (agent-passport SPEC §4.5), the
-- declared side of the AI inventory that undeclared_llm compares against
-- observed egress. A repeated field, so it gets an ordered join table rather
-- than a column, exactly like the delegation chain below: declaration order
-- is the Passport's own and is worth preserving. Replaced in place on
-- re-ingest (delete then insert), so re-running a load is idempotent.
CREATE TABLE IF NOT EXISTS declared_models (
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    position    INT  NOT NULL,
    provider    TEXT NOT NULL DEFAULT '',
    model       TEXT NOT NULL DEFAULT '',
    endpoint    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (identity_id, position)
);

-- Phase 5.1: OnBehalfOf became a full delegation chain (agent-passport SPEC §5:
-- ordered root-first, last = immediate principal) instead of one hop, so the
-- single self-referencing on_behalf_of column is replaced by an ordered join
-- table. Principals are opaque strings (agent://, user://, or legacy plain
-- IDs) that may not (yet) have their own identities row, so this table
-- intentionally has no FK on principal — only on the owning identity.
--
-- Every distinct chain a source gave, numbered within the source. stream is the
-- bus file it came from, empty for an inventory: a load replaces the chains of
-- the files it read and no others. undeclared marks a file nothing declares.
-- source and
-- stream are both empty for a chain nobody recorded an owner for, which is kept
-- beside the others and which no load replaces.
CREATE TABLE IF NOT EXISTS on_behalf_of (
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    source      TEXT NOT NULL DEFAULT '',
    chain       INT  NOT NULL DEFAULT 0,
    position    INT  NOT NULL,
    principal   TEXT NOT NULL,
    stream      TEXT NOT NULL DEFAULT '',
    undeclared  BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (identity_id, source, chain, position)
);

-- Earlier releases had no source, and then a source outside the key: one chain
-- per identity, the last source to name one replacing the others. Release 1.4.3
-- and earlier still start on the wider key and load into it, since they never
-- insert ON CONFLICT here and every new column has a default. The columns are
-- added without rewriting the table; the key is built anew, and the table is
-- locked while it is.
ALTER TABLE on_behalf_of ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '';
ALTER TABLE on_behalf_of ADD COLUMN IF NOT EXISTS chain INT NOT NULL DEFAULT 0;
ALTER TABLE on_behalf_of ADD COLUMN IF NOT EXISTS stream TEXT NOT NULL DEFAULT '';
ALTER TABLE on_behalf_of ADD COLUMN IF NOT EXISTS undeclared BOOLEAN NOT NULL DEFAULT FALSE;
DO $$
DECLARE
    narrow TEXT;
BEGIN
    SELECT conname INTO narrow FROM pg_constraint
    WHERE conrelid = 'on_behalf_of'::regclass AND contype = 'p' AND array_length(conkey, 1) = 2;
    IF narrow IS NOT NULL THEN
        EXECUTE format('ALTER TABLE on_behalf_of DROP CONSTRAINT %I', narrow);
        ALTER TABLE on_behalf_of ADD PRIMARY KEY (identity_id, source, chain, position);
    END IF;
END $$;

-- Backfill: a legacy single-hop on_behalf_of value is exactly a chain of
-- length one, i.e. position 0. Guarded on the old column still existing so
-- re-running this script is a no-op (matching the additive IF NOT EXISTS
-- style used above), and ON CONFLICT DO NOTHING so a partially-migrated
-- database is never overwritten. Only after the backfill is the old column
-- dropped — the migration never discards data.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'identities'
          AND column_name = 'on_behalf_of'
    ) THEN
        INSERT INTO on_behalf_of (identity_id, position, principal)
        SELECT id, 0, on_behalf_of FROM identities
        WHERE on_behalf_of IS NOT NULL AND on_behalf_of <> ''
        ON CONFLICT (identity_id, source, chain, position) DO NOTHING;
    END IF;
END $$;

ALTER TABLE identities DROP COLUMN IF EXISTS on_behalf_of;

-- One row per file that gave the identity a chain whose order was not kept: too
-- long, or one too many. Its principals are in on_behalf_of, each as a chain of
-- one, and a finding over the identity says that the depth is a lower bound. A
-- table of its own, because the mark has no principal, and because a release before 1.5.0 then leaves the mark alone.
CREATE TABLE IF NOT EXISTS on_behalf_of_cut (
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    source      TEXT NOT NULL,
    stream      TEXT NOT NULL,
    undeclared  BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (identity_id, source, stream)
);

CREATE TABLE IF NOT EXISTS events (
    id          BIGSERIAL PRIMARY KEY,
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    ts          TIMESTAMPTZ NOT NULL,
    type        TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    city        TEXT NOT NULL DEFAULT '',
    country     TEXT NOT NULL DEFAULT '',
    lat         DOUBLE PRECISION NOT NULL DEFAULT 0,
    lon         DOUBLE PRECISION NOT NULL DEFAULT 0,
    device      TEXT NOT NULL DEFAULT '',
    resource    TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT ''
);

-- Ensure existing event tables have the resource column for shadow_ai
ALTER TABLE events ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';

-- Producer-assigned event severity (agent-passport SPEC §6.1), used by the
-- tokenfuse source; empty for sources without the concept.
ALTER TABLE events ADD COLUMN IF NOT EXISTS severity TEXT NOT NULL DEFAULT '';

-- The producer that emitted the event, from the bus envelope's own source
-- field. Without this column every event came back with an empty source, so
-- unrouted_egress, claimed_agent_unattested and the AI inventory's bus rows
-- found nothing over --db. Rows written before the column existed keep an empty
-- source, which reads as unknown; nothing here guesses one for them. The
-- column is NOT part of events_natural_key below: loading the same file again
-- fills it in on the row that is already there.
ALTER TABLE events ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '';

-- The producer named in source had checked a credential of the identity
-- (model.Event.Proven). Not part of the natural key either. A row from before the
-- column says no, and loading the same file again puts it right.
ALTER TABLE events ADD COLUMN IF NOT EXISTS proven BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS events_identity_ts ON events (identity_id, ts);

-- Re-running `idryx load --source okta okta.json` twice (or naming the same
-- file in --load more than once) re-parses and re-inserts every event.
-- Without a natural-key constraint, Ingest's plain INSERT doubled every
-- event, inflating threshold detectors like mfa_fatigue (3 genuine
-- challenges became 6 and crossed the fire threshold). Remove any
-- duplicates a prior double-ingest left behind, keeping the lowest
-- surrogate id, so this migration is safe to apply to an already-affected
-- database before the unique index is created below.
DELETE FROM events a USING events b
WHERE a.id > b.id
  AND a.identity_id = b.identity_id
  AND a.ts = b.ts
  AND a.type = b.type
  AND a.outcome = b.outcome
  AND a.ip = b.ip
  AND a.city = b.city
  AND a.country = b.country
  AND a.lat = b.lat
  AND a.lon = b.lon
  AND a.device = b.device
  AND a.resource = b.resource
  AND a.severity = b.severity;

-- Natural key for an event: the same identity, timestamp, type, and every
-- other recorded detail. Ingest upserts against this with ON CONFLICT DO
-- NOTHING, mirroring the idempotent-upsert treatment identities/permissions
-- already get, so replaying a source file cannot double-count events.
CREATE UNIQUE INDEX IF NOT EXISTS events_natural_key ON events
    (identity_id, ts, type, outcome, ip, city, country, lat, lon, device, resource, severity);

-- Further producers that reported an event events.source already names one for:
-- the same type for the same identity at the same instant, from two sources. The
-- in-memory graph holds those as two events, and Snapshot returns one event per
-- producer. They are not rows of events because the natural key would refuse
-- them, and widening that key is not safe to roll back: an older release deletes,
-- at start, every event equal to another on the columns it knows.
CREATE TABLE IF NOT EXISTS event_sources (
    event_id BIGINT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    source   TEXT   NOT NULL,
    PRIMARY KEY (event_id, source)
);
ALTER TABLE event_sources ADD COLUMN IF NOT EXISTS proven BOOLEAN NOT NULL DEFAULT FALSE;

-- When each source was last loaded by "idryx load". A graph with no event from a
-- source looks the same whether the source was read and had nothing to say or
-- nobody ever loaded it; this is what tells the two apart. Empty after an
-- upgrade, because the loads before it were not recorded. malformed is how many
-- of the source's records that load refused: a source of which one record in a
-- hundred was readable was read, and says little.
CREATE TABLE IF NOT EXISTS source_loads (
    source      TEXT PRIMARY KEY,
    last_loaded TIMESTAMPTZ NOT NULL,
    malformed   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS permissions (
    id          BIGSERIAL PRIMARY KEY,
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    admin       BOOLEAN NOT NULL DEFAULT FALSE,
    used        BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (identity_id, name)
);

-- Real connector-reported ARN (e.g. an AWS attached managed policy's
-- PolicyArn), when the source provides one. Empty for grants without an ARN
-- concept (inline policies, GCP/Azure/agent permissions). Remediation must
-- use this instead of reconstructing an ARN from the name.
ALTER TABLE permissions ADD COLUMN IF NOT EXISTS arn TEXT NOT NULL DEFAULT '';

-- The cloud actions a grant actually allows, read out of an AWS policy
-- document or derived from a GCP/Azure role definition. Repeated per
-- permission, so an ordered child table rather than a column, matching
-- on_behalf_of and declared_models. The privilege_escalation detector keys on
-- these, so a Postgres-backed graph that dropped them would silence it again
-- exactly the way the missing shadow column silenced shadow_mcp. Cascades
-- from permissions, which IngestIdentities already deletes and rewrites per
-- identity, so a re-ingest replaces the action list rather than growing it.
CREATE TABLE IF NOT EXISTS permission_actions (
    identity_id     TEXT NOT NULL,
    permission_name TEXT NOT NULL,
    position        INT  NOT NULL,
    action          TEXT NOT NULL,
    PRIMARY KEY (identity_id, permission_name, position),
    FOREIGN KEY (identity_id, permission_name) REFERENCES permissions (identity_id, name) ON DELETE CASCADE
);

-- Generated remediation recommendations (right-size / rotation), so the dashboard
-- and API can serve them from the persisted graph rather than recomputing.
CREATE TABLE IF NOT EXISTS remediations (
    id          BIGSERIAL PRIMARY KEY,
    identity_id TEXT NOT NULL,
    kind        TEXT NOT NULL,
    explanation TEXT NOT NULL DEFAULT '',
    code        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (identity_id, kind)
);

CREATE INDEX IF NOT EXISTS remediations_identity ON remediations (identity_id);

-- What each file of each source gave at its latest load, which `idryx risk --db`
-- reads to say which planes of evidence are read and whom each inventory saw. A
-- row is written before the data of its load, as a file that gave no record, and
-- replaced once that data is committed. name is the last element of file, and
-- newest the time of the newest record of a journal. A
-- load by a release before 1.6.0 records nothing here, so its sources count as
-- not loaded until they are loaded again.
CREATE TABLE IF NOT EXISTS coverage_loads (
    source      TEXT NOT NULL,
    file        TEXT NOT NULL,
    name        TEXT NOT NULL,
    last_loaded TIMESTAMPTZ NOT NULL,
    records     INT  NOT NULL,
    refused     INT  NOT NULL,
    newest      TIMESTAMPTZ,
    PRIMARY KEY (source, file)
);

CREATE TABLE IF NOT EXISTS coverage_identities (
    source      TEXT NOT NULL,
    file        TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    PRIMARY KEY (source, file, identity_id),
    FOREIGN KEY (source, file) REFERENCES coverage_loads (source, file) ON DELETE CASCADE
);

-- The agent skills the latest load of skill-scan reports named for an agent
-- (model.Skill): what the report said, and no text of a skill. A load replaces the
-- rows of the agents it names, unless its scan is older than theirs. max_finding is a number of model.Severity, 0 for none.
-- complete and run_complete default to false, which is the word for "not known". A
-- release before 1.6.0 neither reads nor writes this table.
CREATE TABLE IF NOT EXISTS agent_skills (
    identity_id  TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    position     INT  NOT NULL,
    skill_id     TEXT NOT NULL,
    digest       TEXT NOT NULL DEFAULT '' CHECK (digest = '' OR digest ~ '^[0-9a-f]{64}$'),
    state        TEXT NOT NULL,
    max_finding  INT  NOT NULL DEFAULT 0 CHECK (max_finding BETWEEN 0 AND 5),
    uncovered    INT  NOT NULL DEFAULT 0 CHECK (uncovered >= 0),
    changed      INT  NOT NULL DEFAULT 0 CHECK (changed >= 0),
    complete     BOOLEAN NOT NULL DEFAULT FALSE,
    run_complete BOOLEAN NOT NULL DEFAULT FALSE,
    scanned_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (identity_id, position)
);
