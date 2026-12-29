#!/usr/bin/env bash
# Invariant 21's mutants: each one puts back a way for the Postgres graph to
# answer differently from the in-memory one, and each must be caught by the test
# named beside it, failing on its assertions. A build failure or a panic does not
# count. The named tests run first against the unchanged tree and must pass there,
# so a red result means the mutant and not the tree.
#
#   DATABASE_URL=postgres://... scripts/postgres-parity-mutants.sh          every mutant
#   DATABASE_URL=postgres://... scripts/postgres-parity-mutants.sh M3 M7    the ones named
#
# A mutant replaces one exact piece of source text that must occur exactly once,
# so a refactor that moves it makes this script fail instead of measuring
# nothing. Every file is restored from memory after each mutant.
#
# Without DATABASE_URL the tests skip, and a skip reads as a pass, so this
# refuses to start without one and counts a skipped test as a failure to measure.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -z "${DATABASE_URL:-}" ]; then
	echo "FAIL: DATABASE_URL is not set, so every test here would skip and nothing would be measured" >&2
	exit 1
fi

python3 - "$@" <<'PY'
import re, subprocess, sys

PG = "internal/graph/pgstore.go"
SQL = "internal/graph/schema.sql"
LOADS = "internal/graph/sourceloads.go"
STORE = "internal/graph/store.go"
MAIN = "cmd/idryx/main.go"
BUS = "internal/ingest/tokenfuse/tokenfuse.go"
REPORT = "internal/ingest/report.go"
GRAPH, CLI = "./internal/graph", "./cmd/idryx"

KEEPS = "TestPgSnapshotKeepsEverythingADetectorReads"
ONE = "TestPgKeepsEventsThatDifferInOneField"
UPGRADE = "TestPgUpgradeFrom142KeepsRowsAndInventsNoSource"
ATONCE = "TestPgManyInstancesMigrateAtOnce"
LATEST = "TestPgSourceLoadsKeepsTheLatestLoadOfEach"
SAME = "TestEveryDetectorAnswersTheSameOverPostgres"
RECORDS = "TestLoadRecordsWhichSourcesItRead"

M = [
 # id, what the mutant does, file, text, replacement, package, killing test
 ("M1", "Snapshot reads an empty source for every event", PG,
  "resource, severity, source\n\t\t FROM events", "resource, severity, ''\n\t\t FROM events", GRAPH, KEEPS),
 ("M2", "the same, seen by the detectors", PG,
  "resource, severity, source\n\t\t FROM events", "resource, severity, ''\n\t\t FROM events", CLI, SAME),
 ("M3", "the source is not written", PG,
  "e.Severity, e.Source}\n", "e.Severity, \"\"}\n", GRAPH, KEEPS),
 ("M4", "loading a file again does not name an unknown producer", PG,
  "DO UPDATE SET source = EXCLUDED.source WHERE events.source = '' AND EXCLUDED.source <> ''", "DO NOTHING", GRAPH, UPGRADE),
 ("M5", "a later producer overwrites the one recorded", PG,
  "WHERE events.source = '' AND EXCLUDED.source <> ''", "WHERE EXCLUDED.source <> ''", GRAPH, ONE),
 ("M6", "an event with no producer erases a known one", PG,
  "WHERE events.source = '' AND EXCLUDED.source <> ''", "WHERE EXCLUDED.source = ''", GRAPH, UPGRADE),
 ("M7", "a second producer's copy is dropped", PG,
  "if stored > 0 || e.Source == \"\" {", "if stored >= 0 || e.Source == \"\" {", CLI, SAME),
 ("M8", "a second producer's copy is stored and never returned", PG,
  "range alsoFrom[rowID] {", "range alsoFrom[-rowID] {", GRAPH, ONE),
 ("M9", "a replay counts the first producer twice", PG,
  " AND source <> $13::text", " AND $13::text <> ''", GRAPH, "TestPgReplayStoresNothingTwice"),
 ("M10", "an upgrade guesses a producer from the identity", SQL,
  "CREATE INDEX IF NOT EXISTS events_identity_ts",
  "UPDATE events e SET source = i.source FROM identities i WHERE i.id = e.identity_id AND e.source = '';\nCREATE INDEX IF NOT EXISTS events_identity_ts",
  GRAPH, UPGRADE),
 ("M11", "a new database gets another natural key than an upgraded one", SQL,
  "lat, lon, device, resource, severity);", "lat, lon, device, resource, severity, source);", GRAPH, KEEPS),
 ("M12", "instances migrate without waiting for each other", PG,
  "`SELECT pg_advisory_xact_lock($1)`", "`SELECT $1::bigint`", GRAPH, ATONCE),
 ("M13", "the in-memory store keeps the offset", STORE,
  "e.Time.Truncate(time.Microsecond).UTC()", "e.Time.Truncate(time.Microsecond)", GRAPH, "TestAddEventTakesOneInstantInTwoOffsetsAsOne"),
 ("M14", "the in-memory store keeps nanoseconds", STORE,
  "e.Time.Truncate(time.Microsecond).UTC()", "e.Time.Truncate(time.Nanosecond).UTC()", GRAPH, "TestPgAndMemoryAgreeOnWhichInstantsAreOne"),
 ("M15", "a field of the event leaves the write", PG,
  "e.IP, e.City, e.Country, e.Lat, e.Lon, e.Device", "e.IP, e.City, e.Country, e.Lon, e.Lat, e.Device", GRAPH, KEEPS),
 ("M16", "a repeated load keeps the first time", LOADS,
  "DO UPDATE SET last_loaded = GREATEST(source_loads.last_loaded, EXCLUDED.last_loaded)", "DO NOTHING", GRAPH, LATEST),
 ("M17", "a recorded load moves back with the clock", LOADS,
  "GREATEST(source_loads.last_loaded, EXCLUDED.last_loaded)", "EXCLUDED.last_loaded", GRAPH, LATEST),
 ("M18", "an unnamed source is recorded", LOADS,
  "if source == \"\" {", "if false {", GRAPH, LATEST),
 ("M19", "a bus load is recorded under the name it was asked for", MAIN,
  "if rep.Lines == 0 {\n\t\treturn []string{named}", "if rep.Lines >= 0 {\n\t\treturn []string{named}", CLI, RECORDS),
 ("M20", "an empty journal is not recorded", MAIN,
  "if rep.Lines == 0 {\n\t\treturn []string{named}", "if rep.Lines < 0 {\n\t\treturn []string{named}", CLI, RECORDS),
 ("M21", "a log nothing was read from is recorded", MAIN,
  "if read == 0 && !ingest.ListsNoRecords(source, data) {", "if read < 0 && !ingest.ListsNoRecords(source, data) {", CLI, RECORDS),
 ("M22", "passports are not recorded", MAIN,
  "if err := store.RecordLoad(context.Background(), passportSource); err != nil {", "if err := store.RecordLoad(context.Background()); err != nil {", CLI, RECORDS),
 ("M23", "a scan that stopped on an error is not reported", BUS,
  "if sc.Err() != nil {", "if false && sc.Err() != nil {", CLI, RECORDS),
 ("M24", "a file cut short is lost when several files are merged", BUS,
  "r.Incomplete = append(r.Incomplete, o.Incomplete...)", "r.Incomplete = append(r.Incomplete, o.Incomplete[:0]...)", "./internal/ingest/tokenfuse", "TestAFileCutShortIsNamed"),
 ("M25", "a load with a file cut short is recorded", MAIN,
  "if len(rep.Incomplete) > 0 {\n\t\treturn nil", "if len(rep.Incomplete) < 0 {\n\t\treturn nil", CLI, RECORDS),
 ("M26", "a document of another kind counts as an empty one", REPORT,
  "if !named {\n\t\t\tcontinue", "if !named {\n\t\t\treturn true", CLI, RECORDS),
 ("M27", "a list nothing could be read from counts as empty", REPORT,
  "list == nil || len(list) > 0", "list == nil", CLI, RECORDS),
]

wanted = set(sys.argv[1:])
unknown = wanted - {m[0] for m in M}
if unknown:
    sys.exit(f"FAIL: no such mutant: {', '.join(sorted(unknown))}")
todo = [m for m in M if not wanted or m[0] in wanted]

def test(pkg, name):
    r = subprocess.run(["go", "test", "-count=1", "-vet=off", "-timeout=120s", "-tags", "integration", "-v",
                        "-run", f"^{name}$", pkg], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

for pkg, name in sorted({(m[5], m[6]) for m in todo}):
    rc, out = test(pkg, name)
    if rc != 0 or f"--- PASS: {name} " not in out:
        print(out[-3000:])
        sys.exit(f"FAIL: {name} does not pass on the unchanged tree, so no mutant can be judged by it")

bad = 0
for mid, what, path, old, new, pkg, name in todo:
    src = open(path).read()
    if src.count(old) != 1:
        print(f"STALE     {mid}  {what}: its text occurs {src.count(old)} times in {path}")
        bad += 1
        continue
    try:
        open(path, "w").write(src.replace(old, new))
        rc, out = test(pkg, name)
    finally:
        open(path, "w").write(src)
    if rc == 0:
        verdict = "SURVIVED"
    elif "panic:" in out or f"--- FAIL: {name} " not in out or not re.search(r"_test\.go:\d+: ", out):
        verdict = "NO VERDICT"
        print(out[-1500:])
    else:
        verdict = "killed"
    bad += verdict != "killed"
    print(f"{verdict:<9} {mid}  {what}  ({name})", flush=True)

print(f"{len(todo) - bad} of {len(todo)} mutants killed")
sys.exit(1 if bad else 0)
PY
