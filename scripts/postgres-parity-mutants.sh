#!/usr/bin/env bash
# The mutants of invariants 21 and 22: each one puts back a way for the Postgres
# graph to answer differently from the in-memory one, or for one source's
# delegation chain to hide another's, and each must be caught by the test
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
STREAM = "internal/ingest/stream/stream.go"
WALK = "internal/graph/delegation.go"
AGENCY = "internal/detect/detectors/excessive_agency.go"
MODEL = "internal/model/identity.go"
GRAPH, CLI = "./internal/graph", "./cmd/idryx"
DETECT, TOKENFUSE = "./internal/detect/detectors", "./internal/ingest/tokenfuse"

KEEPS = "TestPgSnapshotKeepsEverythingADetectorReads"
ONE = "TestPgKeepsEventsThatDifferInOneField"
UPGRADE = "TestPgUpgradeFrom142KeepsRowsAndInventsNoSource"
WAITS = "TestPgAnInstanceWaitsForAnothersMigration"
MOMENT = "TestPgSnapshotIsOneMoment"
TURN = "TestPgSourcesLoadedInTurnMergeAsInMemory"
TWICE = "TestPgOneLoadMergesTheIdentityItNamesTwice"
TAKEBACK = "TestPgAReloadTakesBackOnlyWhatItsSourceSaid"
LATEST = "TestPgSourceLoadsKeepsTheLatestLoadOfEach"
SAME = "TestEveryDetectorAnswersTheSameOverPostgres"
RECORDS = "TestLoadRecordsWhichSourcesItRead"
CLAIM = "TestPgARecordCannotClaimTheRightToEraseAList"
FORGED = "TestABusFileCannotSpeakForAnInventory"
AGAIN = "TestLoadingASourceAgainTakesBackWhatItNoLongerSays"
OWN = "TestEachSourceKeepsItsOwnChain"
UNOWNED = "TestPgAChainWithNoRecordedSourceIsKeptAndCounted"
NEVER = "TestAnotherSourceNeverTakesFromAWalk"
DEPTH = "TestDepthIsOfOneChain"
HOPS = "TestDelegationSourcesNamesEveryHopOfTheWay"
ADMIN = "TestAnAdminOneSourceNamesIsFoundWhateverAnotherSays"
PRODUCERS = "TestEveryProducersChainIsRead"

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
  "`SELECT pg_advisory_xact_lock($1)`", "`SELECT $1::bigint`", GRAPH, WAITS),
 ("M13", "the in-memory store keeps the offset", STORE,
  "e.Time.Truncate(time.Microsecond).UTC()", "e.Time.Truncate(time.Microsecond)", GRAPH, "TestAddEventTakesOneInstantInTwoOffsetsAsOne"),
 ("M14", "the in-memory store keeps nanoseconds", STORE,
  "e.Time.Truncate(time.Microsecond).UTC()", "e.Time.Truncate(time.Nanosecond).UTC()", GRAPH, "TestPgAndMemoryAgreeOnWhichInstantsAreOne"),
 ("M15", "a field of the event leaves the write", PG,
  "e.IP, e.City, e.Country, e.Lat, e.Lon, e.Device", "e.IP, e.City, e.Country, e.Lon, e.Lat, e.Device", GRAPH, KEEPS),
 ("M16", "a repeated load keeps the first time", LOADS,
  "last_loaded = GREATEST(source_loads.last_loaded, EXCLUDED.last_loaded)", "last_loaded = source_loads.last_loaded", GRAPH, LATEST),
 ("M17", "a recorded load moves back with the clock", LOADS,
  "GREATEST(source_loads.last_loaded, EXCLUDED.last_loaded)", "EXCLUDED.last_loaded", GRAPH, LATEST),
 ("M18", "an unnamed source is recorded", LOADS,
  "if source == \"\" {", "if false {", GRAPH, LATEST),
 ("M19", "a bus load is recorded under the name it was asked for", MAIN,
  "if nameless {", "if nameless || !nameless {", CLI, RECORDS),
 ("M20", "an empty journal is not recorded", MAIN,
  "\t\t\tout[f.Producer] += 0\n", "", CLI, RECORDS),
 ("M21", "a log nothing was read from is recorded", MAIN,
  "if read == 0 && !ingest.ListsNoRecords(source, data) {", "if read < 0 && !ingest.ListsNoRecords(source, data) {", CLI, RECORDS),
 ("M22", "passports are not recorded", MAIN,
  "map[string]int{passportSource: rep.Malformed}", "map[string]int{}", CLI, RECORDS),
 ("M23", "a scan that stopped on an error is not reported", BUS,
  "if sc.Err() != nil {", "if false && sc.Err() != nil {", CLI, RECORDS),
 ("M24", "a file cut short is lost when several files are merged", BUS,
  "r.Incomplete = append(r.Incomplete, o.Incomplete...)", "r.Incomplete = append(r.Incomplete, o.Incomplete[:0]...)", "./internal/ingest/tokenfuse", "TestAFileCutShortIsNamed"),
 ("M25", "a load with a file cut short is recorded", MAIN,
  "if len(rep.Incomplete) > 0 {\n\t\treturn out", "if len(rep.Incomplete) < 0 {\n\t\treturn out", CLI, RECORDS),
 ("M26", "a document of another kind counts as an empty one", REPORT,
  "found := false", "found := true", CLI, RECORDS),
 ("M27", "a list nothing could be read from counts as empty", REPORT,
  "list == nil || len(list) > 0", "list == nil", CLI, RECORDS),

 # Whose silence an empty journal is.
 ("M28", "an empty journal is recorded under the name it was asked for", MAIN,
  "out[f.Producer] += 0", "out[named] += 0", CLI, RECORDS),
 ("M29", "an empty journal vouches for the source asked for as well", MAIN,
  "if f.Lines > 0 || f.Declared {", "if f.Lines > 0 {", CLI, RECORDS),
 ("M30", "which files had nothing in them is lost when several are merged", BUS,
  "r.Files = append(r.Files, o.Files...)", "r.Files = append(r.Files, o.Files[:0]...)", CLI, RECORDS),
 ("M31", "an empty journal of a second gateway is nobody's", STREAM,
  "if len(set) == 1 {", "if len(set) < 1 {", CLI, RECORDS),

 # How much of a source was refused.
 ("M32", "the number of refused records is not stored", LOADS,
  "source, malformed[source])", "source, 0)", GRAPH, LATEST),
 ("M33", "an earlier load's refusals stay after a clean one", LOADS,
  "SET malformed = EXCLUDED.malformed", "SET malformed = GREATEST(source_loads.malformed, EXCLUDED.malformed)", GRAPH, LATEST),
 ("M34", "a bus source is recorded without its refused lines", MAIN,
  "out[source] += f.Refused", "out[source] += 0", CLI, RECORDS),
 ("M35", "a line that claims another producer is not counted as refused", BUS,
  "Refused: rep.Malformed + rep.ForeignSource}", "Refused: rep.Malformed}", CLI, RECORDS),
 ("M36", "a producer's journal nobody could read is not counted against it", MAIN,
  "read && len(f.Sources) == 0", "read && len(f.Sources) < 0", CLI, RECORDS),
 ("M37", "a log or an inventory is recorded without its refused records", MAIN,
  "map[string]int{source: rep.Malformed}", "map[string]int{source: 0}", CLI, RECORDS),
 ("M38", "passports are recorded without the refused ones", MAIN,
  "map[string]int{passportSource: rep.Malformed}", "map[string]int{passportSource: 0}", CLI, RECORDS),

 # A load is recorded after its data is committed, at each of the four places.
 ("M39", "a bus load is recorded before its events are stored", MAIN,
  "\t\tif err := store.Ingest(context.Background(), events, privSet); err != nil {",
  "\t\tif err := store.RecordLoad(context.Background(), busSourcesRead(*source, rep)); err != nil {\n\t\t\treturn err\n\t\t}\n"
  "\t\tif err := store.Ingest(context.Background(), events, privSet); err != nil {", CLI, RECORDS),
 ("M40", "an inventory is recorded before it is stored", MAIN,
  "\t\tif err := store.IngestIdentities(context.Background(), ids, graph.Lists{Grants: true, Chain: *source == \"agents\"}); err != nil {\n\t\t\treturn err\n\t\t}\n"
  "\t\tif err := recordFileLoad(store, *source, len(ids), rep, data); err != nil {",
  "\t\tif err := recordFileLoad(store, *source, len(ids), rep, data); err != nil {\n\t\t\treturn err\n\t\t}\n"
  "\t\tif err := store.IngestIdentities(context.Background(), ids, graph.Lists{Grants: true, Chain: *source == \"agents\"}); err != nil {", CLI, RECORDS),
 ("M41", "a log is recorded before its events are stored", MAIN,
  "\tif err := store.Ingest(context.Background(), events, privilegedSet(*privileged)); err != nil {\n\t\treturn err\n\t}\n"
  "\tif err := recordFileLoad(store, *source, len(events), rep, data); err != nil {",
  "\tif err := recordFileLoad(store, *source, len(events), rep, data); err != nil {\n\t\treturn err\n\t}\n"
  "\tif err := store.Ingest(context.Background(), events, privilegedSet(*privileged)); err != nil {", CLI, RECORDS),
 ("M42", "passports are recorded before they are stored", MAIN,
  "\t\treturn fmt.Errorf(\"load passports: %w\", err)\n\t}\n\tif err := store.IngestIdentities(",
  "\t\treturn fmt.Errorf(\"load passports: %w\", err)\n\t}\n"
  "\tif err := store.RecordLoad(context.Background(), map[string]int{passportSource: 0}); err != nil {\n\t\treturn err\n\t}\n"
  "\tif err := store.IngestIdentities(", CLI, RECORDS),

 # Sources of one identity, loaded one after another.
 ("M43", "a bus load erases the grants the inventory listed", PG,
  "if len(id.Permissions) > 0 || lists.Grants {", "if id.ID != \"\" {", CLI, SAME),
 ("M44", "a removed grant stays", PG,
  "if len(id.Permissions) > 0 || lists.Grants {", "if len(id.Permissions) > 0 {", GRAPH, TAKEBACK),
 ("M45", "a source that names a chain erases the one another named", PG,
  "WHERE identity_id = $1 AND source = $2\"", "WHERE identity_id = $1 AND (source = $2 OR source <> '')\"", GRAPH, TURN),
 ("M46", "an inventory takes back a chain nobody is recorded for", PG,
  "WHERE identity_id = $1 AND source = $2\"", "WHERE identity_id = $1 AND source IN ($2, '')\"", GRAPH, UNOWNED),
 ("M47", "a load erases the models the passport declared", PG,
  "if len(id.DeclaredModels) > 0 || lists.Models {", "if id.ID != \"\" {", CLI, SAME),
 ("M48", "one load keeps only its last word on an identity", PG,
  "identities := batch.Identities()\n",
  "identities := batch.Identities()[:0]\n\tfor i := range reported {\n\t\tidentities = append(identities, &reported[i])\n\t}\n", GRAPH, TWICE),
 ("M49", "grants come back in another order", PG,
  "FROM permissions ORDER BY id", "FROM permissions ORDER BY name", GRAPH, TURN),
 ("M50", "a snapshot is read statement by statement", PG,
  "&sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}", "nil", GRAPH, MOMENT),

 ("M51", "a load with a file cut short exits as if it were whole", MAIN,
  "if n := len(rep.Incomplete); n > 0 {", "if n := len(rep.Incomplete); n < 0 {", CLI, RECORDS),
 ("M52", "an empty passport directory is not recorded", MAIN,
  "if len(ids) > 0 || rep.Files == 0 {", "if len(ids) > 0 {", CLI, RECORDS),
 ("M53", "passports nobody could read are recorded", MAIN,
  "if len(ids) > 0 || rep.Files == 0 {", "if len(ids) >= 0 {", CLI, RECORDS),
 ("M54", "an empty document whose key is spelled another way is not one", REPORT,
  "strings.EqualFold(name, key)", "strings.Compare(name, key) == 0", "./internal/ingest", "TestAnEmptyDocumentIsToldFromADocumentOfAnotherKind"),

 # The right to take a list back comes from the loader, never from the record.
 ("M55", "a bus load may take lists back", MAIN,
  "graph.Lists{})", "graph.Lists{Grants: true, Chain: true, Models: true})", CLI, SAME),
 ("M56", "a record that calls itself an inventory erases the grants", PG,
  "|| lists.Grants {", "|| lists.Grants || id.Source == \"aws_iam\" {", GRAPH, CLAIM),
 ("M57", "a record that calls itself the agent inventory erases the chain", PG,
  "if lists.Chain {", "if lists.Chain || id.Source == \"agents\" {", GRAPH, CLAIM),
 ("M58", "a record that calls itself a passport erases the models", PG,
  "|| lists.Models {", "|| lists.Models || id.Source == \"passport\" {", GRAPH, CLAIM),
 ("M59", "an inventory loaded again keeps a removed grant", MAIN,
  "graph.Lists{Grants: true, Chain: *source == \"agents\"}", "graph.Lists{Chain: *source == \"agents\"}", CLI, AGAIN),
 ("M60", "an inventory loaded again keeps a removed principal", MAIN,
  "graph.Lists{Grants: true, Chain: *source == \"agents\"}", "graph.Lists{Grants: true}", CLI, AGAIN),
 ("M61", "a passport loaded again keeps a removed model", MAIN,
  "graph.Lists{Models: true}", "graph.Lists{}", CLI, AGAIN),

 # No bus file speaks for what is not on the bus.
 ("M62", "an undeclared bus file named after an inventory speaks for it", STREAM,
  "if OffBus(source) {", "if OffBus(source) && source != stem {", CLI, FORGED),
 ("M63", "an operator may declare an inventory's name for a bus file", STREAM,
  "if OffBus(s) {", "if false {", CLI, "TestADeclarationOfASourceThatIsNotOnTheBusRefusesTheLoad"),
 ("M64", "a connector's name is left open to the bus", STREAM,
  "\"agents\": true, \"mcp\": true,", "\"agents\": true,", CLI, "TestEverySourceOfTheCommandLineIsOnTheBusOrOffIt"),
 ("M65", "the name spelled in another case is let through", STREAM,
  "offBus[strings.ToLower(source)]", "offBus[source]", "./internal/ingest/stream", "TestNoStreamMayCarryASourceThatIsNotOnTheBus"),

 # A delegation chain per source, in both stores.
 ("M66", "an inventory that names nobody keeps the principal it named", PG,
  "if lists.Chain {", "if false && lists.Chain {", GRAPH, TAKEBACK),
 ("M67", "in memory a source replaces another's chain", WALK,
  "if i < len(id.OnBehalfOf) && id.OnBehalfOf[i].Source == source {", "if i < len(id.OnBehalfOf) {", GRAPH, OWN),
 ("M68", "chains stand in the order they were loaded", WALK,
  "return id.OnBehalfOf[i].Source >= source", "return id.OnBehalfOf[i].Source == source", GRAPH, OWN),
 ("M69", "the chains of two sources come back as one of nobody's", PG,
  "SELECT identity_id, source, principal FROM", "SELECT identity_id, '', principal FROM", GRAPH, KEEPS),
 ("M70", "a chain comes back in another order", PG,
  "ORDER BY identity_id, source, position", "ORDER BY identity_id, source, position DESC", GRAPH, KEEPS),
 ("M71", "an upgrade leaves room for one chain only", SQL,
  "array_length(conkey, 1) = 2", "array_length(conkey, 1) = 9", GRAPH, UNOWNED),
 ("M72", "chains with no recorded source are not counted", PG,
  "FROM on_behalf_of WHERE source = ''`", "FROM on_behalf_of WHERE source = '-'`", GRAPH, UNOWNED),
 ("M73", "a load says nothing of chains with no recorded source", MAIN,
  "\tif n > 0 {\n\t\tfmt.Fprintf(os.Stderr, \"idryx: %d identity(ies)", "\tif n < 0 {\n\t\tfmt.Fprintf(os.Stderr, \"idryx: %d identity(ies)", CLI, "TestLoadSaysWhichChainsNobodyOwns"),

 # The walk over all of them.
 ("M74", "past the first hop only one source is followed", WALK,
  "\t\t\tadd(node.OnBehalfOf)", "\t\t\tadd(node.OnBehalfOf[:min(1, len(node.OnBehalfOf))])", GRAPH, NEVER),
 ("M75", "only one source of the identity itself is followed", WALK,
  "reach(index, start, \"\", chainsOf(index, start))", "reach(index, start, \"\", chainsOf(index, start)[:min(1, len(chainsOf(index, start)))])", GRAPH, NEVER),
 ("M76", "the walk stops at the principals a chain names", WALK,
  "if node, ok := index[out[i]]; ok && out[i] != end {", "if node, ok := index[out[i]]; ok && out[i] != end && i < 0 {", GRAPH, NEVER),
 ("M77", "depth counts what two sources name as one chain", WALK,
  "reach(index, start, \"\", []model.Chain{c})", "reach(index, start, \"\", append([]model.Chain{c}, chainsOf(index, start)...))", GRAPH, DEPTH),
 ("M78", "depth is of any chain, wherever it leads", WALK,
  "(only == nil || slices.ContainsFunc(line, only))", "(only == nil || slices.ContainsFunc(line, only) || true)", GRAPH, DEPTH),
 ("M79", "a source further up the way is not named", WALK,
  "back = append(back, c.by)", "_ = c.by", GRAPH, HOPS),
 ("M80", "a source past the target is named", WALK,
  "if id == target {", "if id == target && id == start {", GRAPH, HOPS),
 ("M81", "a plain grant nearer by hides an admin one of the same name", WALK,
  "case p.Admin && !out[i].Admin:", "case false && p.Admin && !out[i].Admin:", GRAPH, "TestBlastRadiusDedupesByName"),

 # What reads it.
 ("M82", "a finding names the nearest admin only", AGENCY,
  "if i == maxAdminsNamed {", "if i == 1 {", DETECT, "TestEveryAdminReachedIsNamed"),
 ("M83", "a chain that leads to no admin raises the severity", AGENCY,
  "graph.DepthSources(index, id.ID, isAdmin)", "graph.DepthSources(index, id.ID, nil)", DETECT, ADMIN),
 ("M84", "the Agent-BOM calls the number of principals a depth", "internal/bom/bom.go",
  "graph.DelegationDepth(index, id.ID, nil)", "len(chain) - 1", "./internal/bom", "TestBuildTakesEverySourcesChain"),
 ("M85", "a principal from the bus is written into Terraform as it came", "internal/remediation/remediate.go",
  "delegates from %q (named by", "delegates from %s (named by", "./internal/remediation", "TestRotationNamesEachSourcesPrincipal"),
 ("M86", "the one list of principals loses its order", MODEL,
  "slices.Reverse(out)", "slices.Reverse(out[:0])", "./internal/server", "TestIdentitiesKeepOneListAndAddEachSources"),

 # The bus, where one agent is described by many events, producers and files.
 ("M87", "in one file the first producer's chain stands for all", BUS,
  "chainKey{env.AgentID, env.Source}", "chainKey{env.AgentID, \"\"}", TOKENFUSE, PRODUCERS),
 ("M88", "a producer whose first event names nobody has no chain", BUS,
  "len(env.OnBehalfOf) > 0 && !seenChains[by]", "!seenChains[by]", TOKENFUSE, PRODUCERS),
 ("M89", "in a glob a later file's chain is dropped", BUS,
  "if !slices.ContainsFunc(", "if false && !slices.ContainsFunc(", TOKENFUSE, PRODUCERS),
 ("M90", "keyryx's custody stream is refused", STREAM,
  "\"keyryx-custody\":   {\"keyryx\"},", "\"keyryx-custody\":   {},", TOKENFUSE, "TestKeyryxIsHeardFromBothItsStreams"),
 ("M91", "a source reached only through the target is named", WALK,
  "reach(index, start, target, chainsOf(index, start))", "reach(index, start, \"\"+target[:0], chainsOf(index, start))", GRAPH, HOPS),
 ("M92", "the source that raised the severity is not named", AGENCY,
  "if !slices.Contains(sources, s) {", "if false && !slices.Contains(sources, s) {", DETECT, "TestTheSourceThatRaisedTheSeverityIsNamed"),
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
