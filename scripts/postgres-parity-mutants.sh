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
NEVER = "TestAnotherChainNeverTakesFromAWalk"
DEPTH, ADEPTH = "TestDepthIsTheLongestLine", "TestAdminDepthIsOfALineWithAnAdmin"
HOPS = "TestSourcesToNamesEveryHopOfTheWay"
ADMIN = "TestAnAdminOneSourceNamesIsFoundWhateverAnotherSays"
PRODUCERS = "TestEveryChainOfEveryFileIsRead"
LOAD, PGLOAD = "TestAFileKeepsAllItsChainsAndReplacesOnlyItsOwn", "TestPgEveryChainOfEveryFileAsInMemory"
FLOOD, COST = "TestAFloodOfChainsIsCutAndSaysSo", "TestTheCostFollowsTheChains"
NAMED, FIRST = "TestASourceNameCannotPassForAnother", "TestTheInventorysAdminIsNamedFirst"
SILENT, STALE = "TestAFloodDoesNotSilenceTheFinding", "TestPgASourceWithNoLoadOnRecordIsListed"
FORM, SLACK = "TestASourceIsSaidInOneFormAndCannotPassForAnother", "internal/sink/slack.go"
SERVER, SERVED = "internal/server/server.go", "./internal/server"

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
  "Refused: rep.Malformed + rep.ForeignSource}",
  "Refused: rep.Malformed}", CLI, RECORDS),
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
  "DELETE FROM on_behalf_of WHERE identity_id = $1 AND source = $2 AND stream = $3",
  "DELETE FROM on_behalf_of WHERE identity_id = $1 AND (source = $2 OR stream = $3 OR TRUE)", GRAPH, TURN),
 ("M46", "an inventory takes back a chain nobody is recorded for", PG,
  "DELETE FROM on_behalf_of WHERE identity_id = $1 AND source = $2 AND stream = $3",
  "DELETE FROM on_behalf_of WHERE identity_id = $1 AND source IN ($2, '') AND stream = $3", GRAPH, UNOWNED),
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
  "store.IngestIdentities(context.Background(), ids, graph.Lists{})",
  "store.IngestIdentities(context.Background(), ids, graph.Lists{Grants: true, Chain: true, Models: true})", CLI, SAME),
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
 ("M67", "in memory a source replaces another's chains", MODEL,
  "return c.Source == o.Source && c.Stream == o.Stream",
  "return true || c.Source == o.Source && c.Stream == o.Stream", GRAPH, OWN),
 ("M68", "chains stand in the order they were loaded", MODEL,
  "return slices.Insert(chains, i, c)",
  "return slices.Insert(chains, len(chains)+0*i, c)", GRAPH, LOAD),
 ("M69", "the chains of two sources come back as nobody's", PG,
  "SELECT identity_id, source, chain, principal,",
  "SELECT identity_id, '', chain, principal,", GRAPH, KEEPS),
 ("M70", "a chain comes back in another order", PG,
  "ORDER BY identity_id, source, chain, position`",
  "ORDER BY identity_id, source, chain, position DESC`", GRAPH, KEEPS),
 ("M71", "an upgrade leaves room for one chain only", SQL,
  "array_length(conkey, 1) = 2", "array_length(conkey, 1) = 9", GRAPH, UNOWNED),
 ("M72", "chains with no recorded file are not counted", PG,
  "`stream = '' AND source <> 'agents'`",
  "`stream = '-' AND source <> 'agents'`", GRAPH, UNOWNED),
 ("M73", "a load says nothing of chains with no recorded source", MAIN,
  "\tif n > 0 {\n\t\tfmt.Fprintf(os.Stderr, \"idryx: %d identity(ies)", "\tif n < 0 {\n\t\tfmt.Fprintf(os.Stderr, \"idryx: %d identity(ies)", CLI, "TestLoadSaysWhichChainsNobodyOwns"),

 # The walk over all of them.
 ("M74", "past the first hop only one source is followed", WALK,
  "\t\t\tif d.mark[e.to] != d.epoch && d.ranks[e.label] <= worst {",
  "\t\t\tif d.mark[e.to] != d.epoch && d.ranks[e.label] <= worst && (i == 0 || e.label == d.out[order[i]][0].label) {", GRAPH, NEVER),
 ("M75", "only one source of the identity itself is followed", WALK,
  "\t\t\tif d.mark[e.to] != d.epoch && d.ranks[e.label] <= worst {",
  "\t\t\tif d.mark[e.to] != d.epoch && d.ranks[e.label] <= worst && (i > 0 || e.label == d.out[order[i]][0].label) {", GRAPH, NEVER),
 ("M76", "the walk stops at the principals a chain names", WALK,
  "\t\tif order[i] == end {",
  "\t\tif order[i] == end || i > 0 {", GRAPH, NEVER),
 ("M77", "depth counts every principal a step can lead to", WALK,
  "\t\t\t\tif n := members[w] + all[w].n; better(n, e.label, all[c]) {",
  "\t\t\t\tif n := members[w] + all[w].n + all[c].n; better(n, e.label, all[c]) {", GRAPH, DEPTH),
 ("M78", "depth to an admin is of any line", WALK,
  "\t\t\t\t} else if privileged[w].n > 0 {\n\t\t\t\t\tn = members[w] + privileged[w].n",
  "\t\t\t\t} else if all[w].n+members[w] > 0 {\n\t\t\t\t\tn = members[w] + all[w].n", GRAPH, ADEPTH),
 ("M79", "a source further up the way is not named", WALK,
  "\t\t\t\tback = append(back, e.to)",
  "\t\t\t\t_ = back", GRAPH, HOPS),
 ("M80", "a source past the target is named", WALK,
  "\t\t\tif d.mark[e.to] != before || e.to == t {",
  "\t\t\tif d.mark[e.to] != before {", GRAPH, HOPS),
 ("M81", "a plain grant nearer by hides an admin one of the same name", WALK,
  "case p.Admin && !out[i].Admin:", "case false && p.Admin && !out[i].Admin:", GRAPH, "TestBlastRadiusDedupesByName"),

 # What reads it.
 ("M82", "a finding names one admin only", AGENCY,
  "if i == maxAdminsNamed {",
  "if i == 1 {", DETECT, "TestEveryAdminReachedIsNamed"),
 ("M83", "a chain that leads to no admin raises the severity", AGENCY,
  "depth, by := reach.AdminDepth()",
  "depth, by := reach.Depth()", DETECT, ADMIN),
 ("M84", "the Agent-BOM calls the number of principals a depth", "internal/bom/bom.go",
  "depth, _ := reach.Depth()",
  "depth := len(chain) - 1", "./internal/bom", "TestBuildTakesEverySourcesChain"),
 ("M85", "a principal from the bus is written into Terraform as it came", "internal/remediation/remediate.go",
  "delegates from %q (named by", "delegates from %s (named by", "./internal/remediation", "TestRotationNamesEachSourcesPrincipal"),
 ("M86", "the one list of principals loses its order", MODEL,
  "slices.Reverse(out)", "slices.Reverse(out[:0])", "./internal/server", "TestIdentitiesKeepOneListAndAddEachSources"),

 # The bus, where one agent is described by many events, producers and files.
 ("M87", "one line stands for all a file says", BUS,
  "agent.OnBehalfOf = model.Join(agent.OnBehalfOf, said)",
  "agent.OnBehalfOf = model.Join(agent.OnBehalfOf[:0], said)", TOKENFUSE, PRODUCERS),
 ("M88", "a file's name is not kept with its chain", BUS,
  "Source: env.Source, Stream: stem,",
  "Source: env.Source, Stream: stem[:0],", TOKENFUSE, PRODUCERS),
 ("M89", "in a glob a later file's chain is dropped", BUS,
  "identities[i].OnBehalfOf = model.Join(identities[i].OnBehalfOf, c)",
  "_ = model.Join(identities[i].OnBehalfOf, c)", TOKENFUSE, PRODUCERS),
 ("M90", "keyryx's custody stream is refused", STREAM,
  "\"keyryx-custody\":   {\"keyryx\"},", "\"keyryx-custody\":   {},", TOKENFUSE, "TestKeyryxIsHeardFromBothItsStreams"),
 ("M91", "a source reached only through the target is named", WALK,
  "\td.visit(r.start, t, stream.Undeclared)",
  "\td.visit(r.start, -1, stream.Undeclared)", GRAPH, HOPS),
 ("M92", "the source that raised the severity is not named", AGENCY,
  "if !slices.Contains(sources, s) {", "if false && !slices.Contains(sources, s) {", DETECT, "TestTheSourceThatRaisedTheSeverityIsNamed"),
 ("M93", "in memory a second file of a source replaces the first", MODEL,
  "return c.Source == o.Source && c.Stream == o.Stream",
  "return c.Source == o.Source", GRAPH, LOAD),
 ("M94", "in Postgres a second file of a source replaces the first", PG,
  "DELETE FROM on_behalf_of WHERE identity_id = $1 AND source = $2 AND stream = $3",
  "DELETE FROM on_behalf_of WHERE identity_id = $1 AND source = $2 AND stream IN ($3, stream)", GRAPH, PGLOAD),
 ("M95", "the same, seen by the detectors", PG,
  "DELETE FROM on_behalf_of WHERE identity_id = $1 AND source = $2 AND stream = $3",
  "DELETE FROM on_behalf_of WHERE identity_id = $1 AND source = $2 AND stream IN ($3, stream)", CLI, SAME),
 ("M96", "a chain said twice is kept twice", MODEL,
  "\tif found {\n",
  "\tif found && c.Cut {\n", GRAPH, LOAD),
 ("M97", "the chains of one load replace one another", STORE,
  "chains[in.ID] = model.Join(chains[in.ID], c)",
  "chains[in.ID] = model.Join(nil, c)", GRAPH, LOAD),
 ("M98", "a chain that is no longer said stays in memory", MODEL,
  "return slices.ContainsFunc(load, old.sameFile)",
  "return false && slices.ContainsFunc(load, old.sameFile)", GRAPH, LOAD),
 ("M99", "an inventory that names nobody keeps its chain in memory", STORE,
  "if lists.Chain && len(chains[in.ID]) == 0 {",
  "if false && lists.Chain && len(chains[in.ID]) == 0 {", GRAPH, LOAD),
 ("M100", "a bus file that names nobody clears its chains", STORE,
  "if lists.Chain && len(chains[in.ID]) == 0 {\n\t\t\tid.OnBehalfOf = slices.DeleteFunc(id.OnBehalfOf, func(c model.Chain) bool { return c.Source == in.Source && c.Stream == \"\" })",
  "if len(chains[in.ID]) == 0 {\n\t\t\tid.OnBehalfOf = slices.DeleteFunc(id.OnBehalfOf, func(c model.Chain) bool { return c.Source == \"tokenfuse\" })", GRAPH, LOAD),
 ("M101", "chains past the bound are dropped in silence", MODEL,
  "\t\treturn Join(chains, Chain{Source: c.Source, Stream: c.Stream, Undeclared: c.Undeclared, Cut: true})",
  "\t\treturn chains", GRAPH, FLOOD),
 ("M102", "the bound is on all the files of an identity together", MODEL,
  "\t\tif have.sameFile(c) && !have.Cut {",
  "\t\tif !have.Cut {", GRAPH, FLOOD),
 ("M103", "the mark that a chain was left out is not read back", PG,
  "\t\tid.OnBehalfOf = model.Join(id.OnBehalfOf, mark)",
  "\t\t_ = id", GRAPH, PGLOAD),
 ("M104", "the mark of an undeclared stream is not stored", PG,
  "next, position, principal, c.Stream, c.Undeclared)",
  "next, position, principal, c.Stream, false)", GRAPH, PGLOAD),
 ("M105", "a flood silences the finding", AGENCY,
  "\t\tcase len(missing) > 0:\n",
  "\t\tcase len(missing) > 1000:\n", DETECT, SILENT),
 ("M106", "a finding does not say the picture is incomplete", AGENCY,
  "\t\t\tif len(missing) > 0 {\n\t\t\t\talert.Summary",
  "\t\t\tif len(missing) > 1000 {\n\t\t\t\talert.Summary", DETECT, SILENT),
 ("M107", "the bus's admins come before the inventory's", AGENCY,
  "all, listed := slices.Concat(admins[:]...), len",
  "all, listed := slices.Concat(admins[stream.Undeclared], admins[stream.Declared], admins[stream.Inventory]), len", DETECT, FIRST),
 ("M108", "an admin an inventory leads to is not told apart", WALK,
  "\t\t\torder = r.d.visit(r.start, -1, rank)",
  "\t\t\torder = r.d.visit(r.start, -1, -1)", DETECT, FIRST),
 ("M109", "a look-alike letter is printed as it is", MODEL,
  "strconv.QuoteToASCII(name)",
  "strconv.Quote(name)", "./internal/model", NAMED),
 ("M110", "a name with a space is printed as it is", MODEL,
  "\tcase !ValidSource(name):",
  "\tcase !ValidSource(name) && name[len(name)-1] != ' ':", "./internal/model", NAMED),
 ("M111", "an undeclared stream is not marked", MODEL,
  "\tif c.Undeclared {",
  "\tif c.Undeclared && name == \"\" {", "./internal/model", NAMED),
 ("M112", "a message to Slack may call a channel", SLACK,
  "slackText(a.IdentityID), slackText(a.Summary)",
  "slackText(a.IdentityID), a.Summary", "./internal/sink", "TestSlackTextStaysText"),
 ("M113", "a chain longer than the SPEC allows is read", BUS,
  "if len(said.Principals) > chain.MaxDepth {",
  "if len(said.Principals) > chain.MaxDepth+1 {", TOKENFUSE, "TestATooLongChainCostsTheChainAndNothingElse"),
 ("M114", "a line with too long a chain is not reported", BUS,
  "\tif rep.TooLong > 0 {",
  "\tif rep.TooLong > 1 {", TOKENFUSE, "TestATooLongChainCostsTheChainAndNothingElse"),
 ("M115", "an agent with too many chains is not reported", BUS,
  "\tif len(rep.Cut) > 0 {",
  "\tif len(rep.Cut) > 1000 {", TOKENFUSE, "TestAFloodOfChainsIsReported"),
 ("M116", "the depths of a cycle are found anew for each of its members", WALK,
  "\td.depths[group] = g\n",
  "\t_ = group\n", GRAPH, COST),
 ("M117", "a walk looks at every edge after all are reached", WALK,
  "\t\tif known && len(order) == whole {",
  "\t\tif known && len(order) > whole {", GRAPH, COST),
 ("M118", "a cycle counts as one principal", WALK,
  "\t\tmembers[comp[i]]++",
  "\t\tmembers[comp[i]] = 1", GRAPH, DEPTH),
 ("M119", "a chain source with no load on record is not listed", PG,
  "WHERE o.source <> '' AND NOT EXISTS",
  "WHERE o.source = '' AND NOT EXISTS", GRAPH, STALE),
 ("M120", "a quote in a source name ends the literal", PG,
  "\t\t\tb.WriteString(\"''\")",
  "\t\t\tb.WriteString(\"'\")", GRAPH, STALE),
 ("M121", "a backslash in a source name escapes what follows", PG,
  "\t\t\tb.WriteString(`\\\\`)",
  "\t\t\tb.WriteString(`\\`)", GRAPH, STALE),
 ("M122", "a line break or a look-alike is printed inside the statement", PG,
  "\t\tcase r < ' ' || r > '~':\n",
  "\t\tcase r > '\\U0010FFFF':\n", GRAPH, STALE),
 ("M123", "the statement is not printed by a load", MAIN,
  "\tfor i, source := range sources {\n\t\tif i == maxStaleSources {",
  "\tfor i, source := range sources[:0] {\n\t\tif i == maxStaleSources {", CLI, "TestLoadListsTheChainSourcesWithNoLoadOnRecord"),
 ("M124", "the API shows a source as it was written", SERVER,
  "Shown: c.Named()}",
  "Shown: c.Source}", SERVED, FORM),
 ("M125", "the walk is not built anew after a refresh", SERVER,
  "\ts.walks = &walks{}\n",
  "", SERVED, "TestTheWalkFollowsARefresh"),
 ("M126", "a line with too long a chain is dropped whole", BUS,
  "\t\t\tsaid.Principals, said.Cut = nil, true\n",
  "\t\t\tsaid.Principals, said.Cut = nil, true\n\t\t\tcontinue\n", TOKENFUSE, "TestATooLongChainCostsTheChainAndNothingElse"),
 ("M127", "a chain that is too long is dropped in silence", BUS,
  "said.Principals, said.Cut = nil, true",
  "said.Principals = nil", TOKENFUSE, "TestATooLongChainCostsTheChainAndNothingElse"),
 ("M128", "the end of a chain that is too long passes for the whole", BUS,
  "said.Principals, said.Cut = nil, true",
  "said.Principals = said.Principals[1:]", TOKENFUSE, "TestATooLongChainCostsTheChainAndNothingElse"),
 ("M129", "a line whose chain was not taken counts as refused", BUS,
  "Refused: rep.Malformed + rep.ForeignSource}",
  "Refused: rep.Malformed + rep.ForeignSource + rep.TooLong}", TOKENFUSE, "TestATooLongChainCostsTheChainAndNothingElse"),
 ("M130", "the mark outlives the load that no longer calls for it", PG,
  "DELETE FROM on_behalf_of_cut WHERE identity_id = $1 AND source = $2 AND stream = $3",
  "DELETE FROM on_behalf_of_cut WHERE identity_id = $1 AND source = $2 AND stream = $3 AND FALSE", GRAPH, PGLOAD),
 ("M131", "another file of the source clears the mark", PG,
  "DELETE FROM on_behalf_of_cut WHERE identity_id = $1 AND source = $2 AND stream = $3",
  "DELETE FROM on_behalf_of_cut WHERE identity_id = $1 AND source = $2 AND stream IN ($3, stream)", GRAPH, PGLOAD),
 ("M132", "a chain that was not read lowers the verdict of an incident", "internal/detect/detectors/runaway_agent.go",
  "unread := len(missing) > 0",
  "unread := len(missing) > 1000", DETECT, SILENT),
 ("M133", "sources stand by the alphabet", STREAM,
  "return cmp.Or(cmp.Compare(Rank(a), Rank(b)), cmp.Compare(a.Source, b.Source),",
  "return cmp.Or(cmp.Compare(a.Source, b.Source),", SERVED, "TestSourcesStandInOneOrderEverywhere"),
 ("M134", "the rotation advice lists chains as they are stored", "internal/remediation/remediate.go",
  "\tslices.SortStableFunc(chains, stream.Order)\n",
  "\tslices.SortStableFunc(chains[:0], stream.Order)\n", SERVED, "TestSourcesStandInOneOrderEverywhere"),
 ("M135", "the rotation advice leaves out principals of the inventory", "internal/remediation/remediate.go",
  "i < maxGrantsShown || stream.Rank(g.by) == stream.Inventory",
  "i < maxGrantsShown", SERVED, "TestSourcesStandInOneOrderEverywhere"),
 ("M136", "removing a source leaves its mark", PG,
  "return \"DELETE FROM on_behalf_of\" + is + \" DELETE FROM on_behalf_of_cut\" + is",
  "return \"DELETE FROM on_behalf_of\" + is", GRAPH, STALE),
 ("M137", "the API does not say that a chain was left out", SERVER,
  "if c.Cut && !slices.Contains(out.Incomplete, by) {",
  "if false && c.Cut && !slices.Contains(out.Incomplete, by) {", SERVED, "TestTheAPISaysThatAChainWasLeftOut"),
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
