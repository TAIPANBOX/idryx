#!/usr/bin/env bash
# The mutants of invariants 26 to 29, one risk level per agent: each one breaks
# one rule of the level, and each must be caught by the test named beside it,
# failing on its assertions. A build failure or a panic does not count. The named
# tests run first against the unchanged tree and must pass there, so a red result
# means the mutant and not the tree.
#
#   scripts/risk-mutants.sh            every mutant that needs no database
#   scripts/risk-mutants.sh db         those that need Postgres (DATABASE_URL)
#   scripts/risk-mutants.sh R3 R7      the ones named
#
# A mutant replaces one exact piece of source text that must occur exactly once,
# so a refactor that moves it makes this script fail instead of measuring
# nothing. Every file is restored from memory after each mutant.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import os, re, subprocess, sys

RULE = "internal/risk/risk.go"
COVER = "internal/risk/planes.go"
CLASSES = "internal/risk/classes.go"
CLI = "cmd/idryx/risk.go"
EXFIL = "internal/detect/detectors/data_exfiltration.go"
TAINT = "internal/detect/detectors/tainted_agent.go"
PG = "internal/graph/loadrecord.go"
STORE = "internal/graph/pgstore.go"
HUMAN = "internal/risk/render.go"
WINDOW = "internal/detect/detectors/nhi.go"
UNROUTED = "internal/detect/detectors/unrouted_egress.go"
BUS = "internal/ingest/tokenfuse/tokenfuse.go"
MAIN = "cmd/idryx/main.go"
ROUTE = "internal/server/risk.go"
SERVER = "internal/server/server.go"
PAGE = "internal/server/dashboard.go"
SERVE = "cmd/idryx/serverisk.go"
OUT = "internal/events/risk.go"
STREAM = "internal/ingest/stream/stream.go"
SCAN = "internal/ingest/skills/skills.go"
SKILLCLI = "cmd/idryx/skills.go"
OPEN = "internal/detect/detectors/skill_unpinned.go"
DRIFT = "internal/detect/detectors/skill_drift.go"
BOM = "internal/bom/bom.go"
DOC = "internal/bom/cyclonedx.go"
GRAPH = "internal/graph/store.go"
TEXT = "internal/model/skill.go"
WORDS = "internal/model/attribution.go"

R = "./internal/risk"
C = "./cmd/idryx"
D = "./internal/detect/detectors"
I = "./internal/ingest"
T = "./internal/ingest/tokenfuse"
G = "./internal/graph"
W = "./internal/server"
E = "./internal/events"
K = "./internal/ingest/skills"
B = "./internal/bom"
MODEL = "TestTheLevelAgreesWithTheReferenceModel"
SHORT = "TestAPlaneLessThanReadIsUnknownNeverBaseline"

QUIET = "TestAJournalDeclaredQuietMayBeEmptyOrOld"
SILENT = "TestEveryPlaneNamesTheDetectorsThatCouldNotAnswer"
WHOLE = "TestHumanOutput"
FILES = "TestAFileThatReadsShortLeavesNoBaseline"
REFUSED = "TestInventoriesCountWhatTheyCouldNotRead"
AHEAD = "TestWindowedDetectorsDoNotCountARecordFromAhead"

SAME = "TestTheRiskRouteGivesTheBytesOfTheCommand"
AGES = "TestAGraphThatIsNotReadAgainStopsBeingEvidence"
UNPIN = "TestAnAgentWithAnUnpinnedSkillGetsAFindingAndAPinnedOneDoesNot"
CHANGED = "TestAChangedSkillOnAPrivilegedAgentIsCritical"
NOSCAN = "TestWithoutASkillsReportThePlaneIsNotReadAndTheAgentIsNotBaseline"
BODY = "TestBOMCarriesTheSkillDigestAndNeverItsBody"
NOTALL = "TestABOMWithNoWholeReportNeverReadsAsAllPinned"
ONENAME = "TestANameOfASkillStaysOneNameInTheBOM"
PGSKILLS = "TestPgSkillsAsInMemory"
KEPT = "TestTheLevelsAreNotComputedForEveryRequest"
MISSING = "TestTheDashboardNeverDrawsAMissingLevelAsBaseline"
EVIL = "TestTheDashboardDrawsHostileStringsOfALevelAsText"
SHOWN = "TestTheDashboardShowsTheLevelAndWhatItStandsOn"

M = [
 # id, what the mutant does, file, text, replacement, package, killing test
 ("R1", "unknown is baseline", RULE,
  "row.Level = Unknown", "row.Level = Baseline", R, "TestAnAgentNoPlaneObservedIsUnknownNeverBaseline"),
 ("R2", "the compound rule needs no behaviour", RULE,
  "if len(did) > 0 && len(other) > 0 {", "if len(did)+len(other) > 1 {", R,
  "TestBehaviourPlusAnotherClassAtHighIsCriticalAndPostureAloneIsNot"),
 ("R3", "medium is high", RULE,
  "case model.SeverityMedium:\n\t\trow.Level = Elevated", "case model.SeverityMedium:\n\t\trow.Level = High", R,
  "TestTheLevelIsTheHighestFinding"),
 ("R4", "a plane is declared out though the operator did not say so", COVER,
  "case slices.Contains(out, p):", "case slices.Contains(out, p) || p == MCP:", R, MODEL),
 ("R5", "a finding past its window stays", RULE,
  "if !a.Until.IsZero() && a.Until.Before(in.At) {", "if false && a.Until.Before(in.At) {", R,
  "TestAReasonEndsWhenItsWindowDoes"),
 ("R6", "a file that gave no record is read", COVER,
  "case l.Records <= 0:", "case l.Records < 0:", R, SHORT),
 ("R7", "a stale file is read", COVER,
  "case l.Age > StaleAfter:", "case l.Age > 100*StaleAfter:", R, SHORT),
 ("R8", "refused records take nothing from a plane", COVER,
  "if l.Refused > 0 {", "if l.Refused < 0 {", R, SHORT),
 ("R9", "a plane is read on the word of any one of its files", COVER,
  "case stale:\n\t\treturn Stale, why\n\tcase len(why) > 0:", "case stale && !carried:\n\t\treturn Stale, why\n\tcase len(why) > 0 && !carried:", R, SHORT),
 ("R10", "an inventory that lists others saw this agent", COVER,
  "return e.described[p][id.ID]\n", "return len(e.described[p]) > 0\n", R, SHORT),
 ("R11", "an agent no journal holds is seen", RULE,
  "case !read.observed(p.Plane, id) ||", "case false && !read.observed(p.Plane, id) ||", R, SHORT),
 ("R12", "an old event still shows the agent", COVER,
  "if old > SeenWithin || old < -model.MaxAhead {", "if old < -model.MaxAhead {", R, SHORT),
 ("R13", "an event a day ahead shows the agent", COVER,
  "if old > SeenWithin || old < -model.MaxAhead {", "if old > SeenWithin || old < -24*model.MaxAhead {", R, SHORT),
 ("R14", "any producer's event is the spend firewall's", COVER,
  'return ev.Source == "tokenfuse"', 'return ev.Source != ""', R, SHORT),
 ("R15", "a bus line typed egress is the sensor's", COVER,
  'return ev.Source == "" && ev.Type == model.EventEgress', 'return ev.Type == model.EventEgress', R, SHORT),
 ("R16", "a claimed subject has a level", RULE,
  "if !id.IsAgent() || ebpfcapture.IsClaimed(id.ID) {", "if !id.IsAgent() {", R,
  "TestAClaimedSubjectHasNoLevelAndRaisesNone"),
 ("R17", "a lower bound is not said", RULE,
  "row.AtLeast = gap && row.Level != Baseline", "row.AtLeast = gap && row.Level == Unknown", R, "TestAGapMakesAHigherLevelALowerBound"),
 ("R18", "a finding of a window hides one of the record", RULE,
  "if !lasting[k] {", "if !lasting[k] || !until[k].IsZero() {", R, "TestAReasonEndsWhenItsWindowDoes"),
 ("R19", "a detector changes class", CLASSES,
  '"excessive_agency":         {Reach,', '"excessive_agency":         {Behaviour,', R, MODEL),
 ("R20", "low findings are reasons", RULE,
  "if k.severity >= model.SeverityMedium {", "if k.severity >= model.SeverityLow {", R, "TestReasonsAreExactAndOrdered"),
 ("R21", "rows stand in the order of the graph alone", RULE,
  "if a.Level != b.Level {", "if false && a.Level != b.Level {", R, "TestTheRowsAreOrderedByLevelThenName"),
 ("R22", "a journal of fetches gives the egress plane", COVER,
  'return l.Source == "egress"\n', 'return l.Source != ""\n', R, SHORT),
 ("R23", "the broker's journal gives the spend firewall's plane", COVER,
  'return !l.is("tokenfuse-mcp") && !l.is("tokenfuse-cloud")', 'return !l.is("tokenfuse-cloud")', R, SHORT),
 ("R24", "the control plane's journal gives the spend firewall's plane", COVER,
  'return !l.is("tokenfuse-mcp") && !l.is("tokenfuse-cloud")', 'return !l.is("tokenfuse-mcp")', R, MODEL),
 ("R25", "a fetch shows the agent in egress", COVER,
  'return ev.Source == "" && ev.Type == model.EventEgress', 'return ev.Source == "scopyx" || ev.Source == "" && ev.Type == model.EventEgress', R, SHORT),
 ("R26", "a load stamped ahead is fresh", COVER,
  "case l.Age < 0:", "case l.Age < -StaleAfter:", R, SHORT),
 ("R27", "a journal that stopped is fresh", COVER,
  "case Journal(l.Source) && at.Sub(l.Newest) > StaleAfter:", "case Journal(l.Source) && at.Sub(l.Newest) > SeenWithin:", R, SHORT),
 ("R28", "a journal of no known age is fresh", COVER,
  "case Journal(l.Source) && l.Newest.IsZero():\n\t\twhy, stale = append(", "case Journal(l.Source) && l.Newest.IsZero():\n\t\t_, stale = append([]string(nil), \"\"), stale\n\tcase false:\n\t\twhy, stale = append(", R, SHORT),
 ("R29", "a stale file gives no reason", COVER,
  'why, stale = append(why, fmt.Sprintf("%s was last read over %d hours ago", name, StaleAfter/time.Hour)), true', 'stale = true', R, WHOLE),
 ("R30", "a quiet journal need not be declared", COVER,
  "return Journal(l.Source) && slices.Contains(e.quiet, l.name())", "return Journal(l.Source)", R, QUIET),
 ("R31", "quiet excuses refused lines", COVER,
  "	if l.Refused > 0 {", "	if !quiet && l.Refused > 0 {", R, QUIET),
 ("R32", "a quiet journal carries the plane alone", COVER,
  "carried = carried || carries(p, l) && len(sound) == 0", "carried = carried || carries(p, l) && len(sound) >= 0", R, QUIET),
 ("R33", "a quiet journal nobody read is accepted", COVER,
  "return Journal(l.Source) && l.name() == name", "return Journal(l.Source) || l.name() == name", R, QUIET),
 ("R34", "a claim takes nothing from baseline", RULE,
  "if row.Level == Baseline && (gap || len(about) > 0) {", "if row.Level == Baseline && gap {", R, "TestAFindingAboutAClaimTakesBaselineAway"),
 ("R35", "a claim raises the level", RULE,
  "level(&row, found[id.ID], found[claimed])", "level(&row, append(found[id.ID], found[claimed]...), found[claimed])", R, "TestAClaimedSubjectHasNoLevelAndRaisesNone"),
 ("R36", "a low finding about a claim takes baseline away", RULE,
  "(gap || len(about) > 0)", "(gap || len(row.Claimed) > 0)", R, "TestAFindingAboutAClaimTakesBaselineAway"),
 ("R37", "the reason does not say it is about a claim", RULE,
  "reason.Detector = ClaimedReason + reason.Detector", 'reason.Detector = "" + reason.Detector', R, "TestAFindingAboutAClaimTakesBaselineAway"),
 ("R38", "a subject with no level is left out", RULE,
  "r.NoLevel = withNoLevel(r.NoLevel, found)", "_ = withNoLevel", R, "TestASubjectWithFindingsAndNoLevelIsNamed"),
 ("R39", "a finding of a gap is a note alone", RULE,
  "return a.Gap && slices", "return false && a.Gap && slices", R, "TestAFindingOfAGapIsNotObserved"),
 ("R40", "a detector with no class counts as another class", RULE,
  "case reason.Class == Unclassified:\n", "", R, "TestADetectorWithNoClassIsUnclassified"),
 ("R41", "a detector stands on a plane no level waits for", CLASSES,
  '"beaconing":                {Behaviour, []Plane{Egress}}', '"beaconing":                {Behaviour, []Plane{SignIn}}', R, SILENT),
 ("R42", "the sign-in plane is not reported", COVER,
  "for _, p := range slices.Concat(required, unwaited) {", "for _, p := range slices.Concat(required, unwaited[1:]) {", R, SILENT),
 ("R43", "a level waits for the sign-in plane", RULE,
  "case p.State == Declared || slices.Contains(unwaited, p.Plane):", "case p.State == Declared:", R, "TestSignInIsReadOnItsOwnAndMovesNoLevel"),
 ("R44", "a detector with no journal of its own is not named", COVER,
  "if state != Read || own != nil && !slices.ContainsFunc(e.of(p), own) {", "if state != Read || false && own != nil {", R, "TestADetectorWhoseJournalWasNotReadIsNamedOnAReadPlane"),
 ("H1", "an agent's name reaches the terminal as written", HUMAN,
  "strings.ToUpper(string(row.Level)), bound, printable(row.Agent))", "strings.ToUpper(string(row.Level)), bound, row.Agent)", R, WHOLE),
 ("H2", "an attestation reaches the terminal as written", HUMAN,
  "c.DelegationDepth, printable(c.Attestation), c.Privileged", "c.DelegationDepth, c.Attestation, c.Privileged", R, WHOLE),
 ("H3", "a lower bound is not printed", HUMAN,
  'bound = " (at least)"', 'bound = ""', R, WHOLE),
 ("H4", "not observed is not printed", HUMAN,
  "if len(row.NotObserved) > 0 {", "if false && len(row.NotObserved) > 0 {", R, WHOLE),
 ("H5", "declared out is not printed beside an agent", HUMAN,
  "if len(row.DeclaredOut) > 0 {", "if false && len(row.DeclaredOut) > 0 {", R, WHOLE),
 ("H6", "a name with spaces is not quoted", HUMAN,
  "return r <= ' ' || r > '~'", "return r < ' ' || r > '~'", R, WHOLE),
 ("H7", "the journals of a plane are not printed", HUMAN,
  "if len(p.Streams) > 0 {", "if false && len(p.Streams) > 0 {", R, WHOLE),
 ("H8", "a subject with no level reaches the terminal as written", HUMAN,
  "printable(s.Subject)", "s.Subject", R, "TestASubjectWithFindingsAndNoLevelIsNamed"),
 ("C1", "a file not read to its end refused nothing", CLI,
  "if slices.Contains(rep.Incomplete, f.File) {", "if false && slices.Contains(rep.Incomplete, f.File) {", C, "TestBusLoadsOfAnEmptyAndAnUnreadFile"),
 ("C2", "a refused bus line is not counted", CLI,
  "refused := f.Refused + f.Ahead", "refused := f.Ahead", C, FILES),
 ("C3", "a refused egress record is not counted", MAIN,
  "read.add(journal(spec.Source, spec.Path, events, rep.Malformed, read.at))", "read.add(journal(spec.Source, spec.Path, events, 0, read.at))", C, FILES),
 ("C4", "the environment's planes are not read", CLI,
  "return env, os.Getenv(env)", "return env, \"\"", C,
  "TestRiskPlanesComeFromTheFlagThenTheEnvironment"),
 ("C5", "a refused inventory record is not counted", MAIN,
  "read.add(described(spec.Source, spec.Path, ids, rep.Malformed))\n\t\treportIngest(spec.Source, spec.Path, rep)\n\t\treturn nil\n\t}\n\n\t// Event sources.",
  "read.add(described(spec.Source, spec.Path, ids, 0))\n\t\treportIngest(spec.Source, spec.Path, rep)\n\t\treturn nil\n\t}\n\n\t// Event sources.", C, FILES),
 ("C6", "a refused Passport is not counted", MAIN,
  "read.add(described(passportSource, dirOrGlob, ids, rep.Malformed))", "read.add(described(passportSource, dirOrGlob, ids, 0))", C, FILES),
 ("C7", "a producer whose own lines were all refused leaves no record", CLI,
  "silent = append(silent, f.Producer)", "_ = silent", C, "TestBusLoadsOfAnEmptyAndAnUnreadFile"),
 ("C8", "an IAM export read with CloudTrail leaves no record", MAIN,
  "read.add(described(spec.Source, spec.Path, ids, rep.Malformed))\n\t\treportIngest(spec.Source, spec.Path, rep)\n\t\treturn nil\n\t}\n\n\t// gcp_iam",
  "reportIngest(spec.Source, spec.Path, rep)\n\t\treturn nil\n\t}\n\n\t// gcp_iam", C, FILES),
 ("C9", "a GCP export read with an audit log leaves no record", MAIN,
  "read.add(described(spec.Source, spec.Path, ids, rep.Malformed))\n\t\treportIngest(spec.Source, spec.Path, rep)\n\t\treturn nil\n\t}\n\n\t// Inventory",
  "reportIngest(spec.Source, spec.Path, rep)\n\t\treturn nil\n\t}\n\n\t// Inventory", C, FILES),
 ("C10", "a bus line from ahead is not counted", CLI,
  "refused := f.Refused + f.Ahead", "refused := f.Refused", C, "TestARecordFromAheadRaisesNothing"),
 ("C11", "a flow from ahead is not counted", CLI,
  "l.Records, l.Refused = l.Records-ahead, l.Refused+ahead", "l.Records -= ahead", C, FILES),
 ("C12", "the moment is taken after the sources are read", CLI,
  "read := &coverage{at: now()}\n\tg, err := buildGraphCovering(context.Background(), read, *source, *privileged, path, *db, *ctPath, *auditPath, *passports, loads)", "read := &coverage{}\n\tg, err := buildGraphCovering(context.Background(), read, *source, *privileged, path, *db, *ctPath, *auditPath, *passports, loads)\n\tread.at = now()", C, "TestTheMomentIsTakenBeforeAnythingIsRead"),
 ("C13", "a file's own name gives a source", CLI,
  "silent = []string{named}", "silent = []string{filepath.Base(f.File)[:len(filepath.Base(f.File))-len(\".ndjson\")]}", C, "TestAFileNameOnTheBusSpeaksForNoInventory"),
 ("C14", "a load of the bus may be on record as an inventory", MAIN,
  "Journal: journal,", "Journal: risk.Journal(l.Source),", C, "TestAFileNameOnTheBusSpeaksForNoInventory"),
 ("C15", "what a file of several sources lost is laid to none of them", CLI,
  "silent = slices.Clone(f.May)", "silent = nil", C, "TestAFileOfSeveralSourcesIsShortForAllOfThem"),
 ("L1", "a policy that does not decode is not counted", "internal/ingest/awsiam.go",
  "if !read {", "if false && !read {", I, REFUSED),
 ("L2", "an agent with no id is described", "internal/ingest/agents.go",
  'if strings.TrimSpace(a.ID) == "" {', 'if false && strings.TrimSpace(a.ID) == "" {', I, REFUSED),
 ("L3", "a line from ahead is the newest of its journal", BUS,
  "if ts.After(latest) {", "if false && ts.After(latest) {", T, "TestALineFromAheadIsCountedAndIsNotTheNewest"),
 ("D1", "a threshold finding lasts as long as its newest event", EXFIL,
  "nthNewest(counted, dlpBlockThreshold)", "nthNewest(counted, 1)", D, "TestWindowedFindingsSayWhenTheyEnd"),
 ("D2", "a windowed finding lasts as long as the record", TAINT,
  "\t\t\tUntil:      newest.Add(taintBlockWindow),\n", "", D,
  "TestWindowedFindingsSayWhenTheyEnd"),
 ("D3", "a record from ahead is inside every window", WINDOW,
  "return age <= window && age >= -model.MaxAhead", "return age <= window", D, AHEAD),
 ("D4", "a record an hour ahead is outside every window", WINDOW,
  "return age <= window && age >= -model.MaxAhead", "return age <= window && age >= 0", D, AHEAD),
 ("D5", "an agent that was not judged is no gap", UNROUTED,
  "\t\t\t\tGap:        true,\n", "", D, "TestAGovernedAgentTheSensorNeverSawIsReportedAsUnjudged"),
 # The route and the dashboard (invariant 28).
 ("S1", "a graph that is not read again stays fresh", ROUTE,
  "loads[i].Age += elapsed(l.read.At, now)", "loads[i].Age += 0 * elapsed(l.read.At, now)", W, AGES),
 ("S2", "the levels hold for the moment of the reading", ROUTE,
  "DeclaredOut: l.read.DeclaredOut, Quiet: l.read.Quiet, At: now,", "DeclaredOut: l.read.DeclaredOut, Quiet: l.read.Quiet, At: l.read.At,", W, "TestAReasonEndsOnTheServerToo"),
 ("S3", "every request walks the graph", ROUTE,
  "old < levelsFor {", "old < 0*levelsFor {", W, KEPT),
 ("S4", "a clock set back holds an old document", ROUTE,
  "l.body != nil && old >= 0 &&", "l.body != nil &&", W, KEPT),
 ("S5", "a new graph keeps the evidence of the last one", SERVER,
  "s.levels = &levels{read: read, now: s.now}", "s.levels = &levels{read: s.levels.read, now: s.now}", W, "TestAGraphWithNoEvidenceGivesNoBaseline"),
 ("S6", "serve takes no word on the planes", SERVE,
  "DeclaredOut: r.declaredOut, Quiet: r.quiet}", "Quiet: r.quiet}", C, SAME),
 ("S7", "serve takes no word on the quiet journals", SERVE,
  "DeclaredOut: r.declaredOut, Quiet: r.quiet}", "DeclaredOut: r.declaredOut}", C, SAME),
 ("S8", "the environment stands over the flag", CLI,
  'if value != "" {', 'if value != "" && os.Getenv(env) == "" {', C, SAME),
 ("S9", "a quiet journal that is not there is not said", SERVE,
  "if len(absent) > 0 && !slices.Equal(absent, r.absent) {", "if false && !slices.Equal(absent, r.absent) {", C, "TestServeRefusesAnUnknownPlaneAndWaitsForAQuietJournal"),
 ("S10", "an agent with no level is drawn as baseline", PAGE,
  '<span class="risk risk-other">level not reported</span>', '<span class="risk risk-baseline">baseline</span>', W, MISSING),
 ("S11", "a level the page does not know has the look of baseline", PAGE,
  "(known ? row.level : 'other')", "(known ? row.level : 'baseline')", W, MISSING),
 ("S12", "unknown looks like baseline", PAGE,
  ".risk-unknown { background: transparent; color: #e2e8f0; border: 1px dashed #cbd5e1; }", ".risk-unknown { background: rgba(59, 130, 246, 0.14); color: #93c5fd; border: 1px dashed #3b82f6; }", W, "TestUnknownLooksLikeNeitherBaselineNorGreen"),
 ("S13", "a lower bound is drawn as the level", PAGE,
  "row.at_least && row.level !== 'critical' ? ' or above' : ''", "false ? ' or above' : ''", W, "TestTheDashboardSaysWhatWasNotRead"),
 ("S14", "what did not see the agent is not drawn", PAGE,
  "      group('Did not see this agent', row.not_observed.map(plane)) +\n", "", W, SHOWN),
 ("S15", "a person is shown a level", PAGE,
  "(!row && !identity.agent)) return '';", "false) return '';", W, SHOWN),
 ("S16", "the level is drawn as markup", PAGE,
  "esc(row.level) + bound", "row.level + bound", W, EVIL),
 ("S17", "the name of a detector is drawn as markup", PAGE,
  """'<div class="risk-line"><span class="detector-code">' + esc(name)""", """'<div class="risk-line"><span class="detector-code">' + name""", W, EVIL),
 ("S18", "why a plane was not read is drawn as markup", PAGE,
  "esc(p.why.join('; '))", "p.why.join('; ')", W, EVIL),
 # The journal of levels (invariant 29).
 ("B1", "every pass writes every level", OUT,
  "if !changed && age <= refreshAfter && age >= -model.MaxAhead {", "if false && age >= -model.MaxAhead {", E, "TestTheSameLevelIsNotWrittenTwiceAndAChangeIs"),
 ("B2", "a change of the reasons is no change", OUT,
  "was.level != l.level || was.reasons != setOf(l.reasons)", "was.level != l.level", E, "TestTheSameLevelIsNotWrittenTwiceAndAChangeIs"),
 ("B3", "the order of the reasons is a change", OUT,
  "	slices.Sort(s)\n", "", E, "TestTheSameLevelIsNotWrittenTwiceAndAChangeIs"),
 ("B4", "a fall is not written", OUT,
  "changed := !had || was.level != l.level", "changed := !had || was.level > l.level", E, "TestAFallIsWrittenWithThePreviousLevel"),
 ("B5", "the previous level is left out", OUT,
  'if previous != "" {', 'if false {', E, "TestAFallIsWrittenWithThePreviousLevel"),
 ("B6", "a level is never refreshed", OUT,
  "age <= refreshAfter && age", "age", E, "TestALevelOlderThanADayIsWrittenAgainAsRefresh"),
 ("B7", "a refresh looks like a change", OUT,
  "l.event(was.level, !changed,", "l.event(was.level, false,", E, "TestALevelOlderThanADayIsWrittenAgainAsRefresh"),
 ("B8", "a record dated ahead holds its place", OUT,
  "&& age >= -model.MaxAhead {", "&& age >= -model.MaxAhead*1e5 {", E, "TestAClockThatJumpsWritesEachLevelOnce"),
 ("B9", "a torn line swallows the next record", OUT,
  "if end[0] != '\\n' {", "if false {", E, "TestATornLastLineTakesNothingWithIt"),
 ("B10", "two processes write one journal", OUT,
  "if err := lockNow(f); err != nil {", "if err := lockNow(f); false {", E, "TestTwoProcessesNeverWriteOneJournal"),
 ("B11", "a journal that was moved away is written on", OUT,
  "os.SameFile(held, now)", "(os.SameFile(held, now) || true)", E, "TestAJournalThatWasRotatedIsWrittenAgain"),
 ("B12", "a journal that was emptied is taken for read", OUT,
  "if size < j.read {", "if false {", E, "TestAJournalThatWasRotatedIsWrittenAgain"),
 ("B13", "a failed record is passed over in silence", OUT,
  'return done, fmt.Errorf("writing %s: %w", j.path, err)', "continue", E, "TestARecordThatWasNotWrittenIsDue"),
 ("B14", "a claim is a reason for a level above unknown", OUT,
  "l.level == risk.Unknown || !strings.HasPrefix", "true || !strings.HasPrefix", E, "TestTwoIdsOfOneSubjectAreOneRecord"),
 ("B15", "two ids of one subject are two records", OUT,
  "			at[agent] = l\n", "", E, "TestTwoIdsOfOneSubjectAreOneRecord"),
 ("B16", "a record holds any number of reasons", OUT,
  "len(out) < maxReasons && ", "", E, "TestAtMostSixteenReasonsTheWorstFirst"),
 ("B17", "an agent with no name on the bus is not counted", OUT,
  "			noSubject++\n", "", E, "TestAnAgentTheEnvelopeCannotNameIsCounted"),
 ("B18", "another producer's level is taken for its own", OUT,
  "e.Source != Source || e.Type", "e.Type", E, "TestWhatIsNotItsOwnRecordIsPassedOver"),
 ("B19", "a finding is taken for a level", OUT,
  " || e.Type != TypeAgentRisk {", " {", E, "TestWhatIsNotItsOwnRecordIsPassedOver"),
 ("B20", "the end of a long line is read as a record", OUT,
  "			long = true\n", "", E, "TestWhatIsNotItsOwnRecordIsPassedOver"),
 ("B21", "the journal has any name", OUT,
  "if filepath.Base(path) != RiskFile {", "if filepath.Base(path) == \"\" {", E, "TestTheRiskJournalHasOneNameAndNeedsADomain"),
 ("B22", "detect writes into the journal of serve", MAIN,
  "if filepath.Base(path) == events.RiskFile {", "if false {", C, "TestDetectRefusesTheRiskJournal"),
 ("B23", "a serve that reads once keeps a journal", SERVE,
  'if once != "" {', 'if false {', C, "TestServeRefusesARiskJournalItCannotKeep"),
 ("B24", "a fault is said on every pass", SERVE,
  "said != b.failed {", "said != \"\" {", C, "TestAJournalThatCannotBeWrittenDoesNotStopServe"),
 ("B25", "a failed reading leaves the last levels as they are", MAIN,
  'keeping the last good graph: %v\\n", err)\n', 'keeping the last good graph: %v\\n", err)\n					continue\n', C, "TestTheLevelsOfAGraphThatIsNotReadAgainFall"),
 ("B26", "a level read back is an observation", BUS,
  'if env.Source == "idryx" && env.Type == "agent_risk" {', 'if false {', T, "TestALevelIdryxWroteIsNoObservation"),
 ("B27", "another producer's agent_risk is dropped", BUS,
  'if env.Source == "idryx" && env.Type == "agent_risk" {', 'if env.Type == "agent_risk" {', T, "TestALevelIdryxWroteIsNoObservation"),
 ("B28", "the journal of levels is nobody's", STREAM,
  '	"idryx-risk":       {"idryx"},\n', "", "./internal/ingest/stream", "TestTheRiskJournalIsIdryxs"),
 ("B29", "a level carries no prev_hash", OUT,
  "e.PrevHash = prev\n", "_ = prev\n", E, "TestTheRiskJournalIsChainedThroughRestarts"),
 ("B30", "a tail longer than one read is cut for a line", OUT,
  "if start > 0 || n == size {", "if start >= 0 {", E, "TestTheChainHoldsAfterALongLine"),
 # The skills an agent has (invariant 30).
 ("K1", "a report of a later format is read as this one", SCAN,
  "err != nil || schema != Schema {", "err != nil {", K, "TestAReportThatCannotBeUsedIsRefusedAndSaysWhy"),
 ("K2", "a member that is missing reads as an empty one", SCAN,
  "\t\tif !ok {\n", "\t\tif !ok && false {\n", K, "TestAReportThatCannotBeUsedIsRefusedAndSaysWhy"),
 ("K3", "a report that names no agent is not counted", SCAN,
  "\t\t\trep.NoAgent++\n", "", C, "TestAReportNamingNoAgentIsCountedAndAttachedToNobody"),
 ("K4", "a link that was not followed leaves nothing open", SCAN,
  "whole = whole && reason == passedOver", "_ = reason", K, "TestAReportThatLeavesSomethingOpenIsNotAllPinned"),
 ("K5", "a report of nobody known is no gap", SCAN,
  "return r.Refused + r.NoAgent }", "return 0 }", C, "TestAReportThatLeavesSomethingOpenIsSaidAndIsNotAReadPlane"),
 ("K6", "a pin with content outside it is a pin", SCAN,
  "if state == model.SkillPinned && s.Uncovered > 0 {", "if false {", K, "TestAReportThatLeavesSomethingOpenIsNotAllPinned"),
 ("K7", "text of a report reaches the terminal as it is", TEXT,
  "\treturn strconv.QuoteToASCII(s)\n", "\treturn s\n", C, "TestAReportThatLeavesSomethingOpenIsSaidAndIsNotAReadPlane"),
 ("K8", "every refused report has a line on the terminal", SKILLCLI,
  "if i == skillNotes {\n\t\t\tfmt.Fprintf(os.Stderr, \"idryx: skills: and %d more\\n\", len(rep.Notes)-i)", "if false {\n\t\t\tfmt.Fprintf(os.Stderr, \"idryx: skills: and %d more\\n\", len(rep.Notes)-i)", C, "TestAReportThatLeavesSomethingOpenIsSaidAndIsNotAReadPlane"),
 ("K9", "a second load takes the skills of the first away unsaid", SKILLCLI,
  "if n > 1 {", "if false {", C, "TestTwoLoadsOfSkillsAreRefusedAndAGlobIsNot"),
 ("K10", "a skill that was taken away stays", GRAPH,
  "skills[in.ID] = append(skills[in.ID], in.Skills...)", "skills[in.ID] = append(append(skills[in.ID], s.ensure(in.ID).Skills...), in.Skills...)", G, "TestALoadOfSkillReportsIsTheWholeWordOnTheAgentsItNames"),
 ("K11", "an unpinned skill is no finding", TEXT,
  'return "not pinned"', 'return ""', D, UNPIN),
 ("K12", "a state of a later release passes for pinned", TEXT,
  'return "its state is not known"', 'return ""', D, UNPIN),
 ("K13", "a pin answers for a finding of medium", TEXT,
  "case s.MaxFinding >= SeverityMedium:", "case s.MaxFinding >= SeverityHigh:", D, UNPIN),
 ("K14", "a skill not read whole is pinned", TEXT,
  "case !s.Complete:", "case false:", D, UNPIN),
 ("K15", "a pin in a scan cut short is a pin", TEXT,
  "case !s.RunComplete:", "case false:", D, UNPIN),
 ("K16", "a privileged agent is as any other", OPEN,
  "if id.Privileged || id.HasAdmin() {", "if false {", D, CHANGED),
 ("K17", "an admin grant is no privilege", OPEN,
  "if id.Privileged || id.HasAdmin() {", "if id.Privileged {", D, CHANGED),
 ("K18", "a high finding in a changed skill changes nothing", OPEN,
  "if s.MaxFinding >= model.SeverityHigh {", "if false {", D, CHANGED),
 ("K19", "an unpinned skill is drift", DRIFT,
  "if s.State != model.SkillChanged {", "if s.State != model.SkillChanged && s.State != model.SkillUnpinned {", D, CHANGED),
 ("K20", "the name of a skill is in a finding as it is", OPEN,
  "model.Quoted(s.ID)", "s.ID", D, "TestTheNamesOfSkillsAreBoundedAndEscapedInAFinding"),
 ("K21", "a skill past the names shown is not told from another", OPEN,
  "members{more, all}", "more", D, "TestAnotherSkillIsAnotherFindingAndAnotherScanIsNot"),
 ("K22", "no report of skills is no gap", COVER,
  "Egress, MCP, Skills}", "Egress, MCP}", R, NOSCAN),
 ("K23", "an agent no report names was seen", COVER,
  "return e.described[p][id.ID] && len(id.Skills) > 0 &&", "return", R, NOSCAN),
 ("K24", "a scan of last month is one of today", COVER,
  " || !s.Current(e.at)", "", R, NOSCAN),
 ("K25", "the BOM leaves the digest out", DOC,
  'if s.Digest != "" {', 'if false {', B, BODY),
 ("K26", "a skill that is gone is part of the agent", BOM,
  "if s.State != model.SkillRemoved {", "if true {", B, BODY),
 ("K27", "a BOM of a scan cut short reads as all pinned", BOM,
  "case !s.Complete || !s.RunComplete:", "case !s.Complete:", B, NOTALL),
 ("K28", "a BOM with no report on skills says nothing of it", DOC,
  '\t\t\t{Name: "idryx:skills", Value: valueOr(a.SkillScan, SkillsNoReport)},\n', "", B, NOTALL),
 ("K29", "the name of a skill is in the BOM as it is", DOC,
  "name = strconv.QuoteToASCII(name)", "_ = strconv.QuoteToASCII", B, ONENAME),
 ("K30", "two skills of one name have one bom-ref", DOC,
  "if seen[s.ID]++; seen[s.ID] > 1 {", "if seen[s.ID]++; false {", B, ONENAME),
 ("K35", "a skills report makes its agent known", WORDS,
  'return strings.ToLower(source) != "skills" }', 'return true }', D, "TestASkillsReportDoesNotVouchForTheAgentItNames"),
 ("K36", "one report read twice is twice the skills", TEXT,
  "return slices.Compact(skills)", "return skills", K, "TestOneReportReadTwiceIsOneReport"),
 ("K37", "an older report takes a newer one's place", GRAPH,
  "if id := s.ensure(of); !olderScan(all, id.Skills) {", "if id := s.ensure(of); true {", G, "TestALoadOfSkillReportsIsTheWholeWordOnTheAgentsItNames"),
 ("K38", "an agent of an unfinished scan was seen", COVER,
  "return !s.RunComplete || !s.Complete || ", "return ", R, NOSCAN),
 ("K39", "a skill not read whole is in a whole scan", SCAN,
  "whole = whole && skill.Complete", "", K, "TestAReportThatLeavesSomethingOpenIsNotAllPinned"),
 ("K40", "a pin with a changed path is a pin", SCAN,
  "if state == model.SkillPinned && s.Changed > 0 {", "if false {", K, "TestAReportThatLeavesSomethingOpenIsNotAllPinned"),
 ("K41", "a member not known stands for a known one", SCAN,
  "err := exact(all, skillMembers, &e); err != nil {", "err := json.Unmarshal(raw, &e); err != nil {", K, "TestALaterReportOfV1IsReadAndNothingUnknownInItReadsAsClean"),
 ("K42", "a BOM of an old scan reads as one of today", BOM,
  "case scan == SkillsRead && !s.Current(now()):", "case false:", B, "TestABOMOfAnOldScanSaysThatItIsStale"),
 ("K43", "the table counts an open skill as pinned", DOC,
  'if s.State == model.SkillPinned && s.Open() == "" {', "if s.State == model.SkillPinned {", B, "TestTheTableCountsAsPinnedWhatNoFindingIsAbout"),
 ("K44", "the help of --planes forgets a plane", COVER,
  'return strings.ReplaceAll(planeList(required), " ", "")', 'return strings.ReplaceAll(planeList(required[:5]), " ", "")', C, "TestTheHelpOfPlanesNamesEveryOne"),
 ("K47", "a state not known is a pin", SCAN,
  "state = model.SkillUnknown", "state = model.SkillPinned", K, "TestALaterReportOfV1IsReadAndNothingUnknownInItReadsAsClean"),
 ("K48", "a severity not known is a small one", SCAN,
  "sev = model.SeverityHigh", "sev = model.SeverityLow", K, "TestALaterReportOfV1IsReadAndNothingUnknownInItReadsAsClean"),
 ("K49", "a reason not known leaves a skill whole", SCAN,
  "s.Complete = s.Complete && slices.Contains(unscanned, reason)", "_, _ = unscanned, reason", K, "TestALaterReportOfV1IsReadAndNothingUnknownInItReadsAsClean"),
 ("K50", "an unreadable skill may be whole", SCAN,
  "if id.Skills[i].State == model.SkillUnreadable {", "if false {", K, "TestALaterReportOfV1IsReadAndNothingUnknownInItReadsAsClean"),
]

LATEST = "TestRiskOverPostgresGoesByTheLatestLoadOfEachFile"
HALF = "TestALoadThatEndsHalfWayVouchesForNothing"
SAME = "TestRiskOverPostgresIsTheRiskFromTheFiles"
TURNS = "TestPgLoadsOfOneSourceFollowEachOther"

# Those of the Postgres record of what was loaded.
DB = [
 ("P1", "the database keeps whom an earlier load described", PG,
  "`DELETE FROM coverage_identities WHERE source = $1 AND file = $2`", "`DELETE FROM coverage_identities WHERE source = $1 AND file = $2 AND FALSE`", C, LATEST),
 ("P2", "a load in the database never ages", PG,
  "l.Age = time.Duration(seconds) * time.Second", "l.Age = time.Duration(seconds) * 0", C, LATEST),
 ("P3", "two files of one name are one in the database", CLI,
  "if abs, err := filepath.Abs(path); err == nil {\n\t\treturn abs\n\t}\n\treturn path", "return filepath.Base(path)", C, LATEST),
 ("P4", "a load of the bus records nothing", MAIN,
  "covered, err := beginCoverage(store, true, busLoads(*source, rep)...)", "covered, err := beginCoverage(store, true)", C, SAME),
 ("P5", "a load of an inventory records nothing", MAIN,
  "covered, err := beginCoverage(store, false, described(*source, fs.Arg(0), ids, rep.Malformed))", "covered, err := beginCoverage(store, false)", C, SAME),
 ("P6", "passports of a run over --db count for nothing", MAIN,
  "if err := loadPassports(snap, passports, read); err != nil {", "if err := loadPassports(snap, passports, nil); err != nil {", C,
  "TestRiskOverPostgresReadsPassportsGivenToTheRun"),
 ("P7", "nothing marks a file before its data is written", PG,
  "if err := w.put(ctx, marks, nil); err != nil {", "if err := w.put(ctx, marks[:0], nil); err != nil {", C, HALF),
 ("P8", "the mark keeps the word of the load before", PG,
  "marks[i] = CoverageLoad{Source: l.Source, File: l.File}", "marks[i] = l", C, HALF),
 ("P9", "loads of one source do not wait for each other", PG,
  "`SELECT pg_advisory_lock($1::int, hashtext($2))`", "`SELECT pg_advisory_lock_shared($1::int, hashtext($2))`", G, TURNS),
 ("P10", "the record and the graph are read at two moments", STORE,
  "\tstore, err := snapshot(ctx, tx)\n", "\tstore, err := s.Snapshot(ctx)\n", G, "TestPgCoverageAndSnapshotAreOneMoment"),
 ("P11", "an old export goes on vouching under its own name", PG,
  "query, args := `DELETE FROM coverage_loads WHERE source = $1 AND file <> ALL($2::text[])`", "query, args := `DELETE FROM coverage_loads WHERE FALSE AND source = $1 AND file <> ALL($2::text[])`", C, LATEST),
 ("P12", "a whole journal takes the place of a short one", PG,
  "AND name = $3 AND records > 0 AND refused = 0`", "AND name = $3`", C, LATEST),
 ("P13", "one stream of the bus takes the place of another", PG,
  "AND name = $3 AND records > 0", "AND name <> $3 || '?' AND records > 0", C, LATEST),
 ("P14", "the database does not say how new a journal is", PG,
  "l.Newest = newest.Time", "l.Newest = time.Now()", C, LATEST),
 ("P15", "a load that is on record goes on holding its sources", PG,
  "if err == nil {\n\t\tw.Close()\n\t}\n\treturn err", "return err", G, "TestPgARecordedLoadLetsItsOwnProcessLoadAgain"),
 ("P16", "a load waits for ever", PG,
  "context.WithTimeout(ctx, coverageWait)", "context.WithTimeout(ctx, 40*coverageWait)", G, "TestPgALoadDoesNotWaitForEver"),
 ("P17", "a closed load goes back to the pool with its lock", PG,
  "`SELECT pg_advisory_unlock_all()`", "`SELECT 1`", G, TURNS),
 ("P18", "a file's own name gives a source in the database", CLI,
  "silent = []string{named}", "silent = []string{filepath.Base(f.File)[:len(filepath.Base(f.File))-len(\".ndjson\")]}", C, "TestABusFileNamedAsAnInventoryLeavesItsRecordAlone"),
 ("K31", "Postgres keeps a skill that was taken away", STORE,
  '"DELETE FROM agent_skills WHERE identity_id = $1"', '"DELETE FROM agent_skills WHERE identity_id = $1 AND FALSE"', G, PGSKILLS),
 ("K32", "a load of another source clears the skills in Postgres", STORE,
  "if len(id.Skills) == 0 {\n\t\treturn nil\n", "if len(id.Skills) == 0 {\n\t\t_, err := tx.ExecContext(ctx, \"DELETE FROM agent_skills WHERE identity_id = $1\", id.ID)\n\t\treturn err\n", G, PGSKILLS),
 ("K33", "Postgres gives a scan another moment", STORE,
  "k.ScannedAt = k.ScannedAt.UTC()", "k.ScannedAt = k.ScannedAt.UTC().Truncate(time.Second)", G, PGSKILLS),
 ("K34", "Postgres does not know that a scan was cut short", STORE,
  "k.Complete, k.RunComplete, k.ScannedAt\n\t}", "k.Complete, false, k.ScannedAt\n\t}", G, PGSKILLS),
 ("K45", "Postgres lets an older report take a newer one's place", STORE,
  "if model.NewestScan(id.Skills).Before(held.Time) {", "if false {", G, PGSKILLS),
 ("K46", "an older report left out is not counted", SKILLCLI,
  "covered.Refuse(len(older))", "_ = older", C, "TestAnOlderSkillsReportIsRefusedAndTheFindingStays"),
]

args = sys.argv[1:]
everything = {m[0]: m for m in M + DB}
if args == ["db"]:
    todo = DB
elif args:
    unknown = set(args) - set(everything)
    if unknown:
        sys.exit(f"FAIL: no such mutant: {', '.join(sorted(unknown))}")
    todo = [everything[a] for a in args]
else:
    todo = M
tags = []
if any(m in DB for m in todo):
    if not os.environ.get("DATABASE_URL"):
        sys.exit("FAIL: these mutants need a database: set DATABASE_URL")
    tags = ["-tags", "integration"]

def test(pkg, name):
    r = subprocess.run(["go", "test", *tags, "-count=1", "-vet=off", "-timeout=120s", "-v",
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
        print(f"STALE      {mid}  {what}: its text occurs {src.count(old)} times in {path}")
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
    print(f"{verdict:<10} {mid}  {what}  ({name})", flush=True)

print(f"{len(todo) - bad} of {len(todo)} mutants killed")
sys.exit(1 if bad else 0)
PY
