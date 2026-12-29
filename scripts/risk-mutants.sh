#!/usr/bin/env bash
# The mutants of invariants 26 and 27, one risk level per agent: each one breaks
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
MAIN = "cmd/idryx/main.go"

R = "./internal/risk"
C = "./cmd/idryx"
D = "./internal/detect/detectors"
MODEL = "TestTheLevelAgreesWithTheReferenceModel"
SHORT = "TestAPlaneLessThanReadIsUnknownNeverBaseline"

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
  "if slices.Contains(out, p) {", "if slices.Contains(out, p) || p == MCP {", R, MODEL),
 ("R5", "a finding past its window stays", RULE,
  "if !a.Until.IsZero() && a.Until.Before(in.At) {", "if false && a.Until.Before(in.At) {", R,
  "TestAReasonEndsWhenItsWindowDoes"),
 ("R6", "a source that gave no record is read", COVER,
  "case s.records == 0:", "case s.records < 0:", R, SHORT),
 ("R7", "a stale source is read", COVER,
  "if l.Age > StaleAfter {", "if l.Age > 100*StaleAfter {", R, SHORT),
 ("R8", "refused records take nothing from a plane", COVER,
  "if !s.stale && s.refused > 0 {", "if !s.stale && s.refused < 0 {", R, SHORT),
 ("R9", "a plane is read on the word of any one of its sources", COVER,
  "case stale:\n\t\treturn Stale, why\n\tcase len(why) > 0:", "case stale && len(why) == loaded:\n\t\treturn Stale, why\n\tcase len(why) >= loaded:", R, SHORT),
 ("R10", "an inventory that lists others saw this agent", COVER,
  "return sources[name] != nil && sources[name].described[id.ID]", "return sources[name] != nil", R, SHORT),
 ("R11", "an agent no journal holds is seen", RULE,
  "case !observed(p.Plane, id, sources, in.At):", "case false && !observed(p.Plane, id, sources, in.At):", R, SHORT),
 ("R12", "an old event still shows the agent", COVER,
  "if age > SeenWithin || age < -time.Hour {", "if age < -time.Hour {", R, SHORT),
 ("R13", "an event dated ahead shows the agent", COVER,
  "if age > SeenWithin || age < -time.Hour {", "if age > SeenWithin {", R, SHORT),
 ("R14", "any producer's event is the spend firewall's", COVER,
  'return e.Source == "tokenfuse"', 'return e.Source != ""', R, SHORT),
 ("R15", "a bus line typed egress is the sensor's", COVER,
  'return e.Source == "scopyx" || e.Source == "" && e.Type == model.EventEgress', 'return e.Source == "scopyx" || e.Type == model.EventEgress', R, SHORT),
 ("R16", "a claimed subject has a level", RULE,
  "if !id.IsAgent() || ebpfcapture.IsClaimed(id.ID) {", "if !id.IsAgent() {", R,
  "TestAClaimedSubjectHasNoLevelAndMovesNone"),
 ("R17", "a lower bound is not said", RULE,
  "row.AtLeast = true", "row.AtLeast = false", R, "TestAGapMakesAHigherLevelALowerBound"),
 ("R18", "a finding of a window hides one of the record", RULE,
  "if !lasting[k] {", "if !lasting[k] || !until[k].IsZero() {", R, "TestAReasonEndsWhenItsWindowDoes"),
 ("R19", "a detector changes class", CLASSES,
  '"excessive_agency":         {Reach,', '"excessive_agency":         {Behaviour,', R, MODEL),
 ("R20", "low findings are reasons", RULE,
  "if k.severity >= model.SeverityMedium {", "if k.severity >= model.SeverityLow {", R, "TestReasonsAreExactAndOrdered"),
 ("R21", "rows stand in the order of the graph alone", RULE,
  "if a.Level != b.Level {", "if false && a.Level != b.Level {", R, "TestTheRowsAreOrderedByLevelThenName"),
 ("R22", "a source is as old as its oldest file", COVER,
  "if l.Age > StaleAfter {\n\t\t\tcontinue\n\t\t}\n\t\ts.stale = false", "if l.Age > StaleAfter {\n\t\t\ts.stale = true\n\t\t\tcontinue\n\t\t}\n\t\ts.stale = false", R,
  "TestSeveralFilesOfOneSourceAreOneRead"),
 ("C1", "a file not read to its end refused nothing", CLI,
  "File: fileKey(file), Refused: 1", "File: fileKey(file)", C, "TestBusLoadsOfAnEmptyAndAnUnreadFile"),
 ("C2", "a refused bus line is not counted", CLI,
  "Records: f.Lines - f.Refused, Refused: f.Refused", "Records: f.Lines - f.Refused", C,
  "TestAFileThatReadsShortLeavesNoBaseline"),
 ("C3", "a refused egress record is not counted", MAIN,
  "Records: len(events), Refused: rep.Malformed})\n\treportIngest(spec.Source", "Records: len(events)})\n\treportIngest(spec.Source", C,
  "TestAFileThatReadsShortLeavesNoBaseline"),
 ("C4", "the environment's planes are not read", CLI,
  "from, counted = riskPlanesEnv, os.Getenv(riskPlanesEnv)", "from, counted = riskPlanesEnv, \"\"", C,
  "TestRiskPlanesComeFromTheFlagThenTheEnvironment"),
 ("D1", "a threshold finding lasts as long as its newest event", EXFIL,
  "nthNewest(counted, dlpBlockThreshold)", "nthNewest(counted, 1)", D, "TestWindowedFindingsSayWhenTheyEnd"),
 ("D2", "a windowed finding lasts as long as the record", TAINT,
  "\t\t\tUntil:      newest.Add(taintBlockWindow),\n", "", D,
  "TestWindowedFindingsSayWhenTheyEnd"),
]

# Those of the Postgres record of what was loaded.
DB = [
 ("P1", "the database keeps whom an earlier load described", PG,
  "`DELETE FROM coverage_identities WHERE source = $1 AND file = $2`", "`DELETE FROM coverage_identities WHERE source = $1 AND file = $2 AND FALSE`", C,
  "TestRiskOverPostgresGoesByTheLatestLoadOfEachFile"),
 ("P2", "a load in the database never ages", PG,
  "l.Age = time.Duration(seconds) * time.Second", "l.Age = time.Duration(seconds) * 0", C,
  "TestRiskOverPostgresGoesByTheLatestLoadOfEachFile"),
 ("P3", "two files of one name are one in the database", CLI,
  "if abs, err := filepath.Abs(path); err == nil {\n\t\treturn abs\n\t}\n\treturn path", "return filepath.Base(path)", C,
  "TestRiskOverPostgresGoesByTheLatestLoadOfEachFile"),
 ("P4", "a load of the bus records nothing", MAIN,
  "if err := recordCoverage(store, busLoads(*source, rep)...); err != nil {", "if err := recordCoverage(store); err != nil {", C,
  "TestRiskOverPostgresIsTheRiskFromTheFiles"),
 ("P5", "a load of an inventory records nothing", MAIN,
  "if err := recordCoverage(store, described(*source, fs.Arg(0), ids, rep.Malformed)); err != nil {", "if err := recordCoverage(store); err != nil {", C,
  "TestRiskOverPostgresIsTheRiskFromTheFiles"),
 ("P6", "passports of a run over --db count for nothing", MAIN,
  "if err := loadPassports(snap, passports, read); err != nil {", "if err := loadPassports(snap, passports, nil); err != nil {", C,
  "TestRiskOverPostgresReadsPassportsGivenToTheRun"),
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
