#!/usr/bin/env bash
# The mutants of invariant 24, `detect --every`: each one breaks one promise of
# the loop, and each must be caught by the test named beside it, failing on its
# assertions. A build failure or a panic does not count. The named tests run
# first against the unchanged tree and must pass there, so a red result means
# the mutant and not the tree.
#
#   scripts/detect-every-mutants.sh            every mutant
#   scripts/detect-every-mutants.sh V3 V7      the ones named
#
# A mutant replaces one exact piece of source text that must occur exactly once,
# so a refactor that moves it makes this script fail instead of measuring
# nothing. Every file is restored from memory after each mutant.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import re, subprocess, sys

EVERY = "cmd/idryx/every.go"
CLI = "./cmd/idryx"

M = [
 # id, what the mutant does, text, replacement, killing test
 ("V1", "an interval under ten minutes is taken",
  "d < minEvery ||", "d < minEvery/2 ||", "TestEveryRefusesAnIntervalOutsideTheRange"),
 ("V2", "an interval over a week is taken",
  "d > maxEvery)", "d > 5*maxEvery)", "TestEveryRefusesAnIntervalOutsideTheRange"),
 ("V3", "a finding is delivered again every pass",
  "!ok || a.Severity > held", "!ok || a.Severity >= held", "TestEveryDeliversAFindingToEachSinkOnce"),
 ("V4", "a failed delivery counts as made",
  "failed[fingerprint(a)] = true\n\t\t\t}", "failed[fingerprint(a)] = false\n\t\t\t}",
  "TestEveryRetriesAFailedSinkAndOnlyThatSink"),
 ("V5", "a journal line that failed counts as written",
  "failed[fingerprint(a)] = true\n\t\t\tif first == nil {", "failed[fingerprint(a)] = false\n\t\t\tif first == nil {",
  "TestEveryALineNotWrittenStaysDue"),
 ("V6", "a finding that went away is remembered for good",
  "next := ledger{}\n", "next := l\n\tif next == nil {\n\t\tnext = ledger{}\n\t}\n",
  "TestEveryDeliversAFindingThatWentAwayAndCameBack"),
 ("V7", "a finding whose severity rose is not delivered",
  "!ok || a.Severity > held", "!ok || (false && a.Severity > held)", "TestEveryDeliversAgainWhenSeverityRises"),
 ("V8", "a pass starts while the one before it runs",
  "\t\t\tpass(ctx)\n\t\t}()", "\t\t\tgo pass(ctx)\n\t\t}()", "TestEveryNeverRunsTwoPassesAtOnce"),
 ("V9", "the interval is counted from the end of a pass",
  "wait := max(start.Add(every).Sub(clock.Now()), 0)", "wait := max(start.Sub(start)+every, 0)",
  "TestEveryWaitsWhatThePassLeftOfTheInterval"),
 ("V10", "a first pass that fails ends the run",
  "\tctx, stop := detectSignals()\n",
  "\tif _, err := buildGraph(run.source, run.privileged, run.path, run.db, run.ctPath, run.auditPath, run.passports, run.loads); err != nil {\n\t\treturn err\n\t}\n\tctx, stop := detectSignals()\n",
  "TestEveryAFirstPassWithNoDatabaseDoesNotEndTheRun"),
 ("V11", "a failed pass forgets what was delivered",
  "\t\t\tr.failed(err)\n\t\t}\n\t\treturn", "\t\t\tr.failed(err)\n\t\t\tr.ledgers = map[string]ledger{}\n\t\t}\n\t\treturn",
  "TestEveryAFailedPassForgetsNothing"),
 ("V12", "a signal ends the run with an error",
  "\"idryx: stopped on a signal\")\n\treturn nil", "\"idryx: stopped on a signal\")\n\treturn ctx.Err()",
  "TestEveryASignalBetweenPassesEndsTheRunWithoutAnError"),
 ("V13", "a hung pass is left without closing the journal",
  "\t\t\t\tabandon()\n", "\t\t\t\t_ = abandon\n", "TestEveryASignalDuringAPassIsBounded"),
 ("V14", "a journal line may begin after the journal was closed",
  "if g.closed {", "if g.closed && false {", "TestEveryAnAbandonedPassWritesNoFurtherLine"),
 ("V15", "a pass told to stop still delivers",
  "if ctx.Err() != nil {\n\t\treturn\n\t}\n\tif o.format",
  "if false && ctx.Err() != nil {\n\t\treturn\n\t}\n\tif o.format",
  "TestEveryASignalBeforeDeliverySendsNothing"),
 ("V16", "two events at two times are one finding",
  "if eventTimed[a.Detector] {", "if false && eventTimed[a.Detector] {", "TestEveryDifferentFindingsStayApart"),
 ("V17", "a count that grew makes a new finding",
  "`|\\b[a-z_]+=\\d+`)", "`|\\b[a-z_]+:\\d+`)", "TestEveryAGrownFigureIsTheSameFinding"),
 ("V18", "every number is blanked, so two addresses are one finding",
  "grownFigures.ReplaceAllStringFunc(", "regexp.MustCompile(`[0-9.]+`).ReplaceAllStringFunc(",
  "TestEveryDifferentFindingsStayApart"),
]

wanted = set(sys.argv[1:])
unknown = wanted - {m[0] for m in M}
if unknown:
    sys.exit(f"FAIL: no such mutant: {', '.join(sorted(unknown))}")
todo = [m for m in M if not wanted or m[0] in wanted]

def test(name):
    r = subprocess.run(["go", "test", "-count=1", "-vet=off", "-timeout=120s", "-v",
                        "-run", f"^{name}$", CLI], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

for name in sorted({m[4] for m in todo}):
    rc, out = test(name)
    if rc != 0 or f"--- PASS: {name} " not in out:
        print(out[-3000:])
        sys.exit(f"FAIL: {name} does not pass on the unchanged tree, so no mutant can be judged by it")

bad = 0
for mid, what, old, new, name in todo:
    src = open(EVERY).read()
    if src.count(old) != 1:
        print(f"STALE     {mid}  {what}: its text occurs {src.count(old)} times in {EVERY}")
        bad += 1
        continue
    try:
        open(EVERY, "w").write(src.replace(old, new))
        rc, out = test(name)
    finally:
        open(EVERY, "w").write(src)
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
