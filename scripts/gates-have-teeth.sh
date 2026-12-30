#!/usr/bin/env bash
# Checks that the gates in `scripts/` still FAIL on the faults they exist to
# catch, still PASS on what they must not catch, and REFUSE to report success
# when they measured nothing at all.
#
# WHY THE THIRD ONE IS HERE
#
# A correction first, because this header was wrong about its sibling. It said
# tokenfuse's version of this script does not assert the third property. It
# does, on four cases, and had before this one was written. What was true is
# that tokenfuse's HEADER documents only two, which is how the claim survived a
# reading: the prose there agreed with me and the code did not. Checked on
# 2026-08-09 by reading that file rather than remembering it, and now covered
# there on seven cases across all eight of its gates.
#
# Over 8-9 August 2026 one mistake was made nine times in this repository's
# tooling, and never once in the product code: a check that cannot tell "did not
# fail" from "did not run". Twice it accused working code.
#
#   - A mutation removed a branch, left an import unused, the package stopped
#     compiling, the test never ran, and a grep for FAIL read that silence as a
#     pass. Three times.
#   - A mutation searched for text the code did not contain, changed nothing,
#     tests passed against CORRECT code, and the harness printed "THE MUTATION
#     PASSED. The test proves nothing", blaming a test that worked.
#   - A live run printed two "must be 0" lines that were empty rather than zero,
#     because they read a field name that does not exist. Empty and zero look
#     identical.
#   - And in the very script written to fix that, twenty lines below the fix,
#     two sections printed nothing because a helper taking one argument was
#     called with a flag.
#
# The lesson is not "be careful". Being careful failed nine times. What survived
# every one of those oversights were the steps carrying an explicit comparison
# and a non-zero exit. What broke every time were the lines that only printed.
#
# So this harness asserts three things per gate where each applies: it fails on
# a real fault, it does not fail on a non-fault, and when its subject is taken
# away it says so instead of reporting OK.
#
# HOW IT MUTATES WITHOUT LEAVING A MESS
#
# It edits tracked files in place, so it refuses to start unless the tree is
# clean, restores with `git checkout` after every case, restores again from a
# trap on any exit path including a kill, and asserts the tree is clean before
# reporting success.
#
#
# A GATE THAT IS ALREADY FAILING CANNOT BE JUDGED
#
# No case proves anything if the gate was already failing before the mutation.
# So every case runs the gate on the UNMUTATED tree first and reports
# UNJUDGEABLE. Found on 2026-08-09 in it-rat, where one gate was legitimately
# red and a case against it would have been indistinguishable from a working
# one.
#
# It covered only the fail-cases at first, which left the mirror of the same
# bug: on a red gate a pass-case reports OVEREAGER, "the gate failed on
# something it must not catch", and sends the reader to look at a harmless
# mutation. The verdict was being given without the predicate it depends on.
#
# A MUTATION THAT DID NOT APPLY PROVES NOTHING
#
# Every edit asserts it changed the file. A case whose edit applied nothing is a
# failure here, not a pass. That is the second bullet above, and it is the one
# that sent a whole run chasing a working test.
#
# WHAT IT FOUND, AND WHAT THAT MEANS
#
# No hole in any of the five gates. Two of the thirteen cases had to be
# rewritten because the MUTATION was wrong, not the gate: one searched for an
# asset name the workflow spells differently, and one removed a build tag from
# a file also named *_linux.go, where the suffix constrains the build on its
# own and a green result was correct. Both were caught here rather than
# recorded as findings, which is the whole point of asserting that an edit
# applied.
#
# A ratchet is supposed to find nothing on the day it is installed. It is here
# so the next edit to a gate cannot quietly remove its teeth.
#
# WHAT IT CANNOT DO
#
# It cannot test itself, and nothing watches this script fail. It proves each
# gate catches the faults named here, not every fault of that kind.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

if [ -n "$(git status --porcelain)" ]; then
	printf 'this script mutates tracked files, so it needs a clean tree.\n'
	printf 'commit or stash first; it restores with `git checkout` and cannot\n'
	printf 'tell your edits from its own.\n'
	exit 1
fi

restore() { git checkout -- . 2>/dev/null; }
baseline_dir="$(mktemp -d)"

# One trap for both, because a second `trap ... EXIT` REPLACES the first
# rather than adding to it. Writing them separately disarmed `restore` on
# every interrupt path, which would leave a mutated tree behind on Ctrl-C.
cleanup() {
	restore
	rm -rf "$baseline_dir"
}
trap cleanup EXIT INT TERM


failures=0
cases=0
skipped_toolchain=0
skipped_database=0

# An optional name filter, so one gate's cases can be run on their own. This
# exists for object-matches-its-source.sh, whose cases need clang, llvm-strip
# and libbpf's headers: those live in ci.yml's `ebpf` job, and that job checks
# out shallow, which the diagram cases cannot survive (they compare the commit
# that last touched each SVG with the one that touched its PNG, and on a shallow
# clone both are HEAD). So the `ebpf` job runs `gates-have-teeth.sh
# object-matches-its-source` rather than the whole suite twice.
FILTER="${1:-}"

# Whether this machine can compile a BPF object at all. Checked explicitly
# rather than left to the gate's own refusal: without a toolchain that gate
# correctly reports that it measured nothing, every case against it would come
# back UNJUDGEABLE, and a harness reporting four failures on a machine that is
# simply a laptop teaches everyone to ignore it.
#
# THE LAST CLAUSE IS THE ONE THAT MATTERS, and it is not decoration. GitHub's
# ubuntu-24.04 image ships clang 18 already, and does NOT ship libbpf-dev. So
# `command -v clang` plus a version match is true in the `build` job, where the
# <bpf/bpf_helpers.h> that connect.c includes does not exist: the gate would
# refuse for a perfectly good reason, its baseline would be red, and all four
# cases would report UNJUDGEABLE in a job that never intended to run them.
# Asking whether a minimal BPF translation unit COMPILES is the same question
# the cases actually need, and costs a quarter of a second.
#
# The probe uses connect.c's OWN include chain, vmlinux.h before
# <bpf/bpf_helpers.h>, and that order is not decoration. bpf_helpers.h does not
# define __u32 and __u64; vmlinux.h does. A first version of this probe included
# only bpf_helpers.h, failed with "unknown type name '__u64'" on a machine with
# a perfectly good toolchain, and reported all four cases as NOT RUN in the one
# job that exists to run them. A detector that answers "no" everywhere is not a
# conservative detector, it is a broken one.
# IT MUST ASK ABOUT THE COMPILER THE GATE WILL ACTUALLY USE. ci.yml installs
# `clang-18` and names it to bpf2go through $BPF2GO_CC, and nothing guarantees an
# unversioned `clang` exists beside it. A first version of this probe hard-coded
# the name: on GitHub's runner the gate itself passed, this harness then found no
# `clang`, reported all four cases NOT RUN, and the zero-case guard below failed
# the job. Two places naming one compiler is how they disagree, so there is one.
#
# The pinned version is read out of the gate itself for the same reason. A second
# copy of "18" here would be a pin nobody moves when the real one moves.
probe_cc="${BPF2GO_CC:-clang}"
probe_strip="${BPF2GO_STRIP:-llvm-strip}"
probe_pin="$(sed -n 's/^EXPECTED_CLANG="\([^"]*\)".*/\1/p' scripts/object-matches-its-source.sh | head -1)"
if [ -z "$probe_pin" ]; then
	printf 'FAIL: could not read EXPECTED_CLANG out of scripts/object-matches-its-source.sh,\n'
	printf '      so this harness cannot tell whether a machine has the compiler that\n'
	printf '      gate is pinned to, and would silently treat every machine as lacking it.\n'
	exit 1
fi

have_bpf_toolchain=0
if command -v "$probe_cc" >/dev/null 2>&1 && command -v "$probe_strip" >/dev/null 2>&1 &&
	grep -qF "clang version $probe_pin" <<<"$("$probe_cc" --version 2>/dev/null)" &&
	printf '#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\nchar _l[] SEC("license") = "GPL";\n' |
	"$probe_cc" -target bpf -O2 -c -x c - -I internal/ebpfcapture/bpf -o /dev/null >/dev/null 2>&1; then
	have_bpf_toolchain=1
fi

# run_case <name> <expect: fail|pass> <gate> <python edit> [required output]
#
# The optional needle separates "it failed" from "it failed for the reason this
# case is about". Without it, a case expecting failure is satisfied by any
# failure, including one this harness caused itself.
run_case() {
	local name="$1" expect="$2" gate="$3" edit="$4" needle="${5:-}"

	if [ -n "$FILTER" ] && ! grep -qF -- "$FILTER" <<<"$name"; then
		return
	fi

	cases=$((cases + 1))

	# The baseline applies to EVERY case, not only the ones expecting a failure.
	# It was `fail`-only until 2026-08-09, which left the mirror of the bug it was
	# written for: on a gate that is already red, a `pass` case reports OVEREAGER,
	# "the gate failed on something it must not catch", and sends the reader to
	# look at a harmless mutation while the gate was failing without it. Neither
	# verdict means anything on a red gate, so neither is given.
	skip_baseline=0
	if [ "$expect" = fail_env ]; then
		# `fail` with the baseline skipped, for cases whose fault IS the command
		# rather than a mutation: red before and after is the point there.
		expect=fail
		skip_baseline=1
	fi

	if [ "$skip_baseline" = 0 ]; then
		local key base_out
		key="$baseline_dir/$(printf '%s' "$gate" | cksum | tr -d ' ')"
		if [ ! -f "$key" ]; then
			if eval "$gate" >/dev/null 2>&1; then printf 'green' >"$key"; else printf 'red' >"$key"; fi
		fi
		base_out="$(cat "$key")"
		if [ "$base_out" = red ]; then
			printf 'UNJUDGEABLE  %s\n             the gate is already failing on a clean tree, so neither a\n             failure nor a pass after the mutation would prove anything\n' "$name"
			failures=$((failures + 1))
			return
		fi
	fi

	if ! python3 -c "$edit"; then
		printf 'BROKEN  %s\n        its mutation did not apply, so this case proved nothing\n' "$name"
		failures=$((failures + 1))
		restore
		return
	fi

	local out rc
	out=$(eval "$gate" 2>&1)
	rc=$?
	restore

	# Exit code first, then wording. Checking the needle before the expectation
	# turns "it did not fail at all" into "it failed for the wrong reason",
	# which sends the reader to look at prose when the gate is toothless.
	if [ "$expect" = fail ] && [ "$rc" -ne 0 ] && [ -n "$needle" ] &&
		! grep -qF -- "$needle" <<<"$out"; then
		printf 'WRONG REASON  %s\n              it failed, but not saying: %s\n' "$name" "$needle"
		failures=$((failures + 1))
		return
	fi
	if [ "$expect" = fail ] && [ "$rc" -eq 0 ]; then
		printf 'TOOTHLESS  %s\n           the gate passed on a fault it exists to catch\n' "$name"
		failures=$((failures + 1))
	elif [ "$expect" = pass ] && [ "$rc" -ne 0 ]; then
		printf 'OVEREAGER  %s\n           the gate failed on something it must not catch\n' "$name"
		failures=$((failures + 1))
		printf '%s\n' "$out" | head -4 | sed 's/^/           /'
	else
		printf 'ok  %-56s (%s)\n' "$name" "$expect"
	fi
}

py() { printf 'def edit(p, a, b):\n    s = open(p).read()\n    assert a in s, "pattern not found in " + p\n    open(p, "w").write(s.replace(a, b, 1))\n%s\n' "$1"; }

# The same, for cases that cannot run without a compiler that emits BPF. A
# machine without one records the case as NOT RUN and names the job that runs
# it, which is a different statement from a pass and is printed as one. The
# distinction is the whole subject of this file, so it would be a poor place to
# let a skip wear a pass's clothes.
run_case_bpf() {
	if [ "$have_bpf_toolchain" = 1 ]; then
		run_case "$@"
		return
	fi
	if [ -n "$FILTER" ] && ! grep -qF -- "$FILTER" <<<"$1"; then
		return
	fi
	skipped_toolchain=$((skipped_toolchain + 1))
	# Names what was looked for, not just that something was missing: the first
	# time this printed, the answer was that it had looked for the wrong
	# compiler, and the message gave a reader no way to see that.
	printf 'NOT RUN  %s\n         looked for %s (clang %s) and %s with libbpf headers;\n         ci.yml runs it in the `ebpf` job\n' \
		"$1" "$probe_cc" "$probe_pin" "$probe_strip"
}

# The same again, for cases that cannot run without a Postgres. Their gate
# refuses to start without one, so they would all come back UNJUDGEABLE.
run_case_db() {
	if [ -n "${DATABASE_URL:-}" ]; then
		run_case "$@"
		return
	fi
	if [ -n "$FILTER" ] && ! grep -qF -- "$FILTER" <<<"$1"; then
		return
	fi
	skipped_database=$((skipped_database + 1))
	printf 'NOT RUN  %s\n         DATABASE_URL is not set; ci.yml runs it in the `integration` job\n' "$1"
}

echo "=== faults each gate must catch ==="

run_case "readme-numbers: a stale test badge" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"tests-(\d+)-brightgreen", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "tests-%d-brightgreen" % (int(m.group(1))+7), 1))')" \
	"badge"

run_case "detectors-complete: a detector nobody registered" fail \
	'./scripts/detectors-complete.sh' \
	"$(py 'edit("cmd/idryx/main.go", "detectors.NewBeaconing(),", "")')" \
	"NewBeaconing is defined but never registered"

run_case "detectors-complete: a detector with no class" fail \
	'./scripts/detectors-complete.sh' \
	"$(py 'import re
p = "internal/risk/classes.go"
s = open(p).read()
n, c = re.subn(r"\t\"beaconing\":[^\n]*\n", "", s)
assert c == 1
open(p, "w").write(n)')" \
	"beaconing has no class and source plane"

run_case "detectors-complete: a detector with no source plane" fail \
	'./scripts/detectors-complete.sh' \
	"$(py 'import re
p = "internal/risk/classes.go"
s = open(p).read()
n, c = re.subn(r"(\"beaconing\":[^\n]*\[\]Plane\{)[A-Za-z]+", r"\1", s)
assert c == 1
open(p, "w").write(n)')" \
	"beaconing has no class and source plane"

run_case "detectors-complete: a class for a detector that is not there" fail \
	'./scripts/detectors-complete.sh' \
	"$(py 'edit("internal/risk/classes.go", "\"beaconing\":", "\"beacons\":")')" \
	"and no detector has that name"

run_case "detectors-complete: a plane no level waits for and no list names" fail \
	'./scripts/detectors-complete.sh' \
	"$(py 'edit("internal/risk/planes.go", "var unwaited = []Plane{SignIn}", "var unwaited = []Plane{}")')" \
	"the plane SignIn, which no level waits for"

run_case "detectors-complete: a plane with no source" fail \
	'./scripts/detectors-complete.sh' \
	"$(py 'edit("internal/risk/planes.go", "	MCP:           {\"mcp\"},\n", "")')" \
	"the plane MCP has no source"

run_case "diagrams: a stale headline count" fail \
	'./scripts/diagrams-match-detectors.sh' \
	"$(py 'import re
s = open("docs/detectors.svg").read()
m = re.search(r"(\d+) deterministic detectors", s)
assert m, "no count in detectors.svg"
open("docs/detectors.svg","w").write(s.replace(m.group(0), "%d deterministic detectors" % (int(m.group(1))-6), 1))')" \
	"detectors"

run_case "diagrams: a correct headline over a stale breakdown" fail \
	'./scripts/diagrams-match-detectors.sh' \
	"$(py 'import re
s = open("docs/architecture.svg").read()
m = re.search(r"agents/AI x(\d+)", s)
assert m, "no per-family breakdown in architecture.svg"
open("docs/architecture.svg","w").write(s.replace(m.group(0), "agents/AI x%d" % (int(m.group(1))-3), 1))')" \
	"one picture, two answers"

run_case "ebpf-optional: the OS constraint lost from a generated file" fail \
	'./scripts/ebpf-optional.sh' \
	"$(py 'edit("internal/ebpfcapture/bpf_x86_bpfel.go", "//go:build linux && amd64", "//go:build amd64")')" \
	"cilium/ebpf packages"

run_case "reproducible-build: a version back in the asset name" fail \
	'./scripts/reproducible-build.sh' \
	"$(py 'edit(".github/workflows/release.yml", "out=\"idryx_", "out=\"idryx_${VERSION}_")')" \
	"VERSION"

run_case_bpf "object-matches-its-source: connect.c edited, object not regenerated" fail \
	'./scripts/object-matches-its-source.sh' \
	"$(py 'edit("internal/ebpfcapture/bpf/connect.c", "__uint(max_entries, 256 * 1024);", "__uint(max_entries, 512 * 1024);")')" \
	"not what the committed C compiles to"

echo
echo "=== and what they must NOT catch ==="

run_case "diagrams: prose edited around the count" pass \
	'./scripts/diagrams-match-detectors.sh' \
	"$(py 'edit("README.md", "## What it does", "## What it does\n\n<!-- a harmless prose edit -->")')"

run_case "detectors-complete: a comment added beside the registry" pass \
	'./scripts/detectors-complete.sh' \
	"$(py 'edit("cmd/idryx/main.go", "detectors.NewBeaconing(),", "// a harmless comment\n\t\tdetectors.NewBeaconing(),")')"

# Deliberately an edit on the GO side, not a comment in connect.c. Under `-g`
# the compiled object carries BTF line information, so editing even a comment in
# the C genuinely changes the bytes and the object genuinely does need
# regenerating. This case exists to prove the gate is not simply always red,
# which is what a pass-case is for.
run_case_bpf "object-matches-its-source: prose edited on the Go side of the sensor" pass \
	'./scripts/object-matches-its-source.sh' \
	"$(py 'edit("internal/ebpfcapture/capture_linux.go", "// Options configures Run.", "// Options configures Run. A harmless prose edit.")')"

echo
echo "=== and the one this repository learned the hard way ==="
echo "    a gate whose subject is gone must SAY so, not report OK on nothing"

run_case "detectors-complete: no detectors to find" fail \
	'./scripts/detectors-complete.sh' \
	"$(py 'import re, pathlib
p = pathlib.Path("internal/detect/detectors/beaconing.go")
s = p.read_text()
# take every constructor out of the package: the gate must notice it is
# measuring an empty set rather than congratulating it
import glob
for f in glob.glob("internal/detect/detectors/*.go"):
    if f.endswith("_test.go"):
        continue
    t = open(f).read()
    open(f, "w").write(re.sub(r"^func New[A-Za-z]+\(\)", "func disabled_New()", t, flags=re.M))
')" \
	"measured nothing"

run_case "diagrams: no detector names to count" fail \
	'./scripts/diagrams-match-detectors.sh' \
	"$(py 'import re, glob
for f in glob.glob("internal/detect/detectors/*.go"):
    if f.endswith("_test.go"):
        continue
    t = open(f).read()
    open(f, "w").write(re.sub(r"Name\(\) string \{ return \"[a-z_]+\"", "Name() string { return \"\"", t))
')" \
	"measured nothing"

run_case "reproducible-build: no asset name left to read" fail \
	'./scripts/reproducible-build.sh' \
	"$(py 'edit(".github/workflows/release.yml", "out=\"idryx_", "unused=\"idryx_")')" \
	"A missing subject is not a pass"

run_case "readme-numbers: no badge left to check" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"!\[[^]]*\]\(https://img.shields.io/badge/tests-\d+-brightgreen[^)]*\)", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "", 1))')" \
	"nothing to compare against"

run_case_bpf "object-matches-its-source: no committed object left to compare" fail \
	'./scripts/object-matches-its-source.sh' \
	"$(py 'import os
os.remove("internal/ebpfcapture/bpf_x86_bpfel.o")')" \
	"measured nothing"

# The pin itself, which is the part of that gate most easily removed by somebody
# tidying up. clang changes its output between versions (measured 2026-09-09:
# 18.1.3 drops two redundant register initialisations the committed object
# carried), so a comparison made with an unpinned compiler answers a different
# question and must refuse rather than report OK. `fail_env` because the fault is
# the command, not a mutation: nothing is edited, and the edit below only asserts
# the case is meaningful.
run_case_bpf "object-matches-its-source: a compiler that is not the pinned one" fail_env \
	'BPF2GO_CC=python3 ./scripts/object-matches-its-source.sh' \
	"$(py 'import re, subprocess
r = subprocess.run(["python3", "--version"], capture_output=True, text=True)
m = re.search(r"[0-9]+\.[0-9]+\.[0-9]+", r.stdout + r.stderr)
assert m, "python3 reports no version, so it cannot stand in for a wrong compiler"
assert not m.group(0).startswith("18."), "python3 reports 18.x, the pinned clang version, so this case proves nothing"')" \
	"was built with clang"

run_case "ebpf-optional: nothing pulling in cilium on linux either" fail \
	'./scripts/ebpf-optional.sh' \
	"$(py 'for f in ["internal/ebpfcapture/capture_linux.go",
          "internal/ebpfcapture/bpf_x86_bpfel.go",
          "internal/ebpfcapture/bpf_arm64_bpfel.go"]:
    t = open(f).read()
    i = t.index("//go:build ")
    j = t.index(chr(10), i)
    assert "linux" in t[i:j], "no linux constraint in " + f
    open(f, "w").write(t[:i] + "//go:build never_built" + t[j:])')" \
	"pulls in NO cilium/ebpf packages"

# --- the compatibility surface (invariant 16) ------------------------------
# A frozen name that leaves the code must be red; an additive route must not
# be; the manifest, a file it names and the rendered human form are all
# subjects whose absence or drift is a finding rather than a pass.
echo
echo "=== compat-surface: the promised surface is in the code ==="

run_case "compat-surface: a frozen route renamed in the router" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("internal/server/server.go", "\"/api/alerts\"", "\"/api/alert\"")')" \
	"/api/alerts"

run_case "compat-surface: a frozen environment name gone from the reader" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("cmd/idryx/main.go", "\"IDRYX_TRUST_DOMAIN\"", "\"IDRYX_TRUSTDOMAIN\"")')" \
	"IDRYX_TRUST_DOMAIN"

run_case "compat-surface: an exit code that moved" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("cmd/idryx/main.go", "const exitSinkDelivery = 3", "const exitSinkDelivery = 4")')" \
	"exitSinkDelivery=3"

run_case "compat-surface: COMPATIBILITY.md edited by hand" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("COMPATIBILITY.md", "## Frozen", "## Frozen (edited by hand)")')" \
	"COMPATIBILITY.md"

run_case "compat-surface: a route added, which is additive" pass \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("internal/server/server.go", "\tmux.HandleFunc(\"/healthz\"", "\tmux.HandleFunc(\"/api/added\", s.handleAlerts)\n\tmux.HandleFunc(\"/healthz\"")')"

run_case "compat-surface: the manifest gone, so it measured nothing" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'import os
os.remove("compat/1.0.json")')" \
	"measured nothing"

run_case "compat-surface: a file the manifest names gone, so it measured nothing" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'import os
os.remove("internal/server/server.go")')" \
	"measured nothing"

# --- the scenarios (invariant 17) -----------------------------------------
# features/ holds what the owner asked for as Given / When / Then, and this gate
# is what keeps each scenario pointing at a test that exists. A binding to a
# renamed test, a scenario with no binding, and a features/ directory that has
# gone must all be red; prose edited inside a scenario must not be.
echo
echo "=== features-are-bound: every scenario names a test that exists ==="

run_case "features-are-bound: a scenario bound to a test that is gone" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/source-must-match-its-stream.feature", "# @test:TestARefusalIsReportedAndNeverFatal", "# @test:TestARefusalIsReportedAndNeverFatalRenamed")')" \
	"no such test exists"

run_case "features-are-bound: a scenario with no binding" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/source-must-match-its-stream.feature", "  # @test:TestARefusalIsReportedAndNeverFatal\n", "")')" \
	"binding(s)"

run_case "features-are-bound: prose edited inside a scenario" pass \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/source-must-match-its-stream.feature", "Given tokenfuse.ndjson holds a line claiming wardryx", "Given tokenfuse.ndjson holds one line claiming wardryx (a harmless prose edit)")')"

# Every feature file goes, not one named file: the case means "no scenario left
# in features/", and a second feature file (added after this case was written)
# would otherwise keep scenarios alive and turn the gate's silence into a pass.
run_case "features-are-bound: no scenario left, so it measured nothing" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'import glob, os
for f in glob.glob("features/*.feature"):
    os.remove(f)')" \
	"measured nothing"

# --- the usage report's names (invariant 19) --------------------------------

echo
echo "=== usage-gaps-complete: every name the report can print is in the code and the README ==="

run_case "usage-gaps-complete: a gap with no README row" fail \
	'./scripts/usage-gaps-complete.sh' \
	"$(py 'import re
s = open("README.md").read()
t = re.sub(r"^\| `declared_bus_only` \|.*\n", "", s, count=1, flags=re.M)
assert t != s, "row not found"
open("README.md", "w").write(t)')" \
	"has no row in the README table"

run_case "usage-gaps-complete: a README row for a gap nothing defines" fail \
	'./scripts/usage-gaps-complete.sh' \
	"$(py 'edit("README.md", "<!-- usage-gaps:end -->", "| `invented_gap` | a name the code never produces |\n<!-- usage-gaps:end -->")')" \
	"defines no such name"

run_case "usage-gaps-complete: a gap with no sentence" fail \
	'./scripts/usage-gaps-complete.sh' \
	"$(py 'import re
s = open("internal/aiusage/subjects.go").read()
t = re.sub(r"^\tGapSeenNotDeclared:\s+\".*\n", "", s, count=1, flags=re.M)
assert t != s, "sentence not found"
open("internal/aiusage/subjects.go", "w").write(t)')" \
	"has no sentence in gapText"

run_case "usage-gaps-complete: prose added around the tables" pass \
	'./scripts/usage-gaps-complete.sh' \
	"$(py 'edit("README.md", "The disagreements it names (`gap` in the JSON form):", "The disagreements it names (`gap` in the JSON form). A harmless prose edit.")')"

run_case "usage-gaps-complete: no gap constant left, so it measured nothing" fail \
	'./scripts/usage-gaps-complete.sh' \
	"$(py 'import re
s = open("internal/aiusage/subjects.go").read()
t = re.sub(r"^(\t)Gap([A-Za-z]+)(\s+= \")", r"\1Gone\2\3", s, flags=re.M)
assert t != s, "no constant renamed"
open("internal/aiusage/subjects.go", "w").write(t)')" \
	"measured nothing"

run_case "usage-gaps-complete: the README tables gone, so nothing was compared" fail \
	'./scripts/usage-gaps-complete.sh' \
	"$(py 'edit("README.md", "<!-- usage-gaps:begin -->", "")')" \
	"nothing was compared"

# Invariant 20. Under pipefail a pipe into grep -q fails when the writer is still writing, so a healthy tree
# goes red at random on a loaded machine. The first cases plant the construct; the middle ones are what
# must not be flagged; the last ones break the gate itself, because a reader that has stopped matching
# reports what a clean tree reports.

run_case "no-reader-leaves-a-pipe-early: a gate pipes its text into grep -q again" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/ebpf-optional.sh", "elif ! grep -q \"$host_os\" <<<\"$out\"; then", "elif ! printf \x27%s\x27 \"$out\" | grep -q \"$host_os\"; then")')" \
	'scripts/ebpf-optional.sh:'

run_case "no-reader-leaves-a-pipe-early: the pipe is carried over a line" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/detectors-complete.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf \x27%s\\n\x27 \"$x\" \\\n  | grep -q y\n")')" \
	'scripts/detectors-complete.sh:'

run_case "no-reader-leaves-a-pipe-early: a workflow step reads through the pipe" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit(".github/workflows/ci.yml", "run: ./scripts/reproducible-build.sh", "run: printf x | grep -q x")')" \
	'.github/workflows/ci.yml:'

run_case "no-reader-leaves-a-pipe-early: the words are only in a comment" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/detectors-complete.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\n# printf x | grep -q x\n")')"

run_case "no-reader-leaves-a-pipe-early: the words are a command handed to another shell" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/detectors-complete.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nsh -c \"printf x | grep -q x\"\n")')"

run_case "no-reader-leaves-a-pipe-early: the words are in a here-document" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/detectors-complete.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\ncat <<\x27EOF\x27\nprintf x | grep -q x\nEOF\n")')"

run_case "no-reader-leaves-a-pipe-early: grep -c reads to the end of a pipe" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/detectors-complete.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf x | grep -c x >/dev/null\n")')"

run_case "no-reader-leaves-a-pipe-early: a here-string has no pipe to leave" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/detectors-complete.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\ngrep -q x <<<x\n")')"

run_case "no-reader-leaves-a-pipe-early: a substitution in quotes reads through the pipe" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/detectors-complete.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nx=\"$(printf y | grep -m1 y)\"\n")')" \
	'scripts/detectors-complete.sh:2 pipes into `grep -m1`'

run_case "no-reader-leaves-a-pipe-early: a long option leaves as early as a short one" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/detectors-complete.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf y | grep --quiet y\n")')" \
	'scripts/detectors-complete.sh:2 pipes into `grep --quiet`'

run_case "no-reader-leaves-a-pipe-early: a quote left open loses the reader its place" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 's = open("scripts/detectors-complete.sh").read()
open("scripts/detectors-complete.sh", "w").write(s + "echo \"open\n")')" \
	'lost its place'

run_case "no-reader-leaves-a-pipe-early: the reader stops knowing -q" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "if ch in \"qmlL\":", "if ch in \"mlL\":")')" \
	'the reader missed'

run_case "no-reader-leaves-a-pipe-early: the reader stops reporting what it finds" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "found.append((m.start(), flag))", "pass")')" \
	'the reader missed'

run_case "no-reader-leaves-a-pipe-early: the reader starts reading quoted text" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "blank(i, end + 1)", "pass")')" \
	'the reader flagged'

run_case "no-reader-leaves-a-pipe-early: the control writes less than a pipe holds" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "WRITER = \"seq 1 400000\"", "WRITER = \"seq 1 3\"")')" \
	'it must fail every time'

run_case "no-reader-leaves-a-pipe-early: no pipe is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "pipes += len(PIPE.findall(masked))", "pipes += 0")')" \
	'measured NOTHING'

run_case "no-reader-leaves-a-pipe-early: no shell file is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "if path.endswith(\".sh\") or path.startswith(\".githooks/\") or (first.startswith(\"#!\") and \"bash\" in first):", "if False:")')" \
	'measured NOTHING'

run_case "no-reader-leaves-a-pipe-early: no workflow step is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "elif path.startswith(\".github/workflows/\") and", "elif path.startswith(\".github/flows/\") and")')" \
	'measured NOTHING'

# --- ./scripts/detect-every-mutants.sh --------------------------------------
echo
echo "=== detect-every-mutants: a mutant nothing judged is not a killed one ==="
run_case "detect-every-mutants: a test that no longer asserts what its mutant breaks" fail \
	'./scripts/detect-every-mutants.sh V4' \
	"$(py 'edit("cmd/idryx/every_test.go", "if slack.count() != 1 {", "if false {")')" \
	'SURVIVED'

run_case "detect-every-mutants: a test that skips" fail \
	'./scripts/detect-every-mutants.sh V4' \
	"$(py 'edit("cmd/idryx/every_test.go", "func TestEveryRetriesAFailedSinkAndOnlyThatSink(t *testing.T) {", "func TestEveryRetriesAFailedSinkAndOnlyThatSink(t *testing.T) {\n\tt.Skip()")')" \
	'does not pass on the unchanged tree'

run_case "detect-every-mutants: a mutant whose text has moved" fail \
	'./scripts/detect-every-mutants.sh V3' \
	"$(py 'edit("cmd/idryx/every.go", "!ok || a.Severity > held", "!ok || held < a.Severity")')" \
	'STALE'

# --- ./scripts/postgres-parity-mutants.sh -----------------------------------
# A mutant is judged by a test run, and each way that run can say nothing looks
# like an answer: no database, so every test skips; a test that skips on its
# own; a test that no longer asserts; a mutant whose text has moved.
echo
echo "=== postgres-parity-mutants: a mutant nothing judged is not a killed one ==="
run_case "postgres-parity-mutants: no database to measure against" fail_env \
	'env -u DATABASE_URL ./scripts/postgres-parity-mutants.sh M18' \
	"$(py 'pass')" \
	'nothing would be measured'

run_case_db "postgres-parity-mutants: a test that no longer asserts what its mutant breaks" fail \
	'./scripts/postgres-parity-mutants.sh M18' \
	"$(py 'edit("internal/graph/pgstore_parity_integration_test.go", "map[string]int{\"\": 0}); err == nil ||", "map[string]int{\"\": 0}); err != nil &&")')" \
	'SURVIVED'

run_case_db "postgres-parity-mutants: a test that skips" fail \
	'./scripts/postgres-parity-mutants.sh M18' \
	"$(py 'edit("internal/graph/pgstore_parity_integration_test.go", "func TestPgSourceLoadsKeepsTheLatestLoadOfEach(t *testing.T) {", "func TestPgSourceLoadsKeepsTheLatestLoadOfEach(t *testing.T) {\n\tt.Skip()")')" \
	'does not pass on the unchanged tree'

run_case_db "postgres-parity-mutants: a mutant whose text has moved" fail \
	'./scripts/postgres-parity-mutants.sh M18' \
	"$(py 'edit("internal/graph/sourceloads.go", "if source == \"\" {", "if len(source) == 0 {")')" \
	'STALE'

echo
if [ -n "$(git status --porcelain)" ]; then
	printf 'FAIL: this script left the tree dirty, so it cannot be trusted about anything above\n'
	git status --porcelain | head -5
	exit 1
fi

if [ "$skipped_toolchain" -gt 0 ]; then
	printf '%d case(s) above did not run on this machine, which is not the same as\n' "$skipped_toolchain"
	printf 'passing. They need a compiler that emits BPF, and ci.yml runs them in the\n'
	printf '`ebpf` job:  ./scripts/gates-have-teeth.sh object-matches-its-source\n'
	printf '\n'
fi

if [ "$skipped_database" -gt 0 ]; then
	printf '%d case(s) above need a Postgres and did not run on this machine. ci.yml\n' "$skipped_database"
	printf 'runs them in the `integration` job:  ./scripts/gates-have-teeth.sh postgres-parity-mutants\n'
	printf '\n'
fi

# --- ./scripts/coverage-floor.sh -------------------------------------------
# The coverage floor reads a report the toolchain wrote, so its cases plant
# reports in a scratch directory instead of mutating a tracked file: one per
# format the gate reads (go, rust, python, js), each below the floor (must
# fail), above it (must pass), and with nothing in it (must say MEASURED
# NOTHING). Then the ratchet: a floor that went down must fail, one that rose
# must pass, and no floor file at all is MEASURED NOTHING.
cov_dir="$(mktemp -d)"
cov_failures=0
cov_case() { # name, expect (fail|pass|nothing), command...
	local name="$1" expect="$2" out rc ok=0 said=0
	shift 2
	cases=$((cases + 1))
	if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
	if grep -q 'MEASURED NOTHING' <<<"$out"; then said=1; fi
	case "$expect" in
	fail) if [ "$rc" -ne 0 ] && [ "$said" -eq 0 ]; then ok=1; fi ;;
	pass) if [ "$rc" -eq 0 ]; then ok=1; fi ;;
	nothing) if [ "$rc" -ne 0 ] && [ "$said" -eq 1 ]; then ok=1; fi ;;
	esac
	if [ "$ok" -eq 1 ]; then
		printf 'ok    coverage-floor: %s\n' "$name"
	else
		printf 'FAIL  coverage-floor: %s (expected %s, exit %s)\n' "$name" "$expect" "$rc"
		printf '%s\n' "$out" | sed 's/^/      /'
		cov_failures=$((cov_failures + 1))
	fi
}
printf '50\n' >"$cov_dir/floor"
printf 'a.go:1:\tF\t40.0%%\ntotal:\t(statements)\t40.0%%\n' >"$cov_dir/go-low"
printf 'a.go:1:\tF\t60.0%%\ntotal:\t(statements)\t60.0%%\n' >"$cov_dir/go-high"
printf 'total:\t(statements)\t0.0%%\n' >"$cov_dir/go-empty"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":4,"percent":40.0}}}]}' >"$cov_dir/rust-low"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":6,"percent":60.0}}}]}' >"$cov_dir/rust-high"
printf '{"data":[{"totals":{"lines":{"count":0,"covered":0,"percent":0}}}]}' >"$cov_dir/rust-empty"
printf '{"totals":{"num_statements":10,"percent_covered":40.0}}' >"$cov_dir/py-low"
printf '{"totals":{"num_statements":10,"percent_covered":60.0}}' >"$cov_dir/py-high"
printf '{"totals":{"num_statements":0,"percent_covered":100.0}}' >"$cov_dir/py-empty"
printf '{"total":{"lines":{"total":10,"covered":4,"pct":40}}}' >"$cov_dir/js-low"
printf '{"total":{"lines":{"total":10,"covered":6,"pct":60}}}' >"$cov_dir/js-high"
printf '{"total":{"lines":{"total":0,"covered":0,"pct":100}}}' >"$cov_dir/js-empty"
for f in go rust py js; do
	cov_case "$f below the floor" fail ./scripts/coverage-floor.sh check "$cov_dir/$f-low" "$cov_dir/floor"
	cov_case "$f above the floor" pass ./scripts/coverage-floor.sh check "$cov_dir/$f-high" "$cov_dir/floor"
	cov_case "$f counting nothing" nothing ./scripts/coverage-floor.sh check "$cov_dir/$f-empty" "$cov_dir/floor"
done
cov_case "no report at all" nothing ./scripts/coverage-floor.sh check "$cov_dir/absent" "$cov_dir/floor"
printf 'not a report\n' >"$cov_dir/garbage"
cov_case "a file that is not a report" nothing ./scripts/coverage-floor.sh check "$cov_dir/garbage" "$cov_dir/floor"
cov_case "no floor recorded" nothing ./scripts/coverage-floor.sh check "$cov_dir/go-high" "$cov_dir/absent"
printf '49.5\n' >"$cov_dir/lower"
printf '# comment\n51\n' >"$cov_dir/higher"
cov_case "ratchet: floor went down" fail ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/lower"
cov_case "ratchet: floor rose" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/higher"
cov_case "ratchet: no floor file" nothing ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/absent"
# The floor this repository actually records must be one the gate can read.
cov_case "the recorded floor parses" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/absent" "${COVERAGE_FLOOR_FILE:-.coverage-floor}"
# The merge: a block covered by either run counts as covered, and a missing
# input is MEASURED NOTHING, not the other run's number.
printf 'mode: atomic\na.go:1.1,2.2 1 0\na.go:3.1,4.2 1 5\n' >"$cov_dir/m-unit"
printf 'mode: atomic\na.go:1.1,2.2 1 3\na.go:3.1,4.2 1 0\n' >"$cov_dir/m-int"
cov_case "merge: runs together" pass ./scripts/coverage-merge.sh "$cov_dir/m-out" "$cov_dir/m-unit" "$cov_dir/m-int"
cases=$((cases + 1))
if [ "$(grep -c ' 0$' "$cov_dir/m-out")" -eq 0 ] && [ "$(wc -l <"$cov_dir/m-out")" -eq 3 ]; then
	printf 'ok    coverage-merge: a block covered by either run is covered\n'
else
	printf 'FAIL  coverage-merge: a block covered by either run is covered\n'
	cov_failures=$((cov_failures + 1))
fi
cov_case "merge: one input missing" nothing ./scripts/coverage-merge.sh "$cov_dir/m-out2" "$cov_dir/m-unit" "$cov_dir/absent"
rm -rf "$cov_dir"
if [ "$cov_failures" -gt 0 ]; then
	if [ -n "${failures+x}" ]; then
		failures=$((failures + cov_failures))
	else
		echo "TOOTHLESS: coverage-floor, $cov_failures case(s) above" >&2
		exit 1
	fi
fi
# ---------------------------------------------------------------------------

if [ "$failures" -gt 0 ]; then
	printf '%d of %d cases failed.\n' "$failures" "$cases"
	printf 'A gate that has quietly stopped catching anything looks exactly like a gate\n'
	printf 'with nothing to catch, and stays that way until the fault it guards ships.\n'
	exit 1
fi

# A run that judged nothing is not a pass, and this is the one file that cannot
# be allowed to make that mistake. It is reachable: `gates-have-teeth.sh
# object-matches-its-source` on a machine with no BPF compiler filters down to
# four cases and skips all four. That combination is exactly what ci.yml's
# `ebpf` job runs, so if that job ever lost libbpf-dev this script would have
# printed "OK: 0 cases" and gone green over a gate nobody had exercised.
if [ "$cases" -eq 0 ]; then
	printf 'FAIL: no case ran, which is not the same as every case passing.\n'
	if [ -n "$FILTER" ]; then
		printf '      The filter was "%s". Either it matches no case name, or the\n' "$FILTER"
		printf '      cases it matches all need a toolchain this machine does not have.\n'
	else
		printf '      Nothing at all was judged. This script has cases; if none ran,\n'
		printf '      something above it is wrong, not something below.\n'
	fi
	exit 1
fi

printf 'OK: %d cases. Every gate fails on its own fault, passes on a non-fault,\n' "$cases"
printf '    and refuses to report success when it measured nothing.\n'
