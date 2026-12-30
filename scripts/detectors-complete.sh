#!/usr/bin/env bash
# Holds two properties of the detector set that are true today and would break
# silently.
#
# WHAT THIS IS NOT. It does not check that a detector can fire; the per-detector
# tests do that, and they do it properly (every detector has a test file, and
# the ones sampled assert "expected a finding, got none" rather than merely
# running without panicking). An earlier attempt at this script tried to judge
# that by pattern-matching the test source and produced a confidently wrong
# number, which is why it does not do that any more. A check that cannot tell a
# helper-based assertion from an absent one should not be counting.
#
# WHAT IT DOES CHECK:
#
#   1. Every detector defined in internal/detect/detectors is registered in
#      cmd/idryx/main.go. The registry is a hand-maintained list. A detector
#      that exists and is never registered never runs, and it looks like
#      coverage in every review: the file is there, the tests pass, and no
#      identity graph is ever shown to it.
#
#   2. Every detector has a test file. Not proof it fires, but a new detector
#      arriving with no test at all should not be a thing a reviewer has to
#      notice.
#
#   3. Every detector's name has a class and a source plane in
#      internal/risk/classes.go, and the table names no detector that does not
#      exist. A detector missing there would raise a level with no class, so the
#      compound rule would not count it, and a plane it is silent without would
#      not be named beside it (AGENTS.md invariants 26 and 27).
#
#   4. Every plane in that table is one a level waits for (`required` in
#      internal/risk/planes.go) or is named in `unwaited` beside it, and has a
#      source in planeSources. A detector on a plane that is in neither list
#      would be silent with nothing saying so. That a detector stands on the
#      RIGHT plane is held by the lists typed in internal/risk/risk_test.go.
#
# All are true right now. That is the point: this is a ratchet against a
# regression, not a repair.
#
# This file is the ONE copy of this check.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

DETECTORS=internal/detect/detectors
REGISTRY=cmd/idryx/main.go
TABLE=internal/risk/classes.go

problems=0
note() {
	echo "FAIL: $1"
	problems=$((problems + 1))
}

[ -d "$DETECTORS" ] || {
	echo "FAIL: $DETECTORS is missing, so this check measured nothing"
	exit 1
}
[ -f "$REGISTRY" ] || {
	echo "FAIL: $REGISTRY is missing, so nothing was checked against a registry"
	exit 1
}

defined=$(grep -rhoE '^func New[A-Za-z]+\(' "$DETECTORS"/*.go 2>/dev/null |
	grep -v '_test' | sed 's/^func //; s/($//; s/(//' | sort -u)

registered=$(grep -oE 'detectors\.New[A-Za-z]+' "$REGISTRY" |
	sed 's/detectors\.//' | sort -u)

if [ -z "$defined" ]; then
	note "no detector constructors found at all, which means this check measured nothing"
fi
if [ -z "$registered" ]; then
	note "no detector is registered in $REGISTRY, which means this check measured nothing"
fi

while IFS= read -r d; do
	[ -n "$d" ] || continue
	if ! grep -qx "$d" <<<"$registered"; then
		note "$d is defined but never registered in $REGISTRY. It never runs, and it looks like coverage: the file is there and its tests pass, but no identity graph is ever shown to it."
	fi
done <<<"$defined"

while IFS= read -r r; do
	[ -n "$r" ] || continue
	if ! grep -qx "$r" <<<"$defined"; then
		note "$r is registered in $REGISTRY but no constructor of that name exists in $DETECTORS"
	fi
done <<<"$registered"

# Every detector source file needs a test file beside it.
for f in "$DETECTORS"/*.go; do
	b=$(basename "$f" .go)
	case "$b" in *_test) continue ;; esac
	if [ ! -f "$DETECTORS/${b}_test.go" ]; then
		note "$b has no test file. Whether its tests prove it can fire is a matter for review, but arriving with none should not be."
	fi
done

# Every detector's name, and every name in the table of classes and planes.
names=$(grep -rhoE 'Name\(\) string[[:space:]]*\{ return "[a-z0-9_]+"' "$DETECTORS"/*.go 2>/dev/null |
	sed 's/.*return "//; s/"$//' | sort -u)
tabled=""
if [ -f "$TABLE" ]; then
	tabled=$(grep -oE '^[[:space:]]*"[a-z0-9_]+":[[:space:]]*\{(Behaviour|Reach|Binding|Supply), \[\]Plane\{[A-Za-z]+(, [A-Za-z]+)*\}\},' "$TABLE" |
		sed 's/^[[:space:]]*"//; s/".*//' | sort -u)
else
	note "$TABLE is missing, so no detector's class or plane was checked"
fi
if [ -z "$names" ]; then
	note "no detector names itself, so no class or plane was checked and this measured nothing"
elif [ "$(wc -l <<<"$names" | tr -d ' ')" != "$(wc -l <<<"$defined" | tr -d ' ')" ]; then
	note "the constructors and the names they give themselves are not as many, so a class or a plane may have gone unchecked"
fi
while IFS= read -r n; do
	[ -n "$n" ] || continue
	if ! grep -qx "$n" <<<"$tabled"; then
		note "$n has no class and source plane in $TABLE"
	fi
done <<<"$names"
while IFS= read -r t; do
	[ -n "$t" ] || continue
	if ! grep -qx "$t" <<<"$names"; then
		note "$TABLE gives a class to $t, and no detector has that name"
	fi
done <<<"$tabled"

# Every plane of the table is waited for or listed, and has a source.
PLANES=internal/risk/planes.go
known=$(grep -oE '^var (required|unwaited) = \[\]Plane\{[^}]*\}' "$PLANES" 2>/dev/null |
	sed 's/.*{//; s/}//' | tr ',' '\n' | tr -d ' ' | sort -u)
sourced=$(sed -n '/^var planeSources = /,/^}/p' "$PLANES" 2>/dev/null |
	grep -oE '^[[:space:]]*[A-Za-z]+:[[:space:]]*\{"' | tr -d ' \t:{"' | sort -u)
used=$(grep -oE '\[\]Plane\{[A-Za-z, ]+\}' "$TABLE" 2>/dev/null |
	sed 's/.*{//; s/}//' | tr ',' '\n' | tr -d ' ' | sort -u)
if [ -z "$known" ] || [ -z "$sourced" ] || [ -z "$used" ]; then
	note "the planes could not be read from $PLANES and $TABLE, so no plane was checked"
fi
while IFS= read -r p; do
	[ -n "$p" ] || continue
	if ! grep -qx "$p" <<<"$known"; then
		note "a detector stands on the plane $p, which no level waits for and unwaited does not name"
	fi
	if ! grep -qx "$p" <<<"$sourced"; then
		note "the plane $p has no source in planeSources, so nothing can read it"
	fi
done <<<"$(printf '%s\n%s\n' "$used" "$known" | sort -u)"

if [ "$problems" -ne 0 ]; then
	echo
	echo "A detector nobody registers is dead code that reads as coverage."
	echo "See AGENTS.md, hard invariants."
	exit 1
fi

n=$(wc -l <<<"$defined" | tr -d ' ')
echo "OK: $n detectors, every one registered, with a test file, a class and a source plane a level waits for or lists."
