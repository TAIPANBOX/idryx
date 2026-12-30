# AGENTS.md: working guide for AI agents on idryx

Read this before changing anything. It encodes the conventions that keep idryx
green and consistent. It applies to every package in this repo.

## The non-negotiable gate

CI fails on unformatted code. Run this **before every commit** and fix anything
it reports:

```sh
gofmt -l .                        # MUST print nothing
go vet ./...                      # MUST exit 0
go run honnef.co/go/tools/cmd/staticcheck@latest ./...   # MUST exit 0
go test ./...                     # all packages MUST be ok
./scripts/readme-numbers.sh       # every number the README states
./scripts/reproducible-build.sh   # the release asset names (invariant 6)
./scripts/ebpf-optional.sh        # invariant 4, the eBPF layer is optional
./scripts/diagrams-match-detectors.sh  # invariant 8, the pictures count what exists
./scripts/detectors-complete.sh   # every detector registered, tested, with a class and a plane
./scripts/risk-mutants.sh         # invariants 26 to 30, each rule of the level can still fail
./scripts/compat-surface.sh       # invariant 16, the promised surface is in the code
./scripts/features-are-bound.sh   # invariant 17, every scenario names a test that exists
./scripts/usage-gaps-complete.sh  # invariant 19, the usage report's names are one list
./scripts/no-reader-leaves-a-pipe-early.sh  # invariant 20
./scripts/detect-every-mutants.sh # invariant 24, each promise of --every can still fail
./scripts/gates-have-teeth.sh     # invariant 9, the gates above can still fail
                                  # (mutates tracked files; needs a clean tree)

# CI runs these in a separate job called `security`, which is exactly why they
# get forgotten: the list above matched the `build` job and stopped there, and
# gosec then refused a branch over an integer conversion that go vet and
# staticcheck both accepted.
go run github.com/securego/gosec/v2/cmd/gosec@latest -quiet ./...   # MUST exit 0
go run golang.org/x/vuln/cmd/govulncheck@latest ./...               # MUST exit 0
```

`make lint` runs the first two; `make test` the tests. CI additionally runs
`go test -race ./...` rather than plain `go test`, and, in separate jobs,
integration tests behind the `integration` build tag against a Postgres
service, plus the eBPF build.

**One gate is deliberately not on that list, and knowing why is the point.**
`./scripts/object-matches-its-source.sh` (invariant 14) recompiles
`bpf/connect.c` and compares the result with the committed `.o`, so it needs
clang 18 with the BPF target, `llvm-strip`, and libbpf's headers. Apple's clang
has no BPF target at all, so on a Mac this refuses rather than passes, which is
correct and is not something to work around. It runs in ci.yml's `ebpf` job,
together with its own cases from `gates-have-teeth.sh`, and that job is a
required check. If you touched `connect.c`, you changed that object and CI will
say so; the container the job uses is the way to settle it locally.

**`./scripts/risk-mutants.sh db` needs a Postgres too** and runs in the
`integration` job.

**`./scripts/postgres-parity-mutants.sh` (invariants 21, 22, 23 and 25) is not on it either**,
because it needs a Postgres: set `DATABASE_URL` and run it after
`make test-integration`. It refuses to start without one. CI runs both in the
`integration` job, with the script's own cases from `gates-have-teeth.sh`.

**This list was three commands short until 2026-08-08, and the omission cost
two red CI runs in one day.** It named `gofmt`, `go vet`, `go test` and
`detectors-complete.sh`, while the `build` job runs nine things: staticcheck
and all four scripts were missing from it. One session ran the two scripts this
file named, pushed, and was told by CI that the README badge had drifted; a
later one wrote a `destinations` slice nothing read, which staticcheck catches
and `go vet` does not.

**It happened a third time on 2026-08-09**, after that paragraph was written.
The list was corrected to match the `build` job and stopped there, while gosec
and govulncheck live in a job called `security`. A list covering one job reads
as covering the gate exactly as a list covering half a job does.

The general shape is worth more than any of the three fixes: **an instruction
file that lists some of the gate is trusted for all of it.** If you add a check
to `.github/workflows/ci.yml`, add it here in the same commit, and if you are
about to trust this list, `grep 'run:' .github/workflows/ci.yml` is four seconds
and settles it. It now covers `build` and `security`; `ebpf` and `integration`
need a kernel and a Postgres respectively and are described below instead.

Common trap: editing a Go map/struct literal and leaving it misaligned. Always
`gofmt -w` the files you touch. The most recent human-written detector shipped
unformatted and would have reddened CI, don't repeat it.

## Architecture in one screen

One core, many connectors. Data flows: **source → graph → detectors → output**.

```
cmd/idryx/main.go        CLI: detect | risk | bom | serve | load | remediate | version
internal/model           Identity, Event, Permission, Alert, Severity (the shared types)
internal/ingest          source connectors -> []model.Event OR []model.Identity
internal/ingest/tokenfuse  agent-event NDJSON connector, shared by every bus producer
                           (TokenFuse, Wardryx, Mockryx, Verdryx, scopyx)
internal/ingest/passport   Agent Passport JSON ingestion
internal/ingest/skills     the reports of `tokenfuse skill-scan`: the one file that knows their format
internal/aiusage         the AI-inventory report: declared, seen and in code, per provider and per subject (a report, never a detector)
internal/graph           Store (in-memory) + PgStore (Postgres); both satisfy graph.Reader
internal/baseline        per-identity behavioral baseline (Build / NewProfile+Observe / Score)
internal/detect          Detector interface
internal/detect/detectors  the concrete detectors
internal/risk            one level per agent, from the findings and from what was read
internal/bom             CycloneDX Agent-BOM builder
internal/remediation     right-sizing + credential-rotation Terraform generation
internal/enforce         opens a GitHub PR from remediation output (git + gh)
internal/report          human + JSON alert rendering
internal/sink            Slack + generic webhook + OTLP delivery
internal/server          read-only HTTP dashboard + JSON API
```

Hard rules:
- **Detection is deterministic** (statistics + rules over the graph). Never put an
  LLM in the detection path, LLMs are only ever an interface layer.
- **Read-only.** idryx observes; it never mutates the IdP/cloud.
- Detectors depend on `graph.Reader`, never on the concrete `*graph.Store`, so the
  Postgres backend works unchanged.

## Recipe: add a detector

1. Create `internal/detect/detectors/<name>.go`. Implement:
   ```go
   type Detector interface {
       Name() string
       Detect(g graph.Reader) []model.Alert
   }
   ```
2. Iterate `g.Identities()`; each `*model.Identity` carries `Events`, `Permissions`,
   `Type`, `Owner`, `OnBehalfOf`, etc. Use the helpers: `id.IsNHI()`, `id.IsAgent()`,
   `id.HasAdmin()`.
3. For time, call the package-level `now()` (in `util.go`/detectors), never
   `time.Now()` directly, so tests can pin the clock with `withFixedNow(t)`.
4. Skip identity kinds you don't target (e.g. NHI detectors `continue` on humans).
5. Register it in `registeredDetectors` in `cmd/idryx/main.go`, and give it a
   class and its source planes in `internal/risk/classes.go`. **A detector that isn't
   registered does nothing**, this is the most common omission.
6. Add `<name>_test.go` using the shared `detect(d, g)` helper and `withFixedNow(t)`;
   assert both positive and negative cases (the wrong identity kind must NOT fire).
7. Document it under the right family in `README.md` and the Detectors diagram text.

## Recipe: add a source connector

Sources are two kinds:
- **Event sources** (logs): parse to `[]model.Event`, wire into `parseSource` in
  `main.go`. Examples: `okta`, `entra`, `cloudtrail`, `egress`.
- **Inventory sources** (identities + permissions): parse to `[]model.Identity`,
  wire into `parseInventory` in `main.go`. Examples: `aws_iam`, `gcp_iam`, `azure`,
  `agents`.

Steps:
1. `internal/ingest/<source>.go` with a `func <Source>(data []byte) (...)`.
2. Normalize vendor fields into the shared model, do not leak vendor shapes past
   the connector.
3. Wire into `parseSource` **or** `parseInventory` (not both), and add the source
   name to the `--source` help strings (there are FOUR: detect, bom, serve and
   load each declare their own; keep them identical). This file said three
   until 2026-08-10, which is the same shape as the gate list above: a count in
   an instruction file is trusted and ages separately from what it counts.
   `grep -c 'source: okta' cmd/idryx/main.go` settles it.
4. Add `<source>_test.go` and a fixture under `testdata/`. Update the connectors
   table in `README.md` and the `make nhi`/`make detect` target if relevant.

## Commit & push workflow

- Conventional Commits: `feat:`, `fix:`, `refactor:`, `chore:`, `docs:`, `test:`.
- One logical change per commit; small and focused.
- End every commit body with:
  `Co-Authored-By: Claude <noreply@anthropic.com>`
- Never `--no-verify`, never force-push.
- After committing, push the BRANCH and open a PR. `main` is protected and
  refuses a direct push: `build`, `security`, `integration` and `ebpf (build)`
  are required checks, and the rule applies to admins too, so there is no
  account here that can put an unverified commit on `main`.
- `gh pr merge <n> --squash --auto` queues the merge and GitHub performs it
  when every check passes. The flag only queues where the repository allows
  auto-merge; with that setting off it falls through and merges immediately,
  which is how #50 landed 15 seconds before its `build` finished.
- Everything in GitHub is **English** and the repo is **public**.

## Known false signals

- **`core.fileMode` is `false` in this repository, so git does not record an
  executable bit.** `chmod +x` succeeds on disk, git stores `100644`, and CI
  fails with `Permission denied` on a script that runs fine locally. Add
  executables with `git update-index --chmod=+x <path>`. This bit
  `scripts/detectors-complete.sh` on the commit that introduced it, and it had
  already bitten two other repositories in this estate before that.

- The editor's LSP sometimes reports stale `InvalidIfaceAssign` errors on
  `cmd/idryx/main.go` (detectors "don't implement detect.Detector"). If
  `go build ./...` succeeds, these are **stale cache**, ignore them.
- `Edit` can fail with "String to replace not found" right after a linter touches a
  file. Re-`Read` the file and retry against the current text.

## Hard invariants

Each one carries how it is held today. Use `(gate: ...)`, `(test: ...)`,
`(partly gated: ...)` or `(not enforced)`, and use the weakest one that is
true. An invariant with no check, written as though it had one, is worse than
an absent invariant.

1. **Detection is deterministic.** A detector answers from the graph it was
   given. Same graph in, same findings out, in the same order. An identity
   finding that cannot be reproduced from the same input is not evidence and
   cannot survive being questioned. *(not enforced)*
2. **Idryx observes, it does not act on the identities it finds.** Remediation
   produces a proposal a human applies, never an automatic revoke, disable, or
   permission change against a live directory. This boundary is the difference
   between an identity-security tool and an attack tool. *(not enforced)*
3. **`agent-stack-go` is the only source of the wire types.** Passport, event
   and chain types come from the shared module, pinned by tag. The old
   `internal/` equivalents are exactly the drift this module was created to
   end; do not reintroduce one. *(not enforced)*
4. **The eBPF layer is optional and Linux-only, and its absence is a reported
   fact, not a silent skip.** Idryx must run and produce a graph on a machine
   with no eBPF, and must say what it could not observe rather than presenting
   a partial graph as complete. Optional means the dependency is genuinely
   absent off Linux, not merely harmless there.
   *(gate: `scripts/ebpf-optional.sh`, which cross-compiles for darwin and
   windows, requires `go list -deps` to contain zero `cilium/ebpf` packages
   there and some on linux, and requires every path through the `!linux` stub
   to return an error naming the platform)*
5. **A detector that finds nothing must be distinguishable from a detector that
   did not run.** Zero findings is only meaningful next to a case where the
   same detector fires.
   *(test: every detector has its own test file, and the ones sampled assert
   "expected a finding, got none" rather than merely running without panicking;
   several also carry an explicit no-finding case. partly gated:
   `scripts/detectors-complete.sh` holds the structural half, that every
   detector is registered and has a test file at all)*
6. **The release asset names carry no version, and that is a contract with
   the outside world rather than a style choice.** it-rat.com links straight to
   `releases/latest/download/<name>`, an address that resolves only while the
   name is stable, so putting a version back into `out=` in `release.yml` turns
   every download link on that site into a 404 at the next tag. Nothing in CI
   would say so; the person who finds out is somebody trying to install this.
   The version is not lost, it moves into the binary, where `-X main.version`
   already puts it and where `idryx version` reads it back. That is the harder of
   the two places to fake: anything between us and a reader can rename a file,
   and nothing between us and a reader can restamp the bytes.
   *(gate: `scripts/reproducible-build.sh`, which reads `out=` out of the
   workflow and refuses if it contains VERSION, and refuses just as loudly if it
   finds no asset name at all, because a check that goes green once its subject
   has vanished is worse than no check. Verified by breaking: putting the version
   back fails it in all four repositories that share this shape.)*

7. **The estate's eBPF network sensor grows here, and nowhere else.** Two
   implementations of one sensor exist: this one (`internal/ebpfcapture`, Go,
   cilium/ebpf) and tokenfuse's `crates/radar` (Rust, aya), which this one was
   ported from. Every capability the sensor gains from now on is built in idryx:
   IPv6, the skipped counters, the cgroup, the kernel timestamp and the
   self-declared identity already are, beaconing shipped on 2026-08-09, and
   corroborating a claim is CLOSED as of 2026-08-10, and closed means two
   detectors and two decisions not to build, which is worth writing out because
   the alternative reading is that somebody forgot.

   `unrouted_egress` checks a claim against an enforcement point's own journal.
   `claimed_agent_unattested` checks it against the Passport's declared binding,
   in the only form a graph can see: an agent the organisation says is bound to
   a workload, whose sole runtime carrier is a process that named itself.

   **Owner and parent are decided against, not deferred.** Owner has no observed
   counterpart at all, so the only available comparison is one declaration
   against another, and `model.Identity.Attribute` keeps only the better one of
   those before a detector runs (invariant 23). Parent has a counterpart the spec
   says may
   legitimately differ: SPEC 4.2 is an org chart, SPEC 5 is a per-request chain,
   and this repository's own model doc says they are "usually, but not
   necessarily" the same, so a detector on their inequality cries wolf by
   construction.

   And nothing here makes a claim ATTESTED. That is permanently out of scope at
   this layer, SPEC 3.3, and it is said once here rather than implied.

   **A finding about a claim now leaves this repository, and the form it leaves
   in is a contract rather than a detail.** agent-passport SPEC 3.3 makes
   `claimed:agent://<domain>/<path>` the wire spelling, and the envelope's v0.3
   stamp is what tells a consumer a claim is possible at all. So the sensor's
   on-host convention and the wire form are the same bytes, and
   `internal/events` translates nothing.

   Two rules follow, and both are easy to break by accident. A claimed subject
   is stamped v0.3 and an established one never is: stamping v0.3 on ordinary
   traffic would tell every consumer a claim is possible in a stream where it
   is not. And the trust domain of a claim is never re-stamped with the
   operator's own, because a process writes its own environment and can name
   another organisation's agent; that comparison belongs to the receiver.
   *(test: `TestAClaimedSubjectTravelsUnderItsOwnVersionAndIsCountedApart`)* DNS tunnelling joined JA3/JA4 as
   decided against the same day: both need to read what the application wrote
   into its socket. Radar's role narrows to emitting what
   it observes into the shared agent-event stream; it does not grow new
   observation of its own.
   *(@decided 2026-08-08: Idryx is the primary product, and the radar is reduced to a sender of events)*

   This list named "TLS ClientHello" and "JA3/JA4" until 2026-08-09, when both
   were decided against rather than scheduled (see SECURITY.md). An invariant
   that promises a capability nobody intends to build is the kind of sentence a
   later reader treats as a plan.

   **The port outgrew the original in three measurable places, which is why
   this direction and not the other** (@claude, read off both trees
   2026-08-08). `connect.c` reads the syscall argument through the
   BTF-typed `trace_event_raw_sys_enter` from `vmlinux.h`, so it is CO-RE and
   portable, while radar hard-codes `ctx.read_at::<u64>(24)`: it counts bytes
   where this one reads a type, so a layout that changes is one radar would
   follow silently.

   **This said radar "will read the wrong bytes on any other architecture"
   until 2026-09-09, and that was wrong.** `struct trace_entry` is 8 bytes,
   then `long id`, then `unsigned long args[6]` from offset 16, so `args[1]`
   is at 24 on every LP64 architecture, aarch64 included. Confirmed by running
   radar there with its architecture refusal lifted in a throwaway copy: it
   built, loaded on Linux 7.0.12 aarch64, and reported both test destinations
   exactly as connected (TAIPANBOX/tokenfuse#268, #269). 32-bit is genuinely
   different, and radar's refusal covers it.

   **That correction carried a false sentence of its own, corrected the same
   day.** It said the offset was what "this repository's own `vmlinux.h` says
   because it was dumped from an aarch64 kernel". The committed header is
   x86_64's: `struct pt_regs` runs r15, r14, r13, r12, bp, bx down to
   `orig_ax`, the file defines `x86_hw_tss` and `desc_struct`, and it has no
   `user_pt_regs` at all (@measured `grep` over
   `internal/ebpfcapture/bpf/vmlinux.h`, 2026-09-09). So the header was never
   evidence about aarch64 and should not have been offered as any.

   The conclusion stands, because the other two supports in the paragraph are
   the real ones and neither depends on the header: the offset follows from
   the C types under any LP64 ABI, and the program was then run on aarch64 and
   reported correctly. A conclusion that is right for an invented reason is
   worse than one that is wrong, because being right stops anybody checking
   the reason.

   The correction is left in place of the claim because this paragraph is the
   argument for where the sensor grows, and an argument resting on a false
   premise is one somebody re-derives. The other two differences below were
   measured and stand.

   `capture_linux.go` skips loopback traffic unless the port is
   11434, 8000 **or 8001**, while radar's filter omits 8001 and drops the
   packet before its own `is_llm` can recognise the local vLLM port it
   nevertheless lists. And this one drops its own traffic by the tgid its own
   PID namespace assigns, since a raw-pid filter never matches inside a
   container (#66), while radar compares `comm`, which SECURITY.md correctly
   says any process can rename.

   The other half of the reason is structural: the eBPF layer here carries
   invariant 4 and `scripts/ebpf-optional.sh`, and radar carries no invariant
   and no test in a repository that has twenty of the former.

   **What this does NOT say.** Radar is not deprecated and its existing
   defects are worth fixing: a sensor that ships and runs should be correct on
   the machine it runs on. The line is between fixing what is there and adding
   what is not.
   *(not enforced. It becomes checkable once radar emits agent-event NDJSON:
   at that point a gate can assert radar's output is the shared envelope
   rather than a terminal table. Until then this paragraph is the whole of
   it, and it should be read as the weakest kind of rule)*

8. **A diagram states no number about this repository that the repository does
   not support.** The pictures are read by more people than the code is, they
   are the first thing on the page, and until 2026-08-08 nothing had ever
   looked at one. `docs/detectors.svg` said "17 deterministic detectors" from
   10 July while the repository grew to 23, and `docs/architecture.svg` said 17
   twice. It was found by somebody redrawing them for an unrelated reason.

   The per-family breakdown is covered for a reason worth keeping: that same
   picture carries "ITDR x4 . NHI x5 . agents/AI x7", which summed to 17 while
   its own headline had just been corrected to 23. One image, two answers, and
   a check on the headline alone goes green over it.

   The PNG is covered for a different reason: the README embeds the PNG, not
   the SVG, so an SVG corrected and never re-rendered leaves the picture a
   reader sees exactly as wrong as before, with every other check passing.
   *(gate: `scripts/diagrams-match-detectors.sh`, which reads the detector
   names from their own `Name()` methods, the families from the README's table,
   every count in `docs/*.svg`, and whether each PNG moved in the same commit
   as its SVG. Verified by breaking it five ways, each of which fails it: a
   stale headline, a stale breakdown with a correct headline, a diagram that
   stops stating a count at all, a new detector with no README row, and an SVG
   committed without its PNG.)*

   **What it deliberately does not do**, so nobody mistakes it for more: it
   never looks at a pixel. A PNG rendered from a stale SVG, at the wrong scale,
   or half-written, passes it cleanly. And it does not read the card contents
   (`excessive_agency . shadow_ai +5 more`), because "+5 more" is relative to
   two names that are themselves a choice, and a script guessing at which
   detector belongs on which card would cry wolf and get switched off.

9. **A check must be able to tell "did not fail" from "did not run", and every
   gate here has been made to fail on purpose to prove it can.** Over 8 and 9
   August 2026 one mistake was made nine times in this repository's tooling and
   never once in its product code. A mutation removed a branch, left an import
   unused, the package stopped compiling, the test never ran, and a grep for
   FAIL read that silence as a pass: three times. A mutation searched for text
   the code did not contain, changed nothing, the tests passed against correct
   code, and the harness announced the test proved nothing, accusing a test that
   worked. A live run printed two "must be 0" lines that were empty rather than
   zero, because they read a field name that does not exist, and empty and zero
   look identical. And in the script written to fix exactly that, twenty lines
   below the fix, two sections printed nothing because a helper taking one
   argument was called with a flag.

   The lesson is not to be careful. Being careful is what failed nine times.
   What survived every one of those oversights was a step carrying an explicit
   comparison and a non-zero exit; what broke every time was a line that only
   printed. So the property is structural: a gate is not finished when it
   passes on correct code, it is finished when somebody has watched it fail on
   the fault it exists for.

   This also puts a check under a claim invariant 6 has made since it was
   written, that `reproducible-build.sh` refuses just as loudly when it finds
   no asset name at all. That was true, and nothing had ever confirmed it.
   *(gate: `scripts/gates-have-teeth.sh`, 34 cases over nine gates: sixteen
   real faults each must catch, six non-faults they must not, eleven subjects
   taken away entirely, where the gate must say it measured nothing instead of
   reporting OK, and one compiler pin that must refuse to compare across two
   versions. Every mutation asserts it applied, because a mutation that
   changed no file is the second failure above, and this harness must not
   commit the error it exists to catch. Four of the twenty-eight need a
   compiler that emits BPF: on a machine without one they are printed as NOT
   RUN with the job that runs them, never counted as passes. This count read
   "17 cases over all six gates" until the stream-rule change, which found it
   seven cases short of the compat gate's own seven: the same shape as the gate
   list at the top of this file.)*

   **What it does not cover.** It cannot test itself; nothing watches this one
   fail. It proves each gate catches the faults named in it, not every fault of
   that kind. And writing it found no hole in any of the five, which is the
   result to expect from a ratchet: it is here so the next change to a gate
   cannot quietly remove its teeth, not because they were missing.

10. **A report reports; a detector judges. The AI inventory is a report, and
    the reason is structural rather than stylistic.**

    `internal/aiusage` shows what three sources say about each provider and
    names the shape of any disagreement. It never scores, never ranks and never
    emits an alert. The judgement about ONE agent already exists and stays
    where it is: `undeclared_llm` compares that agent's declaration against that
    agent's own egress, which it can do because both sides carry the identity.

    The coded side does not. A source scan finds a file and a line, and no
    Passport field binds a repository to an identity, so the third leg cannot
    produce a finding about an agent even in principle. A severity column here
    would be a detector with no subject.

    Two things follow and both are load-bearing. Providers are compared on the
    id agent-passport SPEC 4.7 registers, **lowercased on both sides and not
    reshaped further**, which is what 4.7 obliges a consumer to do and the most
    one may do: stripping punctuation or folding an unregistered value onto a
    registered one turns a spelling into a claim about which model an agent
    uses. And an absent code scan is REPORTED rather than shown as zeros,
    because an empty third column otherwise reads as an estate whose code
    reaches no model at all.
    *(test: `TestHumanNamesTheDisagreementRatherThanRankingIt` fails on any of
    critical/high/severity/violation/fix appearing in the output;
    `TestSpellingIsNotDrift`, verified red against a Build that does not
    lowercase, where `Anthropic` and `anthropic` split into one row declared and
    never reached and another reached and never declared;
    `TestHumanSaysWhenThereIsNoCodeScan` and `TestCodeScanAbsenceIsVisible` hold
    the absence half. No gate: what a script could grep for is whether the word
    "severity" appears, which is the test above, and the rest is a property of a
    call graph.)*

11. **The wiring between `internal/aiusage` and the vocabulary it reports on has
    its own test, because no test inside that package can reach it.**

    `aiusage.Build` takes its host matcher as a parameter, deliberately, so the
    report never depends on a detector's internals. The cost is that every test
    in that package supplies a fake and none of them can tell whether the real
    vocabulary ever arrives. A matcher recognising nothing would leave the
    observed column empty in production while the entire suite stayed green,
    and an empty observed column reads exactly like an estate whose agents reach
    no model.

    Measured rather than argued: replacing the argument in `aiInventoryReport`
    with a matcher that always returns false left both `internal/aiusage` and
    `cmd/idryx` green, until that seam had a test of its own.
    *(test: `TestAIInventoryWiresTheObservedVocabulary` in
    `cmd/idryx/main_test.go`, which builds a graph reaching a real Anthropic,
    Azure and regional Vertex host and requires all three in the observed
    column; verified red against exactly the mutation above.
    `TestAIInventoryReadsAQryxDocument` holds the other seam, the document
    shape qryx writes and this reads, which nothing else compares.)*

12. **A provider address wears its hostname only on port 443, the one port
    those providers serve.** Resolvers choosing a source address per RFC 6724
    `connect()` a UDP socket to every candidate address of a multi-address
    name and send nothing: Go on 53, musl on 65535 when the results span both
    families, both measured 2026-09-08, glibc not at all. Rendered under the
    provider hostname, such a flow is an API call to every detector downstream
    and `unmanaged_egress` grades it HIGH; a bare `net.LookupHost` drew that
    grade, so did the sensor itself for resolving its own host list, and so
    would any Alpine process on a dual-stack host. So `destination()` consults
    the provider map only on 443. The flow is kept, under its raw address. The
    rule first excluded port 53 alone (#68); #70 measured musl and generalised
    it, because naming resolver ports one by one chases libcs.
    *(test: `TestAProviderAddressWearsItsHostnameOnlyOn443`, red on the port-53
    rule, and `TestAConnectOnPort53IsNameResolutionAndNeverWearsAnLLMHostname`,
    red on the rule before that)*

13. **The sensor decides "self" by the tgid its own PID namespace assigns,
    never by the kernel's pid, and addresses `/proc` by the pid that namespace
    can see.** `bpf_get_current_pid_tgid()` numbers a task in the initial
    namespace and `os.Getpid()` in the sensor's own; inside a container they
    never agree for the sensor and can agree by coincidence for a foreign task.
    Measured 2026-09-08: on the raw pid the sensor reported 16 of its own 21
    flows from a container and filed `unmanaged_egress` HIGH against itself;
    with the namespace handed to the program and
    `bpf_get_ns_current_pid_tgid()` reporting each task's tgid as that
    namespace sees it, the same run gave 3 flows, none its own, and a
    neighbour's `AGENT_PASSPORT_ID` read correctly. Needs Linux 5.7 or later,
    which the program's load enforces loudly.
    *(test: `TestSelfIsRecognisedByTheNamespacedTGIDNotTheHostPID`,
    `TestAClaimIsReadFromThePIDThisNamespaceCanAddress`,
    `TestDecodeReadsTheNamespacedTGIDFromItsOwnOffset`, all red on the previous
    semantics; and the live run recorded in estate-gates PROVEN.md)*

14. **The committed BPF object is what the committed C compiles to, and until
    2026-09-09 nothing in this repository checked that.**
    `internal/ebpfcapture/bpf_bpfel.o` and `bpf_bpfeb.o` are compiled binaries
    kept in git, and `//go:embed` puts them inside every released binary and
    every published image. They are the one artifact here a reviewer cannot
    read: a pull request renders them as "Binary files differ". CI compiled
    `connect.c` on every push and never compared the result, because it
    overwrote the committed object first, so a green `ebpf (build)` said the C
    still compiles and said nothing at all about the bytes that ship.

    Measured 2026-09-09 rather than argued: the object committed the day before
    did NOT reproduce from its own source under the compiler CI installs. The
    rebuilt program was two instructions shorter, both a redundant `r9 = 0x0`
    that a newer clang proves unnecessary. So that difference was benign, and
    that is the finding: nothing here could tell it from a substituted program.
    The same measurement settled two things the gate depends on. The host
    architecture is not a variable, since identical bytes came out of aarch64
    and x86_64 containers running one clang, so a laptop and the runner agree.
    And the generated Go bindings were already exact, so only the object had
    drifted.

    The compiler is pinned and a bump must fail this, deliberately: clang's
    output for one source changes between versions, so a comparison made with an
    unknown compiler measures nothing. Moving it is one commit that regenerates
    the object and moves the pin together, by somebody who looked.
    *(gate: `scripts/object-matches-its-source.sh`, which compiles in a throwaway
    copy of the tree from the COMMITTED `vmlinux.h`, and refuses rather than
    passes when the compiler is absent, is the wrong version, is mismatched with
    its stripper, or has no committed object left to compare. Four cases in
    `gates-have-teeth.sh`, run by ci.yml's `ebpf` job: an edited `connect.c`
    with a stale object, a harmless edit on the Go side it must NOT catch, the
    object taken away, and an unpinned compiler.)*

    **What it deliberately does not do.** It never looks at the `//go:build`
    line of the generated Go files: bpf2go strips the `linux &&` prefix on every
    regeneration, that prefix is a deliberate post-generation edit, and
    invariant 4's gate already owns it with its own case. Two gates on one
    property is how the two start disagreeing. And it says nothing about whether
    the program is correct, only that it is the program the C describes.

15. **The sensor reads the destination the KERNEL is about to use, and reads
    the length the caller passed.** One kprobe on `__sys_connect_file`, which
    runs after `move_addr_to_kernel` has copied the address into kernel memory,
    is reached by both the `connect()` syscall and io_uring, sits above the
    protocol dispatch so every family arrives, and carries `addrlen` as its
    third argument. It replaced the `sys_enter_connect` tracepoint on
    2026-09-09, and it replaced it alone: the tracepoint is gone rather than
    kept for counters, because the counters come off the same kernel copy now.

    Three defects closed, each measured against the tracepoint build rather than
    argued. A second thread rewriting the sockaddr made it record a destination
    the kernel never used, 58 of 20,000 raced connections, 126 of 30,000, 221 of
    25,000, against ground truth from `connect()`'s own return. `IORING_OP_CONNECT`
    never reached it, so io_uring was invisible. And the caller's length was
    never consulted, so an address the kernel was about to refuse for being too
    short was read as whole.

    **kprobe rather than fentry, and the cost is stated.** `fentry` needs a BPF
    trampoline that arm64 gains only at 6.4, which would cost Graviton on Amazon
    Linux 2023, Debian 12 and Ubuntu 22.04; portability is why invariant 7 puts
    the sensor here rather than in radar, so paying in portability would be
    paying with the reason. kprobe reaches its arguments through
    per-architecture register macros, so the object is compiled once per
    architecture and selected by build tag: correct by construction, unlike
    radar's one object with a hard-coded offset. The sensor is therefore built
    for **amd64 and arm64 and nothing else**, where the tracepoint build
    nominally covered every architecture its toolchain targets and had run on
    two.

    **The x86 object is tagged `amd64`, not `386 || amd64`**, and that hand edit
    is load-bearing. bpf2go groups both under one target; `bpf_tracing.h` picks
    its register names in the `__VMLINUX_H__` branch, which is x86_64's
    (di, si, dx, cx), so an object claiming 386 would read the wrong registers
    on a 32-bit kernel. That is the defect this estate corrected in radar the
    same day, and shipping it here would have been the same fault one repository
    over.
    *(gate: `scripts/ebpf-optional.sh`, which now also refuses a generated file
    claiming GOARCH 386 and refuses a tree with no compiled object at all;
    verified by restoring the `386 ||` and watching it fire. The behaviour is
    held by the live runs in estate-gates PROVEN.md, since no gate can attach a
    kprobe.)*

    **What is NOT proven.** The x86_64 gap this paragraph first named is
    closed: a live run on 2026-09-27 on Debian's own kernel
    (`6.12.107+deb13-amd64`) captured 349 flows in 70 seconds (SECURITY.md,
    "Measured on x86_64 too"). No run on arm64 below 6.4, which
    is the configuration the kprobe choice exists to protect. No LSM-denied
    attempt was run; that one is structural rather than measured, since a kprobe
    fires at function entry and `security_socket_connect` is in the body. And
    one io_uring TCP connect can produce two records when `io_connect` re-issues
    after `EINPROGRESS`; the run here completed inline with ECONNREFUSED, so the
    re-issue path has never been observed.

16. **The surface `compat/1.0.json` promises is present in the code, and
    `COMPATIBILITY.md` is rendered from it, never typed.** SemVer's item 5:
    version 1.0.0 defines the public API, so a 1.0 is a promise about a
    surface, and a promise nobody can point at is a mood. The estate's first two
    1.0 tags (agent-passport, agent-stack-go, 2026-09-12) each came with the
    surface written down and a gate that fails when it moves; this repository
    writes its surface before its 1.0 so that the tag, when it comes, freezes
    something already held: the eight subcommands, the sink-delivery exit code,
    the four `serve` routes, the three `IDRYX_` names, the one event type it
    emits, the ten bus types it reasons about, and the CycloneDX 1.6 BOM format.
    Additive things (a detector, a flag, a connector, a known event type, the
    agent-event schema version it emits) are listed as such and never checked;
    experimental things (the egress log shape, the dashboard HTML) may change.

    The check is textual by design and says so: a name must appear as a quoted
    literal in the file the manifest says holds it, so a comment does not
    count, and `lhs=rhs` entries are read as assignments. It does not prove the
    code does what the name says, and it does not prove a name absent from the
    manifest is not part of the surface. estate-gates C19 asks whether this
    file and the manifest exist and CI runs the gate; this gate asks whether
    the promise still holds.
    *(gate: `scripts/compat-surface.sh`; seven cases in `gates-have-teeth.sh`:
    a route renamed, an environment name gone, an exit code moved, the human
    form edited by hand, an additive route that must pass, and the manifest and
    a named file taken away, both of which must read as measured nothing)*

17. **An event is ingested into the identity graph as the source it claims only
    when the file it was read from may carry that source.** `@decided
    2026-10-04`: on the shared event bus each writer writes only its own stream
    and everyone else reads, plus a verifier on the box; this is the reader half
    of that decision for idryx. `@claude 2026-10-04, delegated by the owner`:
    the shape below.

    The bus is one directory with one file per writer, and every plane can
    append to every file. idryx verified the `prev_hash` chain and then
    ingested every well-formed line as the source it named, so a line claiming
    `source: wardryx` inside `tokenfuse.ndjson` put an identity and an event
    about wardryx into the graph that every detector reasons over. The chain
    cannot help: it is unkeyed, so a forged line can carry a valid one.
    `tokenfuse.LoadWith` now checks each parsed line against the stem of the
    file it came from (`internal/ingest/stream`, a pure table and a pure
    decision), after the line parsed and before it can create an identity or an
    event. A refused line is counted as `Report.ForeignSource` beside
    `Malformed`, its (file, claimed source) pair is named in `Report.Foreign`
    (bounded at 64, the count stays whole), and `reportStreams` prints one
    escaped line per pair on stderr, in the same place and style as
    `reportChain`. It is never fatal, for the reason `reportChain` gives: a tool
    that stopped reading because a file held a foreign line would have been
    talked out of the rest of that file by whoever wrote it. The chain is
    verified over the whole file as written BEFORE any line is refused, so an
    edit that made a line foreign still breaks the chain at the next one and
    both are said. A glob is judged file by file. `Parse`, which is handed bytes
    and no file, applies no rule; `Load` is the door for a file, and
    `loadAgentBus` in `cmd/idryx` is the one place `detect`, `serve`, `bom`,
    `ai-inventory`, `remediate` and `load` reach it from.

    What a file may carry is the convention (`<source>.ndjson` carries
    `<source>`, for the fifteen sources agent-passport SPEC 6.2 registers,
    `agent-conform` among them), plus a small table of the measured exceptions,
    plus what the operator
    declares in `IDRYX_STREAMS` (`stem=source|source`, comma-separated; widens
    and never narrows; a malformed entry refuses the load naming the variable,
    because the rule fails closed and an ignored entry would read as a plane
    that stopped being heard). The table, `@claude 2026-10-04`, read from the
    producers' writer code, estate-gates C4's producer table and the three
    launchers: `tokenfuse-cloud` and `tokenfuse-mcp` (the control plane and the
    MCP broker append to their own files and stamp `tokenfuse`, through the one
    crate that builds the envelope), and `tokenfuse-openai` (`@claude
    2026-10-13`: a second gateway process on the OpenAI wire, from tokenfuse
    v1.11.0's `TOKENFUSE_WIRE` code, which runs beside the first and so keeps
    its own file; the same crate stamps `tokenfuse`), and
    `keyryx-custody` (`@claude 2026-12-29`: custody and the witness of keyryx are
    two processes with a file each, and both stamp `keyryx`). `demo` is deliberately NOT in the table
    (`@claude 2026-10-04`, from review): `taipan demo` writes one file
    attributed to six planes, but until each writer owns its own file the
    events directory is writable by every co-tenant, and a built-in row would
    let any of them create `demo.ndjson` and speak as any of the six. It is
    opt-in, declared with `IDRYX_STREAMS=demo=tokenfuse|wardryx|engram|qryx|verdryx|mockryx`
    by the operator who runs `taipan demo` against this box (taipan starts
    idryx with an empty environment and only `--load tokenfuse:<its own file>`,
    so nothing there reads `demo.ndjson` or sets the variable); undeclared it
    is an unknown stream where only `source: demo` is ingested. The own-volume journals (`events.ndjson` for
    scopyx in two launchers, `sent.ndjson` for heraldyx) are not on the shared
    bus and are deliberately not in the table.

    A stream nothing declares is not trusted in silence and not dropped: a line
    whose source is the stream's own name is still ingested (a plane new to the
    box must not go unseen the day it ships), counted as
    `Report.UnknownStream`, and the file is named on stderr; a line in it
    claiming any other source is refused like any other.

    **One set of names is never on the bus**, `@decided 2026-12-29`: the sources
    idryx reads by a loader of their own (inventories, logs, the passport),
    listed once in `model.offBus`. `Check` answers `Foreign` for them in every
    file, the one of that name included, and `IDRYX_STREAMS` refuses to declare
    them. An undeclared `aws_iam.ndjson` used to be read as `aws_iam`: over `--db`
    it erased every grant of an identity, and `passport.ndjson` made an agent
    look declared in the AI inventory. A new connector's name goes into that table;
    `TestEverySourceOfTheCommandLineIsOnTheBusOrOffIt` reads the names out of
    `parseInventory`, `parseSource` and the `--source` help, and fails until it
    does. heraldyx's copy of the table grants nothing by these names and does not
    have the rule.

    **What it does not cover.** A writer that is compromised in its own uid can
    still forge its own stream; only signing closes that. A process that
    creates `wardryx.ndjson` before wardryx does, and writes `source: wardryx`
    into it, passes this check, because the file name and the claim agree: that
    is closed by who may create files in the directory (launcher ownership) and
    by checking the owning uid of each stream file, neither of which is done
    here. The table is a copy that idryx and heraldyx each carry (agent-stack-go
    is the shared module, and moving it there is a release of that module), and
    nothing holds the two equal. `idryx load` reaches the same door
    (`TestABusFileCannotSpeakForAnInventory`, invariant 21).
    *(test: `TestALineClaimingAnotherSourceIsNotIngestedAsThatSource`,
    `TestARefusalIsReportedAndNeverFatal`, `TestAGlobAppliesTheRuleFileByFile`,
    `TestADeclaredMultiSourceFileIsIngestedWhole`,
    `TestRenamedFilesOfTheSameProducerAreIngested`,
    `TestACoTenantsDemoFileIsRefusedByDefault`,
    `TestAnUnknownStreamIsIngestedAndNamedNotTrustedInSilence`,
    `TestHostileLinesAreUnchangedAndAHostileClaimStaysOnOneLine`,
    `TestARefusedLineStillTakesPartInTheChainVerdict`,
    `TestABusFileCannotCarryTheNameOfASourceThatIsNotOnTheBus`,
    `TestADeclarationOfASourceThatIsNotOnTheBusRefusesTheLoad`,
    `TestEverySourceOfTheCommandLineIsOnTheBusOrOffIt`, all in
    `cmd/idryx/source_test.go`, and `TestLoadRefusesAForeignSourceAndCountsIt`
    in `internal/ingest/tokenfuse`; scenarios:
    `features/source-must-match-its-stream.feature`, each bound to a named test
    both ways, held by `scripts/features-are-bound.sh` with four cases in
    `gates-have-teeth.sh`; every test run red against the unfixed code first,
    and each verified by the mutation that puts the defect back, recorded in the
    pull request)*

18. **A credential for an outbound webhook can stay off the command line.** A
    header typed after `--webhook-header` sits in the process list for as long
    as the run lasts, where other users on the machine can read it. So the
    webhook's headers can come from a file named by `--webhook-header-file` or by
    `IDRYX_WEBHOOK_HEADER_FILE`. The file must be a regular file after links are
    followed, and owned by this user at 0600 or stricter, or by root at 0640 or
    stricter; any other owner, any access bit for other users, and any group write
    or execute bit are refused. This is PostgreSQL's owner rule for the private key
    a server loads (the libpq-ssl docs, section 32.19.2, and
    check_ssl_key_file_permissions in src/backend/libpq/be-secure-common.c); the
    root case admits the group read a Kubernetes Secret presents under an fsGroup. A
    malformed line is refused by its number without being printed. A command-line header whose name looks like a credential is still
    sent, and stderr names it on one line without its value. `@decided
    2026-10-17`: credentials for outbound destinations leave argv, starting with
    the webhook. `@claude 2026-10-17`: the warning is a name test, so a harmless
    name with `key` in it also gets the line; that is the accepted cost, a
    warning and not a refusal. Named limit: on Windows the owner rule is not made,
    because Go reports a writable file there as 0666 whatever its ACL; the file must
    still be a regular file. The rule is tested with an injected stat and uid, so
    its cases run unprivileged, and the Windows branch runs everywhere.
    *(test: `TestHeaderFileReadableByOthersIsRefusedBeforeAnySend`,
    `TestHeaderFileModeBoundary`, `TestCredentialHeaderOnTheCommandLineIsNamedWithAWarning`,
    `TestCommandLineHeaderOverridesTheFile`, `TestHeaderFileModeCheckIsSkippedOnWindowsByInjection`,
    `TestOwnerRuleOwnedByRootAt0440IsAccepted`, `TestOwnerRuleOwnedByRootAt0660IsRefused`,
    `TestOwnerRuleOwnedByAnotherUserIsRefused` (`cmd/idryx/owner_rule_test.go`),
    all in `cmd/idryx/webhook_header_test.go`;
    scenarios in `features/webhook-credential-from-a-file.feature`, bound both
    ways by `scripts/features-are-bound.sh`. No gate script: whether a credential
    is on argv is a property of a call, not of a file.)*

19. **The AI-usage report names every disagreement from one list, states each
    source it was built from even when that source is absent, and treats the
    qryx document as input somebody else could have edited.** The report
    (`internal/aiusage`, `idryx ai-inventory`) has one row per agent or service
    and provider, and one row per source: declared, bus, egress, ebpf, code. A
    source nobody supplied is a row saying what its absence means, never a zero
    and never a missing column: "code not scanned" is not "nothing in the code".
    Each disagreement is a `Gap*` constant with a sentence and a README row:
    `declared_not_seen`, `declared_bus_only`, `seen_not_declared`,
    `seen_no_declaration`, `declares_no_models`, `no_declaration`,
    `in_code_not_seen`, and `agrees`. The report still ranks nothing (invariant
    10) and still has no subject for the code column, which is per provider for
    the whole estate.

    The agents it names `seen_not_declared` are exactly the agents
    `undeclared_llm` fires for, and the processes it names `seen_no_declaration`
    are exactly the ones `unmanaged_egress` grades as having reached a model API;
    a declared endpoint exempts a host in both. The report is a second
    implementation of that comparison, kept apart from the detectors on purpose,
    and a test holds the two equal.

    The qryx file is read at most 32 MiB, every string kept from it is escaped
    and cut, at most 512 providers and 32 labels per provider are carried, a
    provider that is not an id is set aside, and each cut is counted in the
    limits. Names from a Passport, a bus envelope or a capture are escaped in
    the same way before they reach a terminal.

    **Named limits, not defects.** The bus names no provider: `call_retained`
    carries a model only for a call that was retained, and is not read here, so
    an agent active on the bus is shown as `bus_only`, which is not the same as
    not seen. Whether an identity has a declaration is read from its source
    (`passport`, kept as `model.Identity.Passport` when another source names it)
    or from a declared model or attestation, which is a reading of
    the graph and not an attested fact. Attribution of a flow to an agent is
    self-declared (agent-passport SPEC 3.3), the eBPF sensor is Linux-only, and a
    process with code execution can open a socket of its own (the three limits
    every report carries).
    *(test: `TestADeclaredProviderNoSourceSawIsNamedDeclaredNotSeen`,
    `TestAProviderAnAgentReachedAndNeverDeclaredIsNamedSeenNotDeclared`,
    `TestAnAgentActiveOnTheBusIsNotCalledUnseenAndTheBusNamesNoProvider`,
    `TestAnAbsentSourceIsARowAndNotAZero`,
    `TestAHostileCodeScanIsRefusedOrReadWithinBounds`,
    `TestHostileNamesNeverReachTheTerminalRaw`,
    `TestTheSameEstateInAnyOrderGivesTheSameReport` (`internal/aiusage`),
    `TestTheReportAgreesWithUndeclaredLLMAndUnmanagedEgress` and
    `TestAIInventoryPerSubjectRowsAreWiredToTheRealVocabularyAndTheBus`
    (`cmd/idryx`), each run red first and each held by a mutant that puts the
    defect back; gate: `scripts/usage-gaps-complete.sh`, six cases in
    `gates-have-teeth.sh`; scenarios: `features/ai-usage-by-subject.feature`,
    bound both ways by `scripts/features-are-bound.sh`)*
20. **A check says what the text holds, not which of a writer and its reader finished first.** `@claude 2026-11-06`, carried from stack-k8s#226 and stack-single#167; it records no decision of the owner. Under `set -o pipefail` a pipe into `grep -q` reports the writer too: grep leaves at its first match, a writer with more to write takes SIGPIPE, the pipeline returns 141, and a line that is there reads as missing. In the negative form, `if ... | grep -q bad`, the 141 reads as clean and a refused line passes. The rate follows the load on the machine. @measured forge, 4 cores, bash 5.2.37, GNU grep 3.11, 2026-11-06, `gate-loop.sh` beside six busy loops (estate-gates `evidence/pipe-readers-2026-11-06/`): `scripts/ebpf-optional.sh` at `d8ab1e6` failed 0 of 20 runs, and 0 of 20 once fixed, so this repository had not gone red; the rule is held before a text here outgrows one write. Every such pipe in live shell code here moved, 6 in 2 files: to a here-string, `grep -q x <<<"$text"`, or to a pipe into `grep -c x >/dev/null`.
    *(gate: `scripts/no-reader-leaves-a-pipe-early.sh`: a control that breaks a real pipe, known lines through the reader, then every tracked shell file and workflow `run:` step masked down to live code. It refuses to report OK on no shell file, no pipe, no step or a file it lost its place in. Eighteen cases in `scripts/gates-have-teeth.sh`. Not held: `| head`, the same race, which here takes a few lines from a writer of a few lines.)*

21. **A graph read back from Postgres holds every field of the model, and
    answers as the in-memory graph would for the same load.** `@decided
    2026-12-29`: the store keeps the producer of every event and the time each
    source was last loaded. `Event.Source` had no column, so over `--db`
    `unrouted_egress` found no enforcement point, `claimed_agent_unattested`
    found no bus and the AI inventory called the bus absent, each in silence.

    A new model field needs a column: the parity test fills the types by
    reflection, so a field nobody stored fails it with no edit to the test. A
    producer that was never recorded reads as empty, and nothing derives one
    from the identity. `source` is not in `events_natural_key`: loading a file
    again names the producer on the old row instead of adding a copy. A second
    producer of the same event goes to `event_sources`, and Snapshot returns one
    event per producer. Do not widen the key instead: release 1.4.2 deletes, at
    start, events equal on the twelve columns it knows. The schema is applied
    under an advisory lock, because `CREATE TABLE IF NOT EXISTS` fails when two
    sessions race it. Snapshot reads every table in one REPEATABLE READ
    transaction, so a load is in it whole or not at all.

    **Sources are loaded one at a time and merge as they do in memory.** A list
    a source did not report is left as another source reported it; a source
    loaded again replaces what it said itself, so a removed grant goes away. An
    empty list means "none" only from a source that lists them: grants from an
    inventory, the chain from `agents` (its own, invariant 22), models from the
    passport. **The loader says so,
    through the `Lists` argument of `IngestIdentities`, and never the record**:
    `@decided 2026-12-29`, because the source of a bus event is a name the writer
    of the file picks. A bus load passes the empty `Lists`. Do not decide it from
    `id.Source`; `TestPgARecordCannotClaimTheRightToEraseAList` fails if you do.

    **`source_loads` names what was read to its end, not what was asked for, and
    how much of it was refused.** `@decided 2026-12-29`: a partly accepted source
    is recorded, with `malformed` = the records its latest load refused (for the
    bus, malformed lines plus lines claiming a source the file may not carry), so
    a reader must look at the number before it takes silence for an answer. It is
    written after the data is committed. An empty journal is recorded for its own
    stream, whatever name picked the loader. A file cut mid last line counts that
    line as malformed. A bus file the scanner stopped in is named in
    `Report.Incomplete`, keeps its whole load out and makes `idryx load` exit
    non-zero. A document of another kind, and a file whose every record was
    refused, is not an empty source. Absence means nobody can say the source was
    read.

    **Named limits, not defects.** An event with no producer and the same event
    with one are a single row, since an old row cannot be told from a source
    that has none. Times are UTC to the microsecond in both stores. Two files of
    one inventory source that name the same identity merge in memory, and over
    `--db` the later one replaces the earlier, because that is what loading a
    source again means. `privileged` and `shadow` are never taken back by a load.
    *(test: `TestPgSnapshotKeepsEverythingADetectorReads`,
    `TestPgKeepsEventsThatDifferInOneField`,
    `TestPgUpgradeFrom142KeepsRowsAndInventsNoSource`,
    `TestPgRollbackTo142AndForwardAgain`, `TestPgManyInstancesMigrateAtOnce`,
    `TestPgAnInstanceWaitsForAnothersMigration`, `TestPgSnapshotIsOneMoment`,
    `TestPgSourcesLoadedInTurnMergeAsInMemory`,
    `TestPgAReloadTakesBackOnlyWhatItsSourceSaid`,
    `TestPgARecordCannotClaimTheRightToEraseAList`,
    `TestPgSourceLoadsKeepsTheLatestLoadOfEach`
    (`internal/graph`), `TestEveryDetectorAnswersTheSameOverPostgres`,
    `TestLoadRecordsWhichSourcesItRead`, `TestABusFileCannotSpeakForAnInventory` and
    `TestLoadingASourceAgainTakesBackWhatItNoLongerSays` (`cmd/idryx`), in CI's `integration` job;
    without a database, `TestModelFieldsAllHaveAPersistenceDecision`; gate:
    `scripts/postgres-parity-mutants.sh`, 226 named mutants with those of invariants 22, 23 and 25, in the same job, with
    four cases in `gates-have-teeth.sh`;
    scenarios: `features/one-graph-from-files-or-postgres.feature`)*

22. **What one source says of who an agent acts for never hides what another
    says.** `@decided 2026-12-29`. An agent had one delegation chain and the last
    source to name one won, so an admin principal the inventory declares went
    unfound once a bus event named somebody else, and the other way round.
    Preferring either side hides an admin the other names, so nobody wins:
    `model.Identity.OnBehalfOf` holds every distinct chain every source gave, in
    Postgres under the key `(identity_id, source, chain, position)`, and every
    reader decides over all.

    **There is one walk**, in `internal/graph/delegation.go`: the closure from an
    identity over every chain of everyone it reaches. A closure only grows when a
    chain is added, and that is the whole argument. Do not write another walk, do
    not read `OnBehalfOf[0]`, and do not cap the walk: whoever writes a long chain
    would choose what falls off. It ends because an identity is expanded once.
    `graph.NewDelegations` reads the chains once per detector run, BOM or served
    graph, and is asked about every agent; do not build one per agent.

    **Depth is one definition at every step** (`graph.Reach.Depth`): the number of
    principals on the longest line of delegation. A line goes from an identity to
    the immediate principal of one of its chains, along that chain, and at any
    principal on into that one's own chains. Principals that act for one another
    in a cycle are all counted, once: each cycle is condensed into one node, and
    the longest line over what is left is found in one pass. It never shrinks when
    a chain is added, and three sources that name one principal each add one
    level, wherever they stand. For `excessive_agency` it is the longest line that
    passes an admin, so a line that has none does not raise the severity. A bus
    writer can raise it and is then named.

    **What a load replaces is what the same file said before.** Within one load
    every chain of every file and line is kept, whatever the order. The load as a
    whole then takes the place of what the same files of the same sources said of
    the agents it names a chain for, in both stores the same way
    (`Store.AddLoad`), and **that is how a chain is withdrawn**: load the file
    again without it. The unit is the file and not the source, because a producer
    writes several (`tokenfuse.ndjson` and `tokenfuse-mcp.ndjson` both say
    `tokenfuse`, and a deployment loads them in turn), and replacing the whole
    source would let one silence the other. A file is its whole name: what it may
    carry is decided by its stem, and by the stem `tokenfuse.log` would replace
    `tokenfuse.ndjson`. An agent the file no longer names at all keeps its chains:
    the bus clears nothing by silence, and only the agent inventory, which lists
    everybody, clears its own by naming nobody. The README and the release note
    give the statements that withdraw one agent's chains of one file, and a test
    runs them. So a writer
    on the bus can add to what is reached and take nothing another file or source
    said away.

    **Principals are kept, and what is lost is an order.** A chain longer than 32
    entries (agent-passport SPEC 5.1), and one past `model.MaxChains` (64)
    distinct ones for one agent in one file, goes in as chains of one, a chain
    for each principal. So who is reached, the admins, the blast radius and the
    sources are exact however long or many the chains are, and a finding names
    the admin. Dropping such a chain, or the line it came on, let whoever writes
    enough of them choose what a finding can name. The identity gets a mark
    (`model.Chain.Cut`, in Postgres the table `on_behalf_of_cut`), per file, and
    the mark means one thing: the depth is at least what is found. It goes by the
    rule above: only the same file, naming somebody for that agent again, replaces
    it. An agent with 10,000 users and no admin has no `excessive_agency` finding.
    A chain of one has no order to lose, so it neither counts towards the 64 nor
    leaves a mark, and reading back what was stored changes nothing. The rule is
    in `model.ChainSet` alone, which costs one pass and one sort. The findings, the
    Agent-BOM, the rotation advice, the API and the dashboard say it. **Anything
    added here that skips, refuses or stops counting on something a producer or an
    agent controls has to end in more suspicion or in this mark, never in
    silence.**

    **A finding names its sources**, for each admin those of every way there. It
    is not the smallest set that has to be believed: where two sources each lead
    there alone it names both. **There is one order of sources**, `stream.Order`:
    the inventories, then the declared streams, then the files nothing declares.
    The finding, the rotation advice, both API documents and the dashboard (which
    draws the API's) use it, so what is left out of a list falls off the end
    anybody can write to. Admins stand by the same ranks, eight in all, with a
    count of each kind left out; the rotation advice repeats every principal an
    inventory names, whatever their number. A source on the bus is named by
    whoever creates the file, so `model.Chain.Named` quotes every name that is not
    a plain one, with what is not ASCII escaped, and marks a stream nothing
    declares. Print a source with it and in no other way.

    **A chain nothing has to replace** is reported by `idryx load` with the
    statement that removes it. A chain whose file is not recorded (every one an
    earlier release stored, except the inventory's) may be anybody's: it is walked
    and no load takes it back. A source with a chain and no row in `source_loads`
    is listed, and so is every source that nothing declares, whatever is on record:
    reading a file once in a glob puts it there, and whoever dropped it need not
    write it again. The list goes by `stream.Order`, so the 20 it spells out are
    never taken up by names picked on the bus. A name is printed as a literal of
    ASCII characters on one line (`graph.QuoteLiteral`), because it is hostile text.

    **Going back.** 1.4.2 and 1.4.3 start on the new key and read every principal
    as one chain, so their depth counts principals. A load of theirs that names a
    chain for an agent leaves only that chain, and an inventory that names nobody
    can remove the chains of every source for that agent. After going forward
    again, load every source again.

    **Named limits, not defects.** Two files with one name and one source are one
    file: loaded separately from two directories, the later replaces the earlier,
    so give them in one glob. A principal the bus names is an observation and not
    attested; the finding says whose word it is. The cost of a run grows with
    agents times the principals their chains name.
    *(test: `TestAnotherChainNeverTakesFromAWalk` (random graphs, against the walk
    before it and against depths found by hand), `TestEachSourceKeepsItsOwnChain`,
    `TestTheWalkTakesEverySource`, `TestDepthIsTheLongestLine`,
    `TestAdminDepthIsOfALineWithAnAdmin`, `TestSourcesToNamesEveryHopOfTheWay`,
    `TestAFileKeepsAllItsChainsAndReplacesOnlyItsOwn`,
    `TestAFloodOfChainsLosesItsOrderAndNobody`,
    `TestALoadOfManyPrincipalsCostsOnePass`, `TestTheCostFollowsTheChains` (edges
    looked at, not time) (`internal/graph`),
    `TestAnAdminOneSourceNamesIsFoundWhateverAnotherSays`,
    `TestEveryAdminReachedIsNamed`, `TestTheInventorysAdminIsNamedFirst`,
    `TestAChainWithNoOrderStillNamesTheAdmin`,
    `TestTheSourceThatRaisedTheSeverityIsNamed` (`internal/detect/detectors`),
    `TestEveryChainOfEveryFileIsRead`,
    `TestATooLongChainCostsItsOrderAndNothingElse`,
    `TestAFileOfManyPrincipalsIsReadInOnePass` (`internal/ingest/tokenfuse`),
    `TestASourceNameCannotPassForAnother`, `TestAChainSetLosesNobody`,
    `TestTheCostOfAChainSetFollowsWhatIsPutIn` (`internal/model`),
    `TestAnAdminIsNamedHoweverManyChainsAFileHas`,
    `TestTheNameOfAFileIsItsWholeName`,
    `TestAnotherFileOfTheSameSourceHidesNothing`,
    `TestALongChainHidesNeitherTheAgentNorWhatItDid` (`cmd/idryx`),
    `TestSourcesStandInOneOrderEverywhere`, `TestTheAPISaysThatAnOrderWasNotKept`,
    `TestDelegationIsTheDetectorsWalk`, `TestIdentitiesKeepOneListAndAddEachSources`,
    `TestASourceIsSaidInOneFormAndCannotPassForAnother` (`internal/server`), and
    with a database `TestPgEveryChainOfEveryFileAsInMemory`,
    `TestPgASourceWithNoLoadOnRecordIsListed`,
    `TestPgAChainWithNoRecordedSourceIsKeptAndCounted`,
    `TestPgEarlierReleasesRunOnAChainPerSource`,
    `TestPgAReloadTakesBackOnlyWhatItsSourceSaid`,
    `TestLoadSaysWhichChainsNobodyOwns`,
    `TestLoadListsTheChainSourcesWithNoLoadOnRecord`,
    `TestTheRealSourceIsNotPushedOutOfTheStaleList`,
    `TestTheDocumentedStatementsWithdrawOneChain`,
    `TestEveryDetectorAnswersTheSameOverPostgres`; gate: M45, M46, M57, M66 to M89
    and M91 to M148 of `scripts/postgres-parity-mutants.sh`; scenarios:
    `features/each-source-keeps-its-own-chain.feature`)*

23. **What an identity is, is for the best source to say, whatever was loaded
    last.** `@decided 2026-12-29`. The bus calls every `agent_id` an agent, and the
    last source to describe an identity gave it its type and its source. So one
    bus line turned a shadow MCP server into an agent and hid `shadow_mcp`, and
    took the rotation advice from an IAM user.

    **One rule, `model.Identity.Attribute`**, settles `Type`, `Source`,
    `Undeclared`, `CalledAgentBy` and the fields of `SaidBy` in memory, in Postgres and in the bus loader. The rank is that of
    `stream.Order`: an inventory, then a declared stream, then a file nothing
    declares. A better rank replaces a worse one in either order of loading; a
    worse one only fills a type nobody gave. Between two sources of one rank the
    name decides, and a source may correct itself with a later load. Do not set
    these fields anywhere else, and do not write the rule in SQL: the upsert takes
    the row lock, returns what is stored, and Go decides, so two loads at once
    settle it as two in turn do.

    **Who calls an identity an agent is kept beside the type, a word for each file
    of each source** (`model.Identity.CalledAgentBy`, table `called_agent_by`), by
    the rule chains have (invariant 22): a new load of a file replaces what that
    file said, an inventory takes its own word back, and a bus file clears nothing
    by silence. A Passport is the source `passport`. An IAM user that acts on the
    bus as an agent has the type of its inventory and is still an agent to every
    detector that asks. Ask `IsAgent()` and not `Type`, or an inventory hides what
    the bus shows. A finding that is made only of an agent ends with
    `restsOn(id)`, which says so when nobody but a file nothing declares calls it
    one. `shadow` is a fact of the same kind: `shadow_mcp` and `agent_shadow_tool` go
    by it and not by the type.

    **The rank is stored as `identities.declared_source`**, the source it was
    recorded for, and not as a number. Release 1.4.3 writes `source` and knows no
    other column, so a number would stay behind from the source before; a name that
    is no longer equal says so. A row from before has the least rank unless an
    inventory named it, and answers as it did until the next load. A file nothing
    declares is recorded with a `!` before its name, so that its word can be removed
    with what it says; a word such a row lacks was removed and does not come back,
    and one a row of 1.4.3 lacks is added when its type changes.

    **The owner, runtime, parent, attestation and time of creation go by the same
    order, field by field** (`model.Identity.SaidBy`, table `field_sources`), with a
    Passport before the inventories: the README has always layered it onto whichever
    source built the graph, and a load of the inventory after it used to undo that. An
    empty field says nothing. `field_sources.value` repeats the value it speaks for,
    so an owner 1.4.3 wrote since is nobody's word and the next load decides.

    **Named limits, not defects.** An identity known only from a log or as a
    principal has no type of its own, so a bus line can type it an agent: that adds
    findings and takes none. The bus writes no owner. A source that stops giving an
    owner keeps the one it gave, since an empty field says nothing. An inventory that stops naming an identity keeps its word on it,
    since no load deletes a row. Between two inventories the alphabet decides, so
    an IAM role the agent inventory names too gets the rotation advice for agents.
    A file nothing declares is enough to call an identity an agent, and need never be
    loaded again: `idryx load` lists it with the statement that removes all it said,
    chains and types included (`RemoveSource`, `RemoveUndeclared`). An identity left
    with no type by it is an agent by the best word that remains (`TypeByWord`).
    *(test: `TestWhoseWordAnIdentityIsDoesNotDependOnTheOrder` (every order of
    seven kinds of word), `TestASourceMayCorrectItself`,
    `TestAFileReplacesOnlyItsOwnWord`, `TestWhoseWordAnOwnerIs`,
    `TestWhoAloneCallsItAnAgentIsNamedSafely`,
    `TestAnIdentityWhoseTypeWasRemovedIsWhatTheRestSay` (`internal/model`),
    `TestTheOrderOfLinesDoesNotDecideWhoseWordAnIdentityIs`
    (`internal/ingest/tokenfuse`), `TestShadowMCP` (`internal/detect/detectors`),
    `TestALineOnTheBusDoesNotRenameAnIdentity`,
    `TestAFindingSaysThatOnlyAnUndeclaredStreamCallsItAnAgent`,
    `TestTwoInventoriesDoNotTakeTurnsOverAnOwner` (`cmd/idryx`),
    `TestAnIdentityJudgedAsAnAgentIsShownAsOne` (`internal/server`), and with a database
    `TestALineOnTheBusDoesNotRenameAnIdentityOverPostgres`,
    `TestWhatAnUndeclaredFileSaidOfAgentsLeavesByTheListedStatement`,
    `TestAWordOfAnEarlierReleaseIsReportedUntilItsFileSaysIt`,
    `TestAPassportIsLayeredOntoAnInventoryOverPostgres`,
    `TestPgWhoseWordAnOwnerIsAcrossReleases`,
    `TestPgWhoseWordAnIdentityIsAsInMemory`,
    `TestPgTwoLoadsAtOnceSettleWhoseWordItIs`,
    `TestPgALoadOfThousandsIsSettledWhole`,
    `TestPgWhoseWordAnIdentityIsAcrossReleases`; gate: M149 to M189, M222 and M223 of
    `scripts/postgres-parity-mutants.sh`; scenarios:
    `features/the-bus-does-not-rename-an-identity.feature`)*

24. **`detect --every` delivers each finding once, loses none, and ends only on
    a signal or on what no later pass could mend.** `@decided 2026-12-29`: the
    interval is 10m to 168h, 0 or absent is one pass with nothing changed (the
    scheduled jobs that run it rely on that), and `detect` writes findings and no
    other event to its journal. `@claude 2026-12-29`, the shape below.

    One pass at a time (`everyLoop`); the interval runs from start to start and a
    longer pass delays the next. Every pass reads its inputs anew, opens its own
    database connection and its own journal. **What is read once must be listed
    in the README**; add to that list before adding anything a pass does not
    read again.

    Each sink holds what it was given in the last pass only (`ledger`), so memory
    is bounded and a finding that came back is new. A failed delivery is not held,
    and only that sink gets it again; the journal is given one finding at a time,
    so a failed line is the only one written again. **A finding's identity**
    (`fingerprint`) is detector, identity and summary without the moving figures
    (`model.Alert.Same`), plus the event time for the detectors in `eventTimed`. The
    detector that writes a figure says that it moves, and nothing reads one back out
    of the finished line: a summary repeats names from the bus, and one that looks
    like a count would hide the next finding. **A detector whose summary counts how
    often something happened, how long ago, or addresses, writes the figure with `say`
    and `grown{}`; one that counts another set it found (admins, sources, permissions,
    countries, devices) and does not name
    all of it writes `members{}`, which puts a hash of the whole set into `Same`**
    (`internal/detect/detectors/summary.go`): one more admin past the bound, or one in
    place of another, is news. Addresses are left out because they move: four of them,
    one replaced each pass, were a finding a pass. **One that stamps an event's time
    adds itself to `eventTimed`.**

    A pass that fails is reported and forgets nothing. A signal lets a pass run
    `everyGrace` longer, under `docker stop`'s ten seconds, and then leaves it
    once the journal line in progress is written (`journalGate`).
    *(test: `cmd/idryx/every_test.go`, `every_signal_test.go`, and with a
    database `TestEveryReadsTheDatabaseAsItIsNow`; `eventTimed` against the
    detectors' source: `TestEveryEventTimedDetectorsAreListed`; gate:
    `scripts/detect-every-mutants.sh`, V1 to V18, with three cases in
    `gates-have-teeth.sh`; the figures of every detector that counts:
    `TestAFigureThatGrowsIsNotPartOfWhatTheFindingIs`,
    `TestAnotherMemberOfWhatWasFoundIsAnotherFinding`,
    `TestANameThatReadsLikeAFigureIsAName` (`internal/detect/detectors`), M205 to
    M219 of `scripts/postgres-parity-mutants.sh`;
    scenarios: `features/detect-every.feature`. That a new detector is added to the
    first of these is held by review, not by a gate)*

25. **An event in an agent's name is no proof that the agent is attested, unless
    its producer records that it had checked a credential of the agent.**
    `@decided 2026-12-29`. Any event under the established name used to take
    `claimed_agent_unattested` away, one of an unknown type in a file nothing
    declares as well. The rule was built on the reading that a bus event means some
    infrastructure established the identity. For most events that is not so: the
    agent id of a tokenfuse event is a header, and that of a wardryx decision under a
    static key is the caller's word.

    **One list, `proven` in `internal/ingest/tokenfuse/proven.go`**, read from what
    each producer writes: vouchryx `delegation_issued`; wardryx `policy_allow`,
    `policy_deny` and `approval_requested` with `identity_source` `agent-token`; any
    tokenfuse event with a `delegation_proof` whose chain ends in the agent it names.
    **A static key is no proof, in any plane**: that is `client-key` of wardryx and
    every event of scopyx, whose one key behind the tokenfuse broker any client uses.
    Add to the list only from the producer's code, and never for a type because it is
    new.

    **Named limits, not defects.** A declared stream is a file with the NAME of a
    known producer. Nothing else is checked, so whoever can create or append to such a
    file in the directory idryx reads is believed: each journal has to be writable by
    its own producer only (SECURITY.md). Without `WARDRYX_AGENT_TOKEN_ISSUER`, which is
    the default, `agent-token` is what the caller of wardryx reported, for any agent,
    and the event does not say so. A proof has no age: one old event silences for as
    long as the graph holds it, as any event did before. A file nothing declares is
    not asked for proof, and does not vouch for a claim in `claimed_agent_unknown`
    either: that asks `model.Identity.Known`, a positive word. Never read "not
    undeclared" as "somebody vouches": a row is left with no source by the statement
    that removes what a file said, and its events stay. An event 1.4.2 or earlier
    stored has no source, as one of a log has none, and a word of an earlier release
    has no file: such rows count as known until their source is loaded again, and one
    whose file is gone from the bus stays so until the operator removes it, by the
    statements in the release note of 1.5.0.

    The answer is kept with the event (`model.Event.Proven`, `events.proven`,
    `event_sources.proven`) and is no part of the event's natural key: two copies of
    which one is proven are one proven event. A row from before 1.5.0 says no until
    its file is loaded again, since nothing in it tells the two apart.
    *(test: `TestOnlyACheckedCredentialSaysTheAgentIsAttested` (`cmd/idryx`, every
    case of the list and what looks like it),
    `TestAnAgentIsSilentOnceAPlaneHasCheckedItsCredential`
    (`internal/detect/detectors`), `TestOnlyADeclaredFileIsAskedForProof`
    (`internal/ingest/tokenfuse`), and with a database
    `TestOnlyACheckedCredentialSaysTheAgentIsAttestedOverPostgres`,
    `TestPgAProvenEventAsInMemory`; for the claim nobody has on record,
    `TestAnUndeclaredFileDoesNotVouchForAClaim`, `TestACleanUpDoesNotVouchForAClaim`,
    `TestARowOfAnEarlierReleaseVouchesUntilItsFileIsLoadedAgain` (`cmd/idryx`) and `TestOnlyAPositiveWordMakesAnIdentityKnown` (`internal/model`);
    gate: M190 to M204, M220, M221 and M224 to M226 of `scripts/postgres-parity-mutants.sh`; scenarios:
    `features/an-event-is-not-an-attestation.feature`)*

## Decisions that have no gate yet

**A correction first, because this section was wrong about its own repository.**
It said every invariant was held by prose alone and singled out invariant 5 as
the highest-value untested one. Invariant 5 was already largely held: all 22
detectors have their own test file, and the ones read assert "expected a
finding, got none" through a helper rather than by counting.

The wrong conclusion came from pattern-matching test sources for
`len(alerts) == 0` and believing the count. It missed every helper-based
assertion, which is most of them. **Set a marker from evidence: read the test,
do not match it.**

What is genuinely missing is structural, not behavioural, and it is now
`scripts/detectors-complete.sh`. The registry in `cmd/idryx/main.go` is a
hand-maintained list of 22 constructions. A detector that exists and is never
registered never runs, and it reads as coverage in every review: the file is
there, its tests pass, and no identity graph is ever shown to it. The check
also refuses a registry naming a constructor that does not exist, and a
detector arriving with no test file at all. All three verified by breaking.

Both properties are true today. That is the point: a ratchet against a
regression, not a repair.

**Invariant 4 is now `scripts/ebpf-optional.sh`, and writing it disproved the
plan this section carried.** The plan was to build with `sandbox.mod`. That
turned out to rest on a file that is not in the repository: `sandbox.mod` is
excluded through `.git/info/exclude`, which is a per-clone file that is never
committed and never travels, so nobody who has ever cloned idryx has had it.
It also does not build. `go build -modfile=sandbox.mod ./...` fails on
`cilium/ebpf` and on two `agent-stack-go` packages, so even on the one machine
that has it, it has not been proving anything.

Cross-compiling the whole tree for darwin and windows proves the same property,
from files that are committed, and needs no second module file kept in step by
hand. The gate does that, and separately requires the `!linux` stub in
`cmd/idryx/ebpf_other.go` to name the platform and to return an error on every
path: a stub returning an empty result and no error is the exact failure
invariant 4 exists to prevent, a partial graph presented as complete.

**Invariant 6 is gone, and `sandbox.mod` with it** (@decided 2026-08-01: approved, the invariant and the file are removed).
It said sandbox.mod "exists to prove the core builds without the eBPF
dependency" and "is not a scratch file". All three claims were false: it was
never in the repository, it did not build, and it also excluded
`agent-stack-go`, which invariant 3 says is the ONLY source of the wire types
and therefore never optional. It was measuring the wrong boundary, from a file
nobody had.

**The property it wanted was real, and it now holds for the first time.** Until
2026-08-01 the tree cross-compiled for windows while dragging all 19
`cilium/ebpf` packages into a build that can never use them, because bpf2go
tags its output by ARCHITECTURE with no OS constraint and has no flag to add
one. Putting `linux &&` in front of those two tags takes darwin and windows
from 19 packages to zero, with linux unchanged. That is the supply-chain claim
"the eBPF layer is optional" actually being true rather than merely sounding
true, and part 2 of the gate now holds it.

**One visible debt, chosen over an invisible one.** Those two files are
bpf2go output marked `DO NOT EDIT`, so a regeneration removes the `linux &&`
silently. The gate fails on the next push when it does, and a note beside the
`//go:generate` line in `capture_linux.go` says to put it back. A wart that
trips a check beats a correctness property nobody is watching.

**One thing worth keeping about how this was verified.** Two of the four break
tests were wrong before the check was. The first mutation of the stub failed
the build on unused imports rather than tripping the silent-skip detector, so
it went red for the wrong reason; the second used `golang.org/x/sys/unix` as a
Linux-only import, and it compiles for darwin and windows both. A break test
that goes red proves nothing until you know which line made it red.
**Held by this file alone: invariants 1, 2, 3 and 7.**

- **Invariant 3** is checkable by asserting no local type duplicates a shared
  one, but is only worth writing if a duplicate ever appears.
- Invariants 1 and 2 are judgement and probably stay judgement.
- **Invariant 7** is prose today and has a known point at which it stops being
  prose: the moment radar emits agent-event NDJSON, a check can require that
  shape and refuse a terminal-table build. Written down here rather than left
  as an intention, because a rule about where work happens is exactly the kind
  nobody notices breaking: the next capability added in the wrong repository
  compiles, passes its own CI, and reads as progress.

**The sensor's attach point moved off the syscall boundary on 2026-09-09**, and
what is left here is the record of the attempt that did NOT ship. The move is
invariant 15; this entry exists so nobody rebuilds the rejected shape.

**What was built and rejected**: `fentry` on `inet_stream_connect` and
`inet_dgram_connect` (TAIPANBOX/idryx#74, closed unmerged). It closed the race
and io_uring, and cost more than it bought. `security_socket_connect` runs
inside `__sys_connect_file` BEFORE `sock->ops->connect`, so hooking the
protocol's connect loses every attempt an LSM denied, which is the event this
tool exists for. `fentry` needs a BPF trampoline, which arm64 gains only at 6.4,
moving the floor from 5.8 and taking Graviton on Amazon Linux 2023, Debian 12
and Ubuntu 22.04 with it. SCTP and MPTCP on 6.1 to 6.3 bypass both functions
uncounted.

The branch is kept as the design record: `feat/the-sensor-reads-the-kernels-own-copy`,
closed as TAIPANBOX/idryx#74, with the review's findings in its closing comment.

26. **An agent's risk level is made of its findings and of what was read, and
   of nothing else; `baseline` needs every needed plane read and the agent seen
   in it** (@decided 2026-12-29). The five levels are `critical`, `high`,
   `elevated`, `unknown` and `baseline`, and no data is `unknown`. The floor is
   the worst severity of the agent's findings (medium reads `elevated`). One
   rule, one step: at `high`, a high finding of class `behaviour` together with
   a high finding of another class is `critical`.
   *What is read* (@decided 2026-12-30): a plane is read only where a source
   that carries its events was loaded (`egress` needs a flow and
   `spend_firewall` a gateway's journal), and every loaded FILE is fresh (48
   hours, by its load and, for a journal, by its newest record), gave a record
   and refused none. A record more than an hour ahead counts as refused and
   feeds no windowed detector. A journal known to be quiet is declared
   (`--quiet`) and printed. The event planes must also hold an event of the
   agent from the last 30 days, the inventory planes must describe it, and a
   finding marked `Alert.Gap` says it was not observed. A detector whose own
   journal was not read is named on a plane that is.
   *Claims* (@decided 2026-12-30): a finding about a `claimed:` subject raises
   no level, and at medium or above takes `baseline` away. A subject with
   findings and no level is listed.
   *Over `--db`* (@decided 2026-12-30): `idryx load` marks its files as not read
   before the data and records them after it, one load of a source at a time;
   a file's name on the bus never gives a source its stream may not carry, and
   a bus load never takes the inventory's rule of replacement; the record and
   the graph are read in one transaction; the latest load of an
   inventory replaces its source's other files, and a journal replaces only a
   whole file of its own name. `internal/risk` reads the graph for who the
   agents are, what saw them and the context shown; it judges no fact a detector
   judges. The reference model in `internal/risk/model_test.go` decides every
   scenario a second time by rules of its own. *(test: `internal/risk`,
   `cmd/idryx/risk_test.go`, `cmd/idryx/risk_db_integration_test.go`,
   `internal/graph/loadrecord_integration_test.go`, `scripts/risk-mutants.sh`;
   gate: `scripts/detectors-complete.sh` holds that every detector has a class
   and a plane, and that every plane is waited for or listed as not)*

27. **A level never stands without its reasons** (@decided 2026-12-29). Every
   level above `baseline` comes with the detector and severity of each finding
   behind it, with the planes that were not read or did not see the agent, or
   with the finding about a claim of its name (`claimed:<detector>:<severity>`).
   There is no weighted score. Reasons carry detector names, severities and
   plane names, never a finding's summary and never a person's id, and stand in
   one order: the same graph gives the same bytes. *(test:
   `TestALevelNeverStandsWithoutItsReason`, `TestReasonsAreExactAndOrdered`,
   `TestSameGraphSameOutputByteForByte`)*

28. **`/api/risk` is `idryx risk`, and the dashboard never draws a missing level
   as `baseline`** (@decided 2026-12-29). The route gives the bytes of
   `idryx risk --format json` on the same sources, planes and quiet journals,
   but for the time, and both commands take the two settings through one
   function (`riskFlags`). A served graph ages: the time since it was read is
   added to the age of everything it was read from, so a graph that is not read
   again stops being evidence after 48 hours. The API has no authentication, so
   the levels are computed once for a reading and at most once a minute.
   `no_level` may name a person; `/api/identities` and `/api/alerts` already do,
   under the same limits. In the page `unknown`, a level that did not come and a
   level the page does not know have a dashed frame and no colour of `baseline`,
   and every string of the document is escaped. The page's script is run by node
   in the tests, and CI fails where node is missing. *(test:
   `TestTheRiskRouteGivesTheBytesOfTheCommand`, `internal/server/risk_test.go`,
   `internal/server/risk_page_test.go`; gate: S1 to S18 of
   `scripts/risk-mutants.sh`)*

29. **`agent_risk` is a change or a daily refresh, in a journal with one writer**
   (@decided 2026-12-29). `idryx serve` alone writes `idryx-risk.ndjson`
   (`IDRYX_RISK_EVENTS`), and `idryx detect` alone the findings of
   `IDRYX_EVENTS`; each refuses the other's file. The setting is its own and not
   `IDRYX_EVENTS` because a deployment gives both commands one environment. The
   journal is the only state: what is due is decided by its newest record of the
   agent, read at start and before each pass, so a restart, a torn line, a full
   disk and a rotation need no case of their own. A record dated more than an
   hour ahead is replaced, as `detect` treats such an event. The lock is held on
   the journal for the life of the process, so records are appended through that
   descriptor and not through `event.Writer`, whose own lock would wait for it.
   `data` holds names from code and nothing written about the agent. A fault of
   the journal never stops the dashboard. Its records are not ingested when read
   back: a level is a summary of findings, and as an observation it would keep a
   deleted agent in the graph. Each record carries the SPEC 6.5 `prev_hash` of
   the line before it (@decided 2026-12-30), since a witness takes a line without
   one for a restarted stream. It is computed from the file for every record, by
   the rule of `event.ChainedWriter`, so an empty or rotated file and a cut last
   line start a chain and a restart continues it. The findings journal of
   `detect` is chained too, by `event.ChainedWriter` itself, held by
   `TestTheFindingsJournalIsChainedAcrossRuns` and no mutant. *(test: `internal/events/risk_test.go`, with
   `TestTheJournalAgreesWithAReferenceModel`,
   `TestServeWritesOnlyAgentRiskAndOnlyOnAChange`,
   `TestALevelIdryxWroteIsNoObservation`, `internal/events/chain_test.go`;
   gate: B1 to B30 of
   `scripts/risk-mutants.sh`)*

30. **A skill is what a scan report says it is, and a report that leaves something
   open never reads as "all pinned"** (@decided 2026-12-29). idryx opens no skill
   folder and computes no digest: two programs that compute one digest are two
   answers. Everything known of the report format is in `internal/ingest/skills`,
   pinned to `tokenfuse.skill-scan/v1`; another schema is refused by name, and so is a
   report with a member missing or of another type, since that would read as "no
   finding". A later report of v1 is read: a member not known is passed over, and a
   state, a reason or a severity not known is never the better word. A report says whose the skills are; it does not make its agent a known
   one, since the name in it is the process's own word. A report that names no agent is
   counted and attached to nobody. That and a refused report count as records refused,
   so the plane `skills` is `not_read` for all; a scan that did not look at everything
   names its agent, and leaves that one not observed. No
   report means the plane is not read and nobody is `baseline`; an operator who runs no scan declares the plane out. A load
   replaces the skills of the agents it names, in both stores, unless its scan is the
   older one, which over a database is counted as refused. That is why a run takes
   one `--load skills:`. A name in a report is
   somebody else's text: bounded and escaped in every output. The BOM carries the digest and never the body, a path or
   the text of a finding. *(test: `internal/ingest/skills/skills_test.go`,
   `TestAnAgentWithAnUnpinnedSkillGetsAFindingAndAPinnedOneDoesNot`,
   `TestAChangedSkillOnAPrivilegedAgentIsCritical`,
   `TestWithoutASkillsReportThePlaneIsNotReadAndTheAgentIsNotBaseline`,
   `TestBOMCarriesTheSkillDigestAndNeverItsBody`, `TestASkillsReportDoesNotVouchForTheAgentItNames`,
   `TestAnUnfinishedScanLeavesItsOwnAgentOpenAndNoOther`, and with a database
   `TestAnOlderSkillsReportIsRefusedAndTheFindingStays`, `TestPgSkillsAsInMemory` and `TestPgADatabaseOf150TakesSkillsAndRunsOn150Again`;
   gate: K1 to K50 of `scripts/risk-mutants.sh`; scenarios:
   `features/the-skills-of-an-agent.feature`)*

## Standing rule

An approved architecture decision is **not finished** until it is two things: a
numbered invariant in this file, and a gate in a script or a test if it can be
checked structurally. Until then it is a document, and documents do not stop
code.

When the user approves a decision, add it here in the same session. Do not
defer it, because later is where the drift lives.

## Scope

This repo is **idryx** only. Do not touch the sibling `Qryx` project or its GitHub
repo unless explicitly asked.

**One instruction file.** This is it. `CLAUDE.md` in this repo is a pointer to
this file and holds no content of its own, deliberately: two instruction files
in one repo are two copies of one thing, and two copies of one thing always
diverge. If you add guidance, add it here.
