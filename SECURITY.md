# Security Policy

idryx is a security product, so its own trust boundaries matter. This document
states the threat model, the design invariants that bound idryx's blast radius,
and how to report a vulnerability.

## Reporting a vulnerability

Please report security issues privately, not in public issues or PRs:

- Open a **GitHub private security advisory**:
  <https://github.com/TAIPANBOX/idryx/security/advisories/new>

Include the affected version/commit, a description, and a minimal reproduction.
We aim to acknowledge within a few days and to fix high-severity issues before
any public disclosure. There is no bug-bounty program; we credit reporters in the
advisory unless you prefer otherwise.

## Design invariants

These are load-bearing security properties. A change that breaks one is a bug.

1. **Read-only against the cloud and IdP.** idryx observes; it never mutates the
   IdP, cloud provider, or any monitored system. Remediation is delivered as
   Terraform artifacts and (optionally) a pull request -- never `terraform apply`.
   Apply stays with the operator and their CI. The `ebpf-capture` sensor (see
   below) is the one place idryx asks for elevated privilege at all, and even
   there it only ever reads kernel-exposed connection metadata -- it cannot
   mutate the host it runs on either.
2. **Detection is deterministic.** Detectors are statistics and rules over the
   graph. No LLM is ever in the detection path; LLMs may only ever be an
   interface layer (NL queries, explanations).
3. **Inputs are untrusted.** Every connector input -- IdP logs, IAM dumps, agent
   and MCP inventories, egress logs -- is attacker-influenced data. Fields that
   flow to a sink (a filename, a shell/`gh` argument, HTML/JS, SQL) must be
   neutralised for that sink's context.

## Threat model

### Trust boundaries

| Boundary | Untrusted side | Defense |
| --- | --- | --- |
| Connector ingest | log/inventory JSON (identity IDs, policy names, hosts) | parsed into a typed model; never `eval`'d or shelled |
| Dashboard (`serve`) | identity IDs etc. rendered into HTML/JS | client-rendered from JSON APIs; `esc()` for HTML, `escJS()` for JS-string-in-attribute contexts |
| JSON API | same fields returned to clients | `encoding/json` (data, not markup) |
| Remediation artifacts (`--out`, `--open-pr`) | identity IDs used as filenames | `SanitizeName` whitelists `[A-Za-z0-9._-]`; collisions de-duplicated; no path traversal |
| Enforcement (`--open-pr`) | identity/policy names as `git`/`gh` arguments | executed via `exec.CommandContext` with an argument slice -- **no shell**, so no command injection; a preflight verifies a clean git work tree and authenticated `gh` before any branch is created |
| Postgres (`--db`, `--save-db`) | event/identity/remediation rows, when each source was last loaded and how many of its records were refused | parameterized queries only (pgx); no string-concatenated SQL |
| eBPF sensor (`ebpf-capture`) | raw kernel tracepoint data (pid, process name, destination ip:port) | fixed-size ring buffer records validated by exact byte length before parsing; malformed/short records are skipped, never trusted as control data; the eBPF program itself only ever reads, never writes, kernel or process memory |
| `ai-inventory --code-scan` | a qryx ai-inventory document, a file somebody else could have edited | read at most 32 MiB; the schema string is checked first and an unknown one is refused; every string kept is escaped and cut, at most 512 providers and 32 labels each are carried, a provider that is not a registered id is set aside, and each cut is counted in the report's limits; the document never reaches a command, a path or a query |

### eBPF network sensor (`ebpf-capture`)

`internal/ebpfcapture` is idryx's one privileged, host-level connector -- every
other connector reads logs/inventory a caller already has; this one asks to run
as root (or with `CAP_BPF`+`CAP_PERFMON`) on a real Linux host, kernel 5.7 or later, so it can attach
a small BPF program to the `sys_enter_connect` tracepoint and observe outbound
`connect()` calls directly from the kernel. That is a materially different
trust posture from the rest of idryx, so it gets its own explicit callout
rather than folding into the table above:

- **Scope of what it reads.** Only the arguments of `connect()` calls already
  visible to any process on the host with tracing permissions: the calling
  PID, its `comm` (short process name), and the destination `AF_INET`
  address/port. It never reads packet payloads, never terminates or inspects
  TLS, and captures no data after the connection is established (`Bytes` is
  always `0` in its output -- see `internal/ebpfcapture/flow.go`).
- **A provider address wears its hostname only on port 443, the one port
  those providers serve.** Resolvers choosing a source address per RFC 6724
  `connect()` a UDP socket to every candidate address of a multi-address name
  and send nothing: Go on port 53 (`net/addrselect.go`, `srcAddrs`), musl on
  port 65535 whenever the results span both families. Both were measured on
  2026-09-08 under this sensor; glibc showed no such probe. Rendered under the
  hostname, such a flow reads as an API call to every detector downstream:
  `unmanaged_egress` graded a 20-line `net.LookupHost` program HIGH, graded the
  sensor itself HIGH for resolving its own host list, and would grade any
  Alpine process on a dual-stack host the same way. The sensor keeps such a
  flow in the log under its raw address and never under a provider hostname,
  so it is graded like any other unattributed connect. A rendering rule, not a
  filter: nothing the kernel reported is dropped. It first excluded port 53
  alone; naming resolver ports one by one chases libcs, naming the port the
  API is served on does not.
- **Self is decided by the tgid the sensor's own PID namespace assigns, never
  by the kernel's pid.** `bpf_get_current_pid_tgid()` numbers a task in the
  initial namespace and `os.Getpid()` in the sensor's own, so inside a
  container the two never agree: on 2026-09-08 a filter comparing them let the
  sensor report 16 of its own 21 flows (TAIPANBOX/idryx#66). The program is
  now told the sensor's namespace (the dev and inode of `/proc/self/ns/pid`,
  set before load) and reports each task's tgid as that namespace sees it via
  `bpf_get_ns_current_pid_tgid()`, zero for a task outside it; userspace
  filters on that field alone, and reads a claimed identity from `/proc` under
  the pid this namespace can actually address. Re-run the same way after the
  change: 3 flows, none the sensor's own, and the `AGENT_PASSPORT_ID` of a
  neighbouring process read correctly from inside the container. This needs
  Linux 5.7 or later; an older kernel refuses to load the program rather than
  running with a filter that matches nothing.
- **The BPF program is load-only, not enforcement.** `connect.c`'s
  `on_connect` handler only copies fields into a ring buffer; it never
  returns a non-zero verdict that could block or alter the syscall. A kernel
  new enough to reject the program's BTF/CO-RE relocations, or a missing
  `/sys/kernel/btf/vmlinux`, fails the whole sensor loudly at startup -- see
  `Run`'s error wrapping in `capture_linux.go` -- it never fails silently into
  a partially-working state.
- **`comm` is a process-supplied, not kernel-verified, identity.** Any process
  can rename itself (`PR_SET_NAME`/`prctl`), including immediately before or
  after the `connect()` call this sensor observes. The resulting
  `proc:<comm>`-prefixed graph identity (see `ebpfcapture.Identity` and the
  `unmanaged_egress` detector) is intentionally coarse and stated as such: it
  answers "was a connection with this reported process name observed here,"
  not "which specific governed agent made this call." A host already
  compromised enough to run an evasive agent could rename that process to
  dodge or spoof attribution -- the sensor's honest job is only to catch
  network activity with **no** attribution at all (no IAM, agent-event, or
  Passport record whatsoever), which is a real gap it closes regardless of
  this limitation, not a claim that it resolves identity reliably under an
  adversarial host.
- **The attach point is `__sys_connect_file`, and it moved there on 2026-09-09
  to close three defects the syscall boundary had.** The
  `sys_enter_connect` tracepoint fires at the moment the syscall enters, where
  the destination address is still a pointer into the calling process's memory
  that the kernel has not copied yet. All three were measured against that
  build rather than reasoned about, and all three are closed.

  - **A second thread could change the address after this sensor read it and
    before the kernel did.** `__sys_connect` copies it with
    `move_addr_to_kernel` some instructions later, and the sensor recorded
    whichever bytes it saw first. A two-thread probe on a 10-CPU kernel, ground
    truth taken from `connect()`'s own return value, made the tracepoint build
    record a destination the kernel never used **58 times in 20,000
    connections**, 126 in 30,000 and 221 in 25,000.
  - **io_uring was not observed at all.** `IORING_OP_CONNECT` copies its address
    at submission and calls `__sys_connect_file` directly, so it never reached
    the tracepoint. One io_uring connection and one ordinary one in the same
    capture gave one flow. Nothing was counted either, so an operator saw a
    quiet host rather than a gap.
  - **The length the caller passed was never consulted.** A sockaddr the kernel
    is about to refuse for being too short was read as though it were whole, and
    whatever lay after it in the caller's buffer was reported as an address.

  The sensor now reads the address the kernel copied, so no thread can swap it;
  io_uring reaches the same function, so it is seen; and `addrlen` is its third
  argument, so a short address is counted and never reported. Measured on
  Linux 7.0.12 aarch64: two flows reported (IPv4 and IPv6), 13 connects over
  other families counted, and exactly the 4 deliberately short ones counted as
  such.

  **Measured on x86_64 too, 2026-09-27**, closing the gap the release notes
  named: `ghcr.io/taipanbox/idryx:v1.0.0 ebpf-capture --duration 70s`, a
  privileged container sharing the host PID namespace, on Debian's own kernel
  (`6.12.107+deb13-amd64`, BTF present), captured 349 flows in 70 seconds and
  exited 0, with 91 connects over other families counted and named rather
  than dropped. This is also the first live capture against a real governed
  agent rather than a synthetic one: a Hermes agent (`AGENT_PASSPORT_ID` set)
  took one turn through a TokenFuse gateway, and every one of its own flows
  carried `claimed:agent://taipanbox.dev/hermes/alpha`. The gateway's own
  upstream to the model provider appeared as
  `proc:tokio-rt-worker@... -> api.anthropic.com:443`, the provider's
  hostname on port 443 (this section's own rule), and it belongs to the
  gateway's process, never the agent's: no connection from the agent went to
  the provider directly. The agent did connect directly, on start, to the
  addresses `pypi.org` and `files.pythonhosted.org` resolve to, which the
  gateway never sees, because nothing on this cluster puts an egress plane in
  front of that path (see `unrouted_egress` below, and the estate's own
  egress connector, `scopyx`, not deployed here). This closes the "x86_64 is
  built and gated, not run" line in the 1.0.0 release notes; it has still not
  run on a real fleet or a cloud host, only on this one lab cluster's node.

  **What this is NOT.** Not a claim of unevadability: a host compromised enough
  to load kernel code, or to reach the network by a path that never calls
  `__sys_connect_file`, is outside it entirely. `comm` remains what the
  paragraph above says it is.

  **What it costs, said plainly.** A kprobe reaches its arguments through
  per-architecture register macros, so the sensor is now compiled for **amd64
  and arm64** and builds for nothing else. The tracepoint build was
  architecture-independent and so nominally covered every architecture its
  toolchain targets; it had run on two. The alternative, `fentry`, needs a BPF
  trampoline that arm64 gains only at 6.4, which would have cost Graviton on
  Amazon Linux 2023, Debian 12 and Ubuntu 22.04. A narrower true claim was
  preferred to a wider aspirational one.

- **JA3/JA4 TLS fingerprinting is out of scope permanently, not for this
  version.** It would require reading the ClientHello, which is reading what
  the application wrote into its socket, and that contradicts all three clauses
  above: payloads, TLS inspection, and data after the connection is
  established. A ClientHello is plaintext, so nothing would be decrypted, but
  the promise is not about encryption; it is about this sensor not looking
  inside data at all. Decided 2026-08-09: the promise stands and the
  fingerprint does not happen.
- **DNS-tunnel detection is also out of scope permanently**, decided
  2026-08-09, and the reasoning corrects something this file said until that
  day. It was listed as deferred "which does not need to read a payload", and
  that was wrong. A DNS tunnel encodes its data in the QUERY NAME
  (`k7fq2b3x.dGVzdA.tunnel.example.com`), which lives in the body of the DNS
  request. This sensor sees that a process connected to a resolver and nothing
  else: measured on the live capture above, every DNS flow rendered as
  `172.31.0.2:53`. Distinguishing a tunnel from ordinary browsing needs the
  name, the name is a payload, and that is the same wall JA3/JA4 met.

  A second limit would remain even if the first were solved, and it is worth
  recording because it is not obvious: most DNS goes over UDP with no
  `connect()` at all. The live capture saw `systemd-resolve` only because
  systemd connects its socket. A process resolving names any other way is
  invisible to this sensor entirely, so a volume-based approximation would be
  silent on an unknown share of real traffic while looking like coverage.

- **Corroborating a claimed identity: begun 2026-08-10, and narrower than it
  sounds.** Resolving a process to a governed identity was already partly built
  (agent-passport SPEC 3.3, read as a *claim*), and what was missing was
  checking a claim against the graph rather than believing it. The
  `unrouted_egress` detector does one form of that: it takes the web-egress
  enforcement point's own journal as proof that a claim names an agent that
  plane governs, and then judges that agent's directly-observed connections
  against the fact that a governed fetch is made by the enforcement point's
  process and never by the agent's.

  **Attestation joined it the same day**, `claimed_agent_unattested`, and it is
  the last comparison the graph supports. The binding itself is never checked
  and cannot be: there is no connector to any attestation plane, and reading a
  handshake is reading what the application wrote into its socket, which the
  promise above forbids for the same reason JA3/JA4 was decided against. What it
  compares is two facts already here: an organisation declaring a strong binding
  for an agent, and a graph in which the only runtime carrier of that name is a
  process that named itself. An event on the bus in the agent's name counts against
  it only where its producer records that it had checked a credential of the agent
  (AGENTS.md invariant 25 has the list). A name in a header does not, and neither
  does one that came with a static key.

  **Whoever can create or append to a file with a producer's name, in the directory
  idryx reads, is believed.** A stream is declared by the name of its file and
  nothing else: idryx checks no signature and no owner of the file. So a neighbour
  that creates `vouchryx.ndjson` with one `delegation_issued`, or appends to
  `tokenfuse-mcp.ndjson` a line with a `delegation_proof`, silences this finding for
  any agent it names. Make each journal writable by its own producer only, and let
  nobody else create files in that directory. A file whose name nothing
  declares proves nothing here, and does not vouch for a claim in
  `claimed_agent_unknown`.

  **A wardryx decision is as good as its configuration.** `identity_source`
  `agent-token` means that wardryx verified the token only where
  `WARDRYX_AGENT_TOKEN_ISSUER` is set. It is not by default, and then the word is what
  the caller of `/v1/decide` reported, for whichever agent it named. The event does
  not say which of the two it is.

  **Owner and parent are decided against rather than pending**, and the
  difference matters to anyone reading this as a roadmap. Owner has no observed
  counterpart: no packet, event or syscall carries ownership, so it can be
  checked for presence and never against behaviour. Parent has one the spec
  allows to differ, since SPEC 4.2 is an org chart and SPEC 5 is a per-request
  chain, so their disagreement is not evidence.

  Two things none of this establishes, said here because "corroborated" would
  overstate both. It does not make the claim true: such a journal entry says
  that a plane checked a credential of an agent of that name, at some time, and
  the process on the host still only says it is that agent. And making a claim
  ATTESTED is permanently out of scope at this layer.

  Beaconing shipped on 2026-08-09 and is no longer on this list. It works from
  connection timing alone, taken from the kernel's own clock, which is what
  made it possible inside the promise above.
  This version mirrors what TokenFuse's own `crates/radar` sensor ships
  today, not the originally-specced full scope.
- **The compiled program in this repository is derived from the C beside it,
  and it is checked.** `internal/ebpfcapture/bpf_bpfel.o` and `bpf_bpfeb.o` are
  compiled binaries kept in git, and `//go:embed` puts them inside every
  released binary and every published image. They are the one artifact here a
  reviewer cannot read: a pull request shows "Binary files differ". Since
  2026-09-09 `scripts/object-matches-its-source.sh` recompiles `connect.c` in a
  throwaway copy of the tree, from the committed `vmlinux.h` and with a pinned
  clang, and requires the result to be byte for byte the committed object. It
  refuses to report success when it cannot measure: no compiler, the wrong
  version, a mismatched stripper, or no committed object left to compare.

  **This paragraph said something weaker and wrong until that day**, and the
  correction is left here rather than quietly replaced. It claimed the
  `ebpf (build)` job made `connect.c` drifting out of sync with the committed
  output fail CI. It did not. That job regenerates `vmlinux.h` from the runner's
  own kernel and runs `go generate` over the top, which overwrites the committed
  object before anything compares it, so it proved the C still compiles and
  nothing else. Measured on 2026-09-09: the object committed the day before did
  not reproduce from its own source under the compiler that job installs, by two
  redundant register initialisations a newer clang removes. Benign, and
  indistinguishable at the time from a substituted program.

- **CI builds it and never loads it.** The `ebpf (build)` job still regenerates
  `vmlinux.h` from the runner's own BTF and rebuilds, which is the CO-RE
  portability claim: `connect.c` compiles against a real, current kernel's own
  types. It never attaches the program or reads a packet: that needs a
  BTF-enabled kernel and root, which a hosted runner may not reliably provide.

  So a green CI says the sensor COMPILES against a kernel's types. It says
  nothing about whether the kernel accepts the program or whether the program
  observes anything, and those are the claims this sensor is bought for.

  **Live capture, 2026-08-09**, on a disposable AWS instance (Linux
  6.17.0-1019-aws, BTF present, 7,005,299 bytes), 45 seconds, root:

  | property | result |
  |---|---|
  | program loaded and observed | 28 flows captured |
  | IPv6 | `[2606:4700:4700::1111]:443`, bracketed |
  | cgroup | 25 of 28 flows carried `@cg`; a process started under `systemd-run --scope` landed in its own cgroup, distinct from its parent shell's |
  | self-declared identity | `claimed:agent://acme.example/support/live-bot`, 3 flows, from `AGENT_PASSPORT_ID` on a live process |
  | provider resolution | `api.openai.com:443` rather than a bare address |
  | sub-second precision | all 28 timestamps carried a fraction |
  | out-of-scope traffic | *"not reported -- 29 connect(s) over other address families (AF_UNIX, netlink, ...), 0 unreadable sockaddr(s)"* |

  That last row is the one nothing but a live kernel can establish: 29 AF_UNIX
  connections were counted and deliberately not reported, which is invariant 4
  doing its job on real traffic rather than in a fixture.

  Feeding the capture through `idryx detect` produced 7 alerts, including
  `claimed_agent_unknown` (critical: a process declared an identity no Passport
  in the graph names, and reached a model API), `shadow_ai`, four
  `unmanaged_egress`, and `beaconing`:

  > *5 connections to 93.184.216.34:80 on a regular cadence: every 5s, varying
  > by 0%. A heartbeat, not work; identify what schedules it.*

  Worth recording precisely because it disagreed with the operator: the beacon
  was generated with `sleep 3`, and the detector measured 5s. Both are right.
  `sleep 3` plus the connection itself is a five-second period, and the
  detector reported the traffic rather than the intention behind it.

### What idryx deliberately does NOT defend against

- **The contents of generated Terraform.** Remediation `.tf` is a human-readable
  proposed diff, not a drop-in file: a human is expected to review it, fold the
  change into their own configuration, and apply through their own plan/apply
  workflow. idryx does not execute it; an operator who applies unreviewed
  generated IaC owns that risk.
- **Credentials and access for the connectors themselves.** idryx reads whatever
  logs/inventory you feed it; securing those exports and any cloud read
  credentials is the operator's responsibility.
- **The Postgres instance.** idryx uses the DSN you provide; database access
  control and network exposure are out of scope.
- **`idryx serve` as a public endpoint.** The dashboard is read-only and has no
  authentication; run it behind your own auth/network controls, not on the open
  internet.

## Supported versions

idryx is pre-1.0; only `main` is supported. Fixes land on `main` and are not
backported.

## Verifying a build

Every change must pass the full gate before merge: `gofmt -l .` clean,
`go vet ./...`, `staticcheck ./...` (zero findings), and `go test ./...`. CI also
runs `go test -race` and the Postgres-backed integration tests. See
[`AGENTS.md`](AGENTS.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md).
