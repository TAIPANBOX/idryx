// Command idryx ingests identity logs and reports ITDR alerts, either to the
// terminal/sinks (detect) or over a read-only web dashboard (serve).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/TAIPANBOX/idryx/internal/aiusage"
	"github.com/TAIPANBOX/idryx/internal/bom"
	"github.com/TAIPANBOX/idryx/internal/detect"
	"github.com/TAIPANBOX/idryx/internal/detect/detectors"
	"github.com/TAIPANBOX/idryx/internal/ebpfcapture"
	"github.com/TAIPANBOX/idryx/internal/enforce"
	"github.com/TAIPANBOX/idryx/internal/events"
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/ingest"
	"github.com/TAIPANBOX/idryx/internal/ingest/passport"
	"github.com/TAIPANBOX/idryx/internal/ingest/skills"
	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
	"github.com/TAIPANBOX/idryx/internal/ingest/tokenfuse"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/remediation"
	"github.com/TAIPANBOX/idryx/internal/report"
	"github.com/TAIPANBOX/idryx/internal/risk"
	"github.com/TAIPANBOX/idryx/internal/server"
	"github.com/TAIPANBOX/idryx/internal/sink"
)

// version is overridden at build time via -ldflags.
var version = "dev"

// errSinkDelivery marks a runDetect error caused by one or more configured
// alert sinks (--slack/--webhook/OTLP) failing to deliver, as opposed to a
// setup/input error (bad flags, an unreadable file, a graph that failed to
// build). Detection and rendering (report.Human/report.JSON) already ran and
// are unaffected; this only marks delivery as having failed. main() maps it
// to its own exit code (exitSinkDelivery) so a cron/CI caller can tell "the
// scan ran and alerts existed but did not reach their destination" apart
// from "the invocation itself was broken" by checking $?, without scraping
// stderr text.
var errSinkDelivery = errors.New("one or more alert sinks failed to deliver")

// exitSinkDelivery is the process exit code for errSinkDelivery.
//
// idryx has exactly one other meaningful exit code today: 1, for any other
// error (see main() below) -- there is no --fail-on flag and no
// findings-threshold exit code in this repo to collide with (that is a
// tokenfuse/mcp-scan feature; idryx has never had one), and no existing use
// of 2 either.
//
// This picks 3, not 2, on purpose: idryx's sibling tokenfuse uses 1 for
// "findings met --fail-on's threshold" and 2 for "a bad --fail-on value" in
// its own mcp-scan command (crates/gateway/src/main.rs). idryx has no such
// flag today, but if it ever grows one that mirrors that convention, this
// choice leaves both of tokenfuse's codes free for it to reuse verbatim,
// rather than a sink-delivery failure quietly squatting on either meaning
// first.
const exitSinkDelivery = 3

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "idryx:", err)
		code := 1
		if errors.Is(err, errSinkDelivery) {
			code = exitSinkDelivery
		}
		os.Exit(code)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return fmt.Errorf("no command given")
	}
	switch args[0] {
	case "detect":
		return runDetect(args[1:])
	case "risk":
		return runRisk(args[1:])
	case "bom":
		return runBom(args[1:])
	case "ai-inventory":
		return runAIInventory(args[1:])
	case "serve":
		return runServe(args[1:])
	case "load":
		return runLoad(args[1:])
	case "remediate":
		return runRemediate(args[1:])
	case "ebpf-capture":
		return runEBPFCapture(args[1:])
	case "version":
		fmt.Println("idryx", version)
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: idryx <command> [flags] <log.json>

commands:
  detect        ingest a log, run detectors, print/deliver alerts
  risk          ingest a log, give every agent one risk level with its reasons
  bom           ingest a log, emit an Agent Bill of Materials (CycloneDX JSON)
  serve         ingest a log and serve a read-only web dashboard
  load          ingest a log into a Postgres graph (--db)
  remediate     generate Terraform right-sizing snippets for unused permissions
  ebpf-capture  capture live outbound connections via eBPF, write an egress log (Linux, root, see SECURITY.md)
  version       print version

detect, bom, serve and remediate also accept --db to read from Postgres, or
one or more --load source:path to stitch several sources into one graph
(needed for cross-layer detectors like agent_shadow_tool, which spans
agents + mcp). ebpf-capture's own output is exactly one more --load
egress:<path> away from the same detect/bom/serve/load/remediate pipeline
every other source uses.`)
}

// loadSpec is one source to ingest into the graph: a source kind and the file
// that provides it. ctPath/auditPath optionally enrich aws_iam/gcp_iam with
// observed permission usage.
type loadSpec struct {
	Source    string
	Path      string
	CTPath    string
	AuditPath string
}

// loadList collects repeated --load source:path flags so several sources can be
// stitched into one graph (e.g. agents + mcp, which the agent_shadow_tool
// detector needs together). It implements flag.Value.
type loadList []loadSpec

func (l *loadList) String() string {
	parts := make([]string, 0, len(*l))
	for _, s := range *l {
		parts = append(parts, s.Source+":"+s.Path)
	}
	return strings.Join(parts, ",")
}

func (l *loadList) Set(v string) error {
	src, path, ok := strings.Cut(v, ":")
	if !ok || src == "" || path == "" {
		return fmt.Errorf("--load expects source:path, got %q", v)
	}
	*l = append(*l, loadSpec{Source: src, Path: path})
	return nil
}

// headerList collects repeated --webhook-header "Name: Value" flags. Almost
// every real destination for an alert wants a credential, and a flag is where
// an operator supplies one: idryx never stores it and never reads it back.
type headerList map[string]string

func (h headerList) String() string {
	parts := make([]string, 0, len(h))
	for k := range h {
		parts = append(parts, k)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func (h headerList) Set(v string) error {
	name, value, ok := strings.Cut(v, ":")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if !ok || name == "" || value == "" {
		return fmt.Errorf("--webhook-header expects \"Name: Value\", got %q", v)
	}
	// Canonical so a file and the command line that name a header in different
	// cases land on one key, and the command line's value replaces the file's.
	h[http.CanonicalHeaderKey(name)] = value
	return nil
}

// readHeaderFile reads path under the rules of the operating system this binary
// runs on. See readHeaderFileFor.
func readHeaderFile(path string) (headerList, error) {
	return readHeaderFileFor(path, runtime.GOOS)
}

// readHeaderFileFor reads a file of "Name: Value" lines for --webhook. Blank lines
// and lines starting with '#' are skipped; only the first colon separates the
// name from the value. A malformed line is refused by its number without being
// printed: a line with no colon is exactly where a secret pasted into the wrong
// place would sit.
//
// The file is opened once and the owner rule (headerFileRefusal, which cites the
// PostgreSQL rule it follows) is applied to that open file, so the file checked is
// the file read. Links are followed.
//
// goos names the operating system whose rules apply, so the Windows named skip can
// be tested on any machine. On windows the owner rule is not made: Go reports a
// writable file there as 0666 whatever its ACL. That is a named limit, not a pass;
// the regular-file rule still applies.
func readHeaderFileFor(path, goos string) (headerList, error) {
	f, err := os.Open(path) // #nosec G304 -- path is an operator-supplied flag or environment value, the same trust as the other input paths
	if err != nil {
		return nil, fmt.Errorf("--webhook-header-file: %w", err)
	}
	defer f.Close()

	st, err := statHeaderFile(f)
	if err != nil {
		return nil, fmt.Errorf("--webhook-header-file %s: %w", path, err)
	}
	if err := headerFileRefusal(goos, path, st, os.Geteuid()); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("--webhook-header-file %s: %w", path, err)
	}
	h := headerList{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" {
			return nil, fmt.Errorf("--webhook-header-file %s: line %d is not \"Name: Value\"", path, i+1)
		}
		h[http.CanonicalHeaderKey(name)] = value
	}
	return h, nil
}

// webhookHeaders returns the headers for the --webhook sink. The file's headers
// come first and the command line's after, so a header typed on the command
// line wins over the file for the same name.
func webhookHeaders(file string, flagged headerList) (headerList, error) {
	out := headerList{}
	if file != "" {
		fromFile, err := readHeaderFile(file)
		if err != nil {
			return nil, err
		}
		for k, v := range fromFile {
			out[k] = v
		}
	}
	for k, v := range flagged {
		out[k] = v
	}
	return out, nil
}

// isCredentialHeader reports whether a header name looks like it carries a
// credential: Authorization (and Proxy-Authorization), Cookie, X-Api-Key, or any
// name with key, token or secret in it, compared case-insensitively. It is a
// name test and a warning trigger, not a refusal, so a harmless match costs one
// line on stderr.
func isCredentialHeader(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"authorization", "cookie", "key", "token", "secret"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// warnCredentialHeaders writes one line per credential-looking header given on
// the command line. The value is never written: the line says the process list
// now carries it, and printing it would put a second copy in a log.
func warnCredentialHeaders(w io.Writer, h headerList) {
	names := make([]string, 0, len(h))
	for name := range h {
		if isCredentialHeader(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(w, "idryx: warning: --webhook-header %s carries a credential on the command line, where other users can read it in the process list; use --webhook-header-file or IDRYX_WEBHOOK_HEADER_FILE\n", name)
	}
}

// usageEnrichment pairs a usage-log flag with the inventory source it can
// enrich. --cloudtrail marks which AWS permissions were actually exercised,
// --gcp-audit does the same for GCP roles; both are read at ingest time by
// the connector that owns that source, so neither means anything without it.
var usageEnrichment = []struct {
	flag   string // the CLI flag, for the error message
	source string // the --source/--load name it enriches
}{
	{"--cloudtrail", "aws_iam"},
	{"--gcp-audit", "gcp_iam"},
}

// checkUsageFlags refuses a usage-log flag that has nothing to enrich in this
// run, naming the combination.
//
// Applying the flag is the fix wherever it can apply, and buildGraph now does
// that for --load (where the paths were silently dropped) as well as for a
// single --source. But there are runs where it cannot apply at all: no
// aws_iam/gcp_iam source anywhere, or --db, where the graph comes from the
// database and enrichment already happened (or did not) at `idryx load` time.
// Accepting a documented flag and doing nothing with it is the defect this
// function exists to end, so those runs get an error rather than output that
// looks the same either way.
func checkUsageFlags(source, db, ctPath, auditPath string, loads loadList) error {
	present := map[string]bool{}
	if len(loads) > 0 {
		for _, spec := range loads {
			present[spec.Source] = true
		}
	} else if db == "" {
		present[source] = true
	}

	for _, u := range usageEnrichment {
		given := ctPath
		if u.flag == "--gcp-audit" {
			given = auditPath
		}
		if given == "" || present[u.source] {
			continue
		}
		switch {
		case db != "":
			return fmt.Errorf("%s enriches %s at ingest time and does nothing with --db: run `idryx load --db --source %s --%s ...` to persist the usage, or drop the flag",
				u.flag, u.source, u.source, strings.TrimPrefix(u.flag, "--"))
		default:
			return fmt.Errorf("%s enriches the %s source, which this run does not read: add --source %s or --load %s:<path>, or drop the flag",
				u.flag, u.source, u.source, u.source)
		}
	}
	return nil
}

// withUsagePaths returns spec with the run's usage-log paths attached when
// they apply to its source. Before this, loadList.Set populated only Source
// and Path, so every spec built from --load carried an empty CTPath/AuditPath
// and the enrichment paths in populate() were unreachable from --load mode.
func withUsagePaths(spec loadSpec, ctPath, auditPath string) loadSpec {
	if spec.Source == "aws_iam" && spec.CTPath == "" {
		spec.CTPath = ctPath
	}
	if spec.Source == "gcp_iam" && spec.AuditPath == "" {
		spec.AuditPath = auditPath
	}
	return spec
}

// buildGraph returns an identity graph from one of: a Postgres snapshot (db set),
// several stitched sources (loads set), or a single source file. Exactly one of
// the three is used, in that precedence. passports, when non-empty, is layered on
// top of whichever of the three produced the graph — a Passport document only
// enriches an identity's static metadata (owner/runtime/parent/attestation), it
// never substitutes for a behavioral or inventory source.
func buildGraph(source, privileged, path, db, ctPath, auditPath, passports string, loads loadList) (graph.Reader, error) {
	return buildGraphContext(context.Background(), source, privileged, path, db, ctPath, auditPath, passports, loads)
}

// buildGraphContext is buildGraph with a context that bounds and ends the
// database read.
func buildGraphContext(ctx context.Context, source, privileged, path, db, ctPath, auditPath, passports string, loads loadList) (graph.Reader, error) {
	return buildGraphCovering(ctx, nil, source, privileged, path, db, ctPath, auditPath, passports, loads)
}

// buildGraphCovering is buildGraphContext that also says in read what was read:
// this run's files, or what `idryx load` recorded in the database.
func buildGraphCovering(ctx context.Context, read *coverage, source, privileged, path, db, ctPath, auditPath, passports string, loads loadList) (graph.Reader, error) {
	if err := checkUsageFlags(source, db, ctPath, auditPath, loads); err != nil {
		return nil, err
	}

	if db != "" {
		store, err := graph.OpenPg(ctx, db)
		if err != nil {
			return nil, err
		}
		defer store.Close()
		// What was loaded and the graph are read at one moment, so the record
		// never vouches for a graph a load has changed since.
		snap, recorded, err := store.SnapshotWithCoverage(ctx)
		if err != nil {
			return nil, err
		}
		for _, l := range recorded {
			read.add(risk.Load{Source: l.Source, File: l.File, Age: l.Age, Records: l.Records, Refused: l.Refused, Newest: l.Newest, Identities: l.Identities})
		}
		// The graph arrives already populated, so the operator's privileged
		// set has to be folded in here. Without this, --privileged was
		// accepted and dropped on every --db run: it is applied at `idryx
		// load` time and nowhere else, so `detect --db --privileged
		// alice@x.com` ranked alice exactly as if she were not named, across
		// the ten detectors that raise severity for a privileged identity.
		snap.MarkPrivileged(privilegedSet(privileged))
		if err := loadPassports(snap, passports, read); err != nil {
			return nil, err
		}
		return snap, nil
	}

	g := graph.New(privilegedSet(privileged))

	// Multi-source: stitch every --load into one graph. Cross-layer detectors
	// (e.g. agent_shadow_tool, which needs agents + mcp) only fire here.
	if len(loads) > 0 {
		if err := oneSkillsLoad(loads); err != nil {
			return nil, err
		}
		for _, spec := range loads {
			if err := populate(g, withUsagePaths(spec, ctPath, auditPath), read); err != nil {
				return nil, err
			}
		}
		if err := loadPassports(g, passports, read); err != nil {
			return nil, err
		}
		return g, nil
	}

	// Single source.
	if err := populate(g, loadSpec{Source: source, Path: path, CTPath: ctPath, AuditPath: auditPath}, read); err != nil {
		return nil, err
	}
	if err := loadPassports(g, passports, read); err != nil {
		return nil, err
	}
	return g, nil
}

// loadPassports reads every Agent Passport document under dirOrGlob (a
// directory or glob, per the passport package) and merges each into g via
// AddIdentity — the same enrichment path aws_iam/gcp_iam usage data takes.
// A no-op when dirOrGlob is empty (the flag was not set).
func loadPassports(g *graph.Store, dirOrGlob string, read *coverage) error {
	if dirOrGlob == "" {
		return nil
	}
	ids, rep, err := passport.Load(dirOrGlob)
	if err != nil {
		return fmt.Errorf("load passports: %w", err)
	}
	for _, id := range ids {
		g.AddIdentity(id)
	}
	read.add(described(passportSource, dirOrGlob, ids, rep.Malformed))
	reportPassports(dirOrGlob, rep)
	return nil
}

// reportPassports prints a one-line stderr summary when a passport batch had
// any malformed files, mirroring reportTokenFuse.
func reportPassports(dirOrGlob string, rep passport.Report) {
	if rep.Malformed == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "idryx: passports %s: %d file(s) read, %d malformed\n",
		dirOrGlob, rep.Files, rep.Malformed)
}

// agentBusSources is the set of --source/--load names that share the
// agent-event bus envelope (agent-passport SPEC §6.3) and therefore the
// same tokenfuse.Load connector: TokenFuse, Wardryx, Mockryx and Verdryx
// all write the same taipanbox.dev/agent-event envelope, and Parse/Load
// derive each identity's and event's Source from the envelope's own
// `source` field, never from this map's key (see tokenfuse.go's package
// doc). A file is always attributed to its true producer, regardless of
// which of these four names picked the loader.
var agentBusSources = map[string]bool{
	"tokenfuse": true,
	"wardryx":   true,
	"mockryx":   true,
	"verdryx":   true,
	"scopyx":    true,
}

// streamsEnv names the environment variable that declares what a bus stream
// file may carry, beyond the convention and the table built into
// `internal/ingest/stream`. Read here, at the one door every agent-event-bus
// load goes through, rather than per subcommand: a subcommand that read its own
// copy is a subcommand that could forget to.
const streamsEnv = "IDRYX_STREAMS"

// loadAgentBus reads one agent-event-bus file or glob under the stream rule:
// an event is ingested as the source it claims only when the file it sits in
// may carry that source (AGENTS.md invariant 17). A malformed declaration is an
// error that names the variable and refuses the load, because the rule fails
// closed and a declaration silently ignored would read as a producer that
// stopped being heard.
func loadAgentBus(pathOrGlob string) ([]model.Identity, []model.Event, tokenfuse.Report, error) {
	extra, err := stream.ParseExtra(os.Getenv(streamsEnv))
	if err != nil {
		return nil, nil, tokenfuse.Report{}, fmt.Errorf("%s: %w", streamsEnv, err)
	}
	return tokenfuse.LoadWith(pathOrGlob, stream.Default().Extend(extra))
}

// populate ingests one source spec into g. Inventory sources add identities;
// event sources add events; aws_iam/gcp_iam optionally fold in usage enrichment.
func populate(g *graph.Store, spec loadSpec, read *coverage) error {
	// tokenfuse, wardryx, mockryx and verdryx are hybrid sources on the
	// shared agent-event bus (agent-passport SPEC §6.3): each produces both
	// identities and behavioral events from the same NDJSON envelopes, and
	// spec.Path may be a glob rather than a single file, so they are all
	// special-cased before the generic os.ReadFile below, ahead of the
	// inventory/event dispatch further down.
	if agentBusSources[spec.Source] {
		ids, events, rep, err := loadAgentBus(spec.Path)
		if err != nil {
			return fmt.Errorf("parse %s: %w", spec.Source, err)
		}
		g.AddLoad(ids, graph.Lists{})
		for _, e := range events {
			g.AddEvent(e)
		}
		read.add(busLoads(spec.Source, rep)...)
		reportTokenFuse(spec.Source, spec.Path, rep)
		return nil
	}

	if spec.Source == skills.Source {
		ids, rep, err := loadSkills(spec.Path, read.now())
		if err != nil {
			return err
		}
		g.AddLoad(ids, graph.Lists{})
		read.add(described(spec.Source, spec.Path, ids, rep.Unplaced()))
		return nil
	}

	data, err := os.ReadFile(spec.Path)
	if err != nil {
		return err
	}

	// aws_iam + CloudTrail enrichment path.
	if spec.Source == "aws_iam" && spec.CTPath != "" {
		ctData, err := os.ReadFile(spec.CTPath)
		if err != nil {
			return fmt.Errorf("read cloudtrail file: %w", err)
		}
		ids, rep, err := ingest.AWSSIAMWithUsage(data, ctData)
		if err != nil {
			return fmt.Errorf("parse aws_iam+cloudtrail: %w", err)
		}
		for _, id := range ids {
			g.AddIdentity(id)
		}
		read.add(described(spec.Source, spec.Path, ids, rep.Malformed))
		reportIngest(spec.Source, spec.Path, rep)
		return nil
	}

	// gcp_iam + Cloud Audit Logs enrichment path.
	if spec.Source == "gcp_iam" && spec.AuditPath != "" {
		auditData, err := os.ReadFile(spec.AuditPath)
		if err != nil {
			return fmt.Errorf("read gcp audit file: %w", err)
		}
		ids, rep, err := ingest.GCPIAMWithUsage(data, auditData)
		if err != nil {
			return fmt.Errorf("parse gcp_iam+audit: %w", err)
		}
		for _, id := range ids {
			g.AddIdentity(id)
		}
		read.add(described(spec.Source, spec.Path, ids, rep.Malformed))
		reportIngest(spec.Source, spec.Path, rep)
		return nil
	}

	// Inventory sources (identities + permissions).
	if ids, ok, rep, err := parseInventory(spec.Source, data); err != nil {
		return err
	} else if ok {
		g.AddLoad(ids, graph.Lists{Chain: spec.Source == "agents"})
		read.add(described(spec.Source, spec.Path, ids, rep.Malformed))
		reportIngest(spec.Source, spec.Path, rep)
		return nil
	}

	// Event sources.
	events, rep, err := parseSource(spec.Source, data)
	if err != nil {
		return fmt.Errorf("parse %s log: %w", spec.Source, err)
	}
	for _, e := range events {
		g.AddEvent(e)
	}
	if read != nil {
		read.add(journal(spec.Source, spec.Path, events, rep.Malformed, read.at))
	}
	reportIngest(spec.Source, spec.Path, rep)
	return nil
}

// reportTokenFuse prints a one-line stderr summary when an agent-event-bus
// batch (tokenfuse, wardryx, mockryx, verdryx: see agentBusSources) had
// anything worth flagging (agent-passport SPEC §6.1/§7: unknown fields and
// types are tolerated, never errors, but they are still worth surfacing),
// followed by the verdict on the stream's prev_hash integrity chain.
// source is the --source/--load name that selected the loader (for the
// message only; it plays no part in identity/event attribution, which
// comes from each envelope's own `source` field).
func reportTokenFuse(source, pathOrGlob string, rep tokenfuse.Report) {
	if msg := tokenfuse.StderrSummary(rep); msg != "" {
		fmt.Fprintf(os.Stderr, "idryx: %s %s: %s\n", source, pathOrGlob, msg)
	}
	reportStreams(source, pathOrGlob, rep)
	reportChain(source, pathOrGlob, rep.Chain)
}

// reportStreams states what the stream rule did to this ingest: events refused
// because the file they sat in may not carry the source they claimed, and files
// of a stream nothing declares. Printed only when there is something to say,
// like the malformed count above it, and never fatal, like a broken chain: an
// identity tool that stopped reading because a file held a foreign line would
// have been talked out of the rest of that file by whoever wrote the line.
//
// Every claimed source is producer-written, so it is printed through %q and
// bounded: one line of stderr per pair, whatever the line said.
func reportStreams(source, pathOrGlob string, rep tokenfuse.Report) {
	if rep.ForeignSource > 0 {
		fmt.Fprintf(os.Stderr, "idryx: %s %s: %d event(s) not ingested: the file they were read from may not carry the source they claim; nothing in the graph carries that source for them\n",
			source, pathOrGlob, rep.ForeignSource)
		for i, f := range rep.Foreign {
			if i == maxReportedBreaks {
				fmt.Fprintf(os.Stderr, "idryx:   ... and %d more pair(s)\n", len(rep.Foreign)-maxReportedBreaks)
				break
			}
			if stream.OffBus(f.Claimed) {
				fmt.Fprintf(os.Stderr, "idryx:   %s claims %s %d time(s), which is not a source of the bus: idryx reads it by a loader of its own, and no bus file may carry it\n",
					clipped(filepath.Base(f.File)), clipped(f.Claimed), f.Count)
				continue
			}
			fmt.Fprintf(os.Stderr, "idryx:   %s claims %s %d time(s); it may carry %s.%s\n",
				clipped(filepath.Base(f.File)), clipped(f.Claimed), f.Count, strings.Join(quoteAll(f.Allowed), ", "),
				declareHint(f.Stem, f.Claimed))
		}
	}
	for i, u := range rep.Unknown {
		if i == maxReportedBreaks {
			fmt.Fprintf(os.Stderr, "idryx:   ... and %d more unrecognised stream(s)\n", len(rep.Unknown)-maxReportedBreaks)
			break
		}
		fmt.Fprintf(os.Stderr, "idryx: %s %s: %s is not a stream this build knows: %d event(s) were ingested as source %s because they claim the file's own name.%s\n",
			source, pathOrGlob, clipped(filepath.Base(u.File)), u.Count, clipped(u.Stem), declareHint(u.Stem, u.Stem))
	}
}

// declareHint is the sentence that tells an operator how to say a stream is
// expected. It is built from producer-written names, so it is only offered when
// they are plain names an operator could type back in; otherwise it says
// there is nothing to declare, rather than printing text that was written by
// whoever the operator is trying to tell apart from a legitimate producer.
func declareHint(stem, source string) string {
	if !stream.ValidName(stem) || !stream.ValidName(source) {
		return " The names are not plain names, so there is nothing to declare."
	}
	return fmt.Sprintf(" If it is expected, declare it: %s=%s=%s", streamsEnv, stem, source)
}

// maxClaimShown bounds how much of a claimed source one stderr line repeats.
const maxClaimShown = 64

// clipped quotes producer-written text for one line of stderr: bounded, then
// escaped, so no line break or control byte survives.
func clipped(s string) string {
	if len(s) > maxClaimShown {
		s = s[:maxClaimShown] + "..."
	}
	return fmt.Sprintf("%q", s)
}

func quoteAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = clipped(s)
	}
	return out
}

// maxReportedBreaks caps how many individual chain breaks are listed. One
// edit near the start of a stream breaks every line after it, so an
// uncapped list is a wall of stderr that buries the first and most useful
// line number. The count is always stated in full.
const maxReportedBreaks = 5

// reportChain states, on every agent-event-bus ingest, what the SPEC §6.5
// prev_hash chain says about the stream. It prints in all four cases on
// purpose, including the good one: an operator has to be able to tell "the
// log was intact" from "nobody checked", and before this fix both were the
// same silence.
//
// A break is reported, never fatal. This is a deliberate choice and the
// reasoning belongs beside it: idryx is a detection tool whose value is
// noticing tampering, and refusing to ingest a stream that shows evidence of
// tampering would let an attacker delete every finding in a file by editing
// one line of it. The events are still evidence; the chain says they may not
// be all of it, or not as written. That is a finding to surface loudly, not
// a reason to go quiet. It also matches the connector's existing contract
// (SPEC §6.1/§7, and the malformed-line handling above): a content problem
// is counted and reported, never a reason to abort the file.
func reportChain(source, pathOrGlob string, c tokenfuse.Chain) {
	switch {
	case !c.Verified:
		fmt.Fprintf(os.Stderr, "idryx: %s %s: prev_hash chain NOT CHECKED (the stream could not be read through), so nothing here says whether it was tampered with\n",
			source, pathOrGlob)
	case len(c.Breaks) > 0:
		fmt.Fprintf(os.Stderr, "idryx: %s %s: prev_hash chain BROKEN at %d line(s); the events were still ingested, and the log is no longer evidence of its own completeness\n",
			source, pathOrGlob, len(c.Breaks))
		for i, b := range c.Breaks {
			if i == maxReportedBreaks {
				fmt.Fprintf(os.Stderr, "idryx:   ... and %d more\n", len(c.Breaks)-maxReportedBreaks)
				break
			}
			fmt.Fprintf(os.Stderr, "idryx:   %s line %d: expected prev_hash %s, found %s\n",
				b.File, b.Line, b.Expected, b.Found)
		}
	case !c.Present():
		fmt.Fprintf(os.Stderr, "idryx: %s %s: no prev_hash chain present (SPEC 6.5 keeps it optional), so this ingest is not evidence for or against tampering\n",
			source, pathOrGlob)
	default:
		fmt.Fprintf(os.Stderr, "idryx: %s %s: prev_hash chain intact: %d event(s) chained, %d chain head(s), %d unverifiable\n",
			source, pathOrGlob, c.Chained, c.Heads, len(c.Unverifiable))
	}
}

// reportIngest prints a one-line stderr summary when an okta/entra/
// cloudtrail/egress/agents batch (see parseSource/parseInventory) had any
// malformed record -- a timestamp that does not parse as RFC3339 for the
// four event sources, or, for agents, a non-empty "created" that doesn't --
// mirroring reportTokenFuse/reportPassports. Before this, all five `continue`d
// past a bad record with nothing anywhere saying how many were skipped: for
// an identity plane, a silently truncated log is a detection gap nobody can
// see.
func reportIngest(source, path string, rep ingest.Report) {
	if rep.Malformed == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "idryx: %s %s: %d record(s) read, %d malformed\n",
		source, path, rep.Records, rep.Malformed)
}

// runDetectors runs all detectors over the graph and returns their alerts.
func runDetectors(g graph.Reader) []model.Alert {
	var alerts []model.Alert
	for _, d := range registeredDetectors() {
		alerts = append(alerts, d.Detect(g)...)
	}
	return alerts
}

// registeredDetectors are the detectors every run of detect and risk has.
func registeredDetectors() []detect.Detector {
	return []detect.Detector{
		detectors.NewImpossibleTravel(),
		detectors.NewMFAFatigue(),
		detectors.NewNewDevice(),
		detectors.NewBehaviorAnomaly(),
		detectors.NewStaleNHI(),
		detectors.NewOverPrivilegedNHI(),
		detectors.NewOrphanedNHI(),
		detectors.NewExcessiveAgency(),
		detectors.NewShadowAI(),
		detectors.NewLeastPrivilege(),
		detectors.NewPrivilegeEscalation(),
		detectors.NewSharedCredential(),
		detectors.NewShadowMCP(),
		detectors.NewAgentShadowTool(),
		detectors.NewRunawayAgent(),
		detectors.NewAttestationMissing(),
		detectors.NewBOMIncomplete(),
		detectors.NewDataExfiltration(),
		detectors.NewTaintedAgent(),
		detectors.NewMCPDrift(),
		detectors.NewUnmanagedEgress(),
		detectors.NewBeaconing(),
		detectors.NewClaimedAgentUnknown(),
		detectors.NewClaimedAgentDrift(),
		detectors.NewUndeclaredLLM(),
		detectors.NewUnroutedEgress(),
		detectors.NewClaimedAgentUnattested(),
		detectors.NewSkillUnpinned(),
		detectors.NewSkillDrift(),
	}
}

// inputArg validates the input combination and returns the positional file path.
// Exactly one of: --db, one or more --load, or a single positional file.
func inputArg(fs *flag.FlagSet, db string, loads loadList) (string, error) {
	if len(loads) > 0 {
		if db != "" || fs.NArg() > 0 {
			return "", fmt.Errorf("use --load on its own, not with --db or a positional file")
		}
		return "", nil
	}
	switch {
	case db != "" && fs.NArg() == 0:
		return "", nil
	case db != "" && fs.NArg() > 0:
		return "", fmt.Errorf("provide either --db or a file, not both")
	case fs.NArg() == 1:
		return fs.Arg(0), nil
	default:
		fs.Usage()
		return "", fmt.Errorf("provide exactly one input file, --db, or --load source:path")
	}
}

func runDetect(args []string) error {
	fs := flag.NewFlagSet("detect", flag.ContinueOnError)
	var (
		format     = fs.String("format", "human", "output format: human|json")
		privileged = fs.String("privileged", "", "comma-separated privileged identities (emails)")
		source     = fs.String("source", "okta", "source: okta|entra|cloudtrail|egress|aws_iam|gcp_iam|azure|agents|mcp|skills|tokenfuse|wardryx|mockryx|verdryx|scopyx")
		slackURL   = fs.String("slack", "", "Slack incoming-webhook URL to send alerts to")
		webhookURL = fs.String("webhook", "", "generic JSON webhook URL to send alerts to (SIEM/SOAR)")
		webhookHdr = headerList{}
		minSev     = fs.String("min-severity", "high", "minimum severity to deliver to sinks: low|medium|high|critical")
		ctPath     = fs.String("cloudtrail", "", "CloudTrail log to enrich aws_iam permission usage (with --source aws_iam or --load aws_iam:<path>; an error when the run reads neither)")
		auditPath  = fs.String("gcp-audit", "", "Cloud Audit Log to enrich gcp_iam permission usage (with --source gcp_iam or --load gcp_iam:<path>; an error when the run reads neither)")
		passports  = fs.String("passports", "", "directory or glob of agent-passport JSON documents to enrich agent identities (owner/runtime/parent/attestation)")
	)
	var loads loadList
	fs.Var(&loads, "load", "source:path to stitch into one graph; repeatable (e.g. --load agents:a.json --load mcp:m.json)")
	fs.Var(webhookHdr, "webhook-header", "\"Name: Value\" header for --webhook; repeatable (e.g. --webhook-header \"Authorization: Bearer KEY\"). A credential here is on the process list: prefer --webhook-header-file")
	webhookHdrFile := fs.String("webhook-header-file", "", "file of \"Name: Value\" lines for --webhook: owned by you at 0600 or stricter, or by root at 0640 or stricter (env IDRYX_WEBHOOK_HEADER_FILE); on Windows the owner rule is not made, a named limit")
	every := fs.String("every", "", "run again at this interval, from 10m to 168h, reading the inputs anew and delivering each finding once (0 or unset: one pass); ends on SIGINT or SIGTERM")
	db := fs.String("db", "", "Postgres DSN to read the graph from instead of a file")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx detect [flags] <log.json>\n\nflags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nenv:\n  IDRYX_OTLP_ENDPOINT  OTLP/HTTP collector endpoint to deliver alerts to as trace spans (e.g. http://localhost:4318); unset disables the sink\n  IDRYX_WEBHOOK_HEADER_FILE  the --webhook-header-file path, used when that flag is not given\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	// A header typed on the command line is on the process list for as long as
	// the run lasts, so say so, once per credential-looking name.
	warnCredentialHeaders(os.Stderr, webhookHdr)
	path, err := inputArg(fs, *db, loads)
	if err != nil {
		return err
	}
	interval, err := parseEvery(*every)
	if err != nil {
		return err
	}

	// The webhook's headers are read before the graph is built, so a refused
	// header file ends the run before it has read any input. The environment
	// names the file only when the flag does not, and only a webhook uses it: a
	// deployment that sets the variable must not fail the runs that send nothing.
	var hdrs headerList
	var headerFile string
	if *webhookURL != "" {
		headerFile = *webhookHdrFile
		if headerFile == "" {
			headerFile = os.Getenv("IDRYX_WEBHOOK_HEADER_FILE")
		}
		hdrs, err = webhookHeaders(headerFile, webhookHdr)
		if err != nil {
			return err
		}
	}

	if interval > 0 {
		threshold, ok := parseSeverity(*minSev)
		if !ok {
			return fmt.Errorf("invalid --min-severity %q", *minSev)
		}
		return runDetectEvery(detectRun{
			format: *format, privileged: *privileged, source: *source, path: path, db: *db,
			ctPath: *ctPath, auditPath: *auditPath, passports: *passports, loads: loads,
			slackURL: *slackURL, webhookURL: *webhookURL, headerFile: headerFile,
			flaggedHeaders: webhookHdr, threshold: threshold,
		}, interval)
	}

	g, err := buildGraph(*source, *privileged, path, *db, *ctPath, *auditPath, *passports, loads)
	if err != nil {
		return err
	}
	alerts := runDetectors(g)

	switch *format {
	case "human":
		report.Human(os.Stdout, alerts)
	case "json":
		if err := report.JSON(os.Stdout, alerts); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}

	threshold, ok := parseSeverity(*minSev)
	if !ok {
		return fmt.Errorf("invalid --min-severity %q", *minSev)
	}
	// One run identifier per invocation, minted here so every destination
	// labels the same scan the same way.
	//
	// Required rather than optional: trailryx refuses an event with no run_id
	// rather than inventing one, because a fabricated run puts unrelated
	// events together and a reconstruction of that run reports them as
	// related. A scan is the unit an operator repeats, so it is the unit.
	runID := fmt.Sprintf("idryx-%d", time.Now().UTC().Unix())

	var sinks []sink.Sink
	if *slackURL != "" {
		sinks = append(sinks, sink.NewSlack(*slackURL, threshold))
	}
	if *webhookURL != "" {
		sinks = append(sinks, sink.NewWebhook(*webhookURL, threshold, hdrs))
	}
	// OTLP has no --otlp flag: IDRYX_OTLP_ENDPOINT is the only switch. A
	// collector endpoint is typically already environment-configured for
	// every other service in a deployment, so it does not need its own
	// per-invocation flag. Unset means disabled, exactly like --slack/
	// --webhook being empty: zero behavior change for anyone not using it.
	if endpoint := os.Getenv("IDRYX_OTLP_ENDPOINT"); endpoint != "" {
		sinks = append(sinks, sink.NewOTLP(endpoint, threshold))
	}
	// The shared agent-event bus, which is what heraldyx and trailryx read.
	//
	// No flag, for the reason OTLP has none: a deployment that runs this stack
	// already has one events directory that every plane writes into, so the
	// path is environment configuration rather than a per-invocation choice.
	// Unset means disabled, exactly like the other three being empty.
	//
	// It takes NO severity threshold, unlike the three above. They page a
	// person and filter for that reason; this is a record, and a record
	// filtered by severity answers "what happened" with "the parts somebody
	// thought were interesting". heraldyx applies the threshold at the other
	// end, where the reader is.
	bus, err := openJournal(runID)
	if err != nil {
		return err
	}
	if bus != nil {
		defer closeJournal(bus)
		sinks = append(sinks, bus)
	}
	var failedSinks int
	for _, s := range sinks {
		if err := s.Send(alerts); err != nil {
			fmt.Fprintf(os.Stderr, "idryx: sink %s: %v\n", s.Name(), err)
			failedSinks++
		}
	}
	if failedSinks > 0 {
		// The loop above already tried every sink (no early return on the
		// first failure), so a partial failure still delivered to whichever
		// sinks worked; only the exit status reflects the failure here.
		return fmt.Errorf("%d of %d alert sink(s) failed to deliver: %w", failedSinks, len(sinks), errSinkDelivery)
	}
	return nil
}

// openJournal opens the agent-event journal IDRYX_EVENTS names, or returns nil
// when it names none.
func openJournal(runID string) (*events.Sink, error) {
	path := os.Getenv("IDRYX_EVENTS")
	if path == "" {
		return nil, nil
	}
	// The operator's own trust domain. Required WITH the path rather than
	// optional beside it: idryx inventories identities under its own ids
	// (`agent:ops-helper`), the envelope wants
	// `agent://<trust-domain>/<name>`, and only the operator can say the
	// domain. Configuring the path and not the domain would produce a
	// journal that is created, opened, and forever empty, which reads as "no
	// findings" and is "not finished being configured".
	if filepath.Base(path) == events.RiskFile {
		return nil, fmt.Errorf("IDRYX_EVENTS: %s is the journal of idryx serve, which is its one writer: name another file, idryx.ndjson as a rule", events.RiskFile)
	}
	domain := os.Getenv("IDRYX_TRUST_DOMAIN")
	if domain == "" {
		return nil, fmt.Errorf("IDRYX_EVENTS is set and IDRYX_TRUST_DOMAIN is not. " +
			"The event envelope needs agent://<trust-domain>/<name> and only you can say " +
			"the domain; inventing one would put every agent here under a name nobody chose. " +
			"Set IDRYX_TRUST_DOMAIN=acme.example, or unset IDRYX_EVENTS")
	}
	return events.New(path, runID, domain)
}

// closeJournal says what the journal did not take, and closes it.
func closeJournal(bus *events.Sink) {
	if skipped, claimed, failed := bus.Counts(); skipped > 0 || claimed > 0 || failed > 0 {
		// Said out loud rather than kept inside. On an estate whose
		// identities are mostly service accounts the skip count will
		// be most of them, which is correct and is exactly the number
		// somebody reading "12 findings, 2 events" needs to see.
		//
		// The claimed count is separated because it is a different
		// fact about the estate, not a smaller version of the same
		// one: those findings rest on what a process said about
		// itself. It was a count of what could NOT be written until
		// 2026-08-10, when the envelope grew a way to carry the
		// distinction; it is now a count of what WAS, under v0.3.
		// See events.WrittenClaimed.
		fmt.Fprintf(os.Stderr,
			"idryx: agent-event journal: %d finding(s) had no agent subject and were not written, "+
				"%d were written about a self-declared (claimed:) identity under schema v0.3, %d failed\n",
			skipped, claimed, failed)
	}
	if err := bus.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "idryx: closing the agent-event journal: %v\n", err)
	}
}

// runBom builds the same graph detect does and renders it as an Agent Bill
// of Materials instead of alerts: a defensive governance inventory of the
// operator's own agent identities (owner/runtime/attestation/tools/
// delegation/blast radius), not a detection pass. -format defaults to json
// (the CycloneDX-shaped machine artifact is the primary output; -format
// human is for a quick terminal read). -source defaults to "agents" rather
// than detect/serve/load's "okta": only agent-type identities produce
// Agent-BOM entries, so an IdP event source alone would emit an empty BOM.
func runBom(args []string) error {
	fs := flag.NewFlagSet("bom", flag.ContinueOnError)
	var (
		format     = fs.String("format", "json", "output format: json|human")
		privileged = fs.String("privileged", "", "comma-separated privileged identities (emails)")
		source     = fs.String("source", "agents", "source: okta|entra|cloudtrail|egress|aws_iam|gcp_iam|azure|agents|mcp|skills|tokenfuse|wardryx|mockryx|verdryx|scopyx")
		passports  = fs.String("passports", "", "directory or glob of agent-passport JSON documents to enrich agent identities (owner/runtime/parent/attestation)")
	)
	var loads loadList
	fs.Var(&loads, "load", "source:path to stitch into one graph; repeatable (e.g. --load agents:a.json --load mcp:m.json)")
	db := fs.String("db", "", "Postgres DSN to read the graph from instead of a file")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx bom [flags] <log.json>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := inputArg(fs, *db, loads)
	if err != nil {
		return err
	}

	// bom has no --cloudtrail/--gcp-audit flags: usage-enrichment data feeds
	// detectors' least_privilege/over_privileged judgments, not the static
	// inventory fields an Agent-BOM records, so it is out of scope here
	// (mirroring remediate's own precedent of narrowing buildGraph's args to
	// what the command actually consumes).
	g, err := buildGraph(*source, *privileged, path, *db, "", "", *passports, loads)
	if err != nil {
		return err
	}

	b := bom.Build(g)
	switch *format {
	case "json":
		return bom.JSON(os.Stdout, b, version)
	case "human":
		bom.Human(os.Stdout, b)
		return nil
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
}

// runAIInventory answers "where does this estate use AI models, and do the
// three places that know disagree".
//
// It is its own command rather than a section of `bom`, and the reason is in
// two doctrines that both point the same way. `internal/bom` says of itself
// that it "only inventories the graph; it never scores or flags anything", and
// `bom.JSON` writes CycloneDX, whose component model has no place for a
// three-way reconciliation: putting one there would mislabel the document the
// way an AI finding in a CBOM would.
//
// The coded leg is optional, and its absence is REPORTED rather than shown as
// zeros. A source scan has no subject, so nothing binds one to an identity in
// this graph, and a reader who took an empty third column for a measurement
// would conclude the estate's code reaches no model at all.
func runAIInventory(args []string) error {
	fs := flag.NewFlagSet("ai-inventory", flag.ContinueOnError)
	var (
		format     = fs.String("format", "human", "output format: human|json")
		privileged = fs.String("privileged", "", "comma-separated privileged identities (emails)")
		source     = fs.String("source", "agents", "source: okta|entra|cloudtrail|egress|aws_iam|gcp_iam|azure|agents|mcp|skills|tokenfuse|wardryx|mockryx|verdryx|scopyx")
		passports  = fs.String("passports", "", "directory or glob of agent-passport JSON documents to enrich agent identities (owner/runtime/parent/attestation)")
		codeScan   = fs.String("code-scan", "", "a qryx ai-inventory document (`qryx scan --format ai-inventory <path>`) to fill the CODE column; without it that column is not a measurement and the report says so")
	)
	var loads loadList
	fs.Var(&loads, "load", "source:path to stitch into one graph; repeatable (e.g. --load agents:a.json --load egress:e.json)")
	db := fs.String("db", "", "Postgres DSN to read the graph from instead of a file")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx ai-inventory [flags] <log.json>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := inputArg(fs, *db, loads)
	if err != nil {
		return err
	}

	var scan *aiusage.CodeScan
	if *codeScan != "" {
		var err error
		if scan, err = aiusage.LoadCodeScan(*codeScan); err != nil {
			return fmt.Errorf("read --code-scan: %w", err)
		}
	}

	g, err := buildGraph(*source, *privileged, path, *db, "", "", *passports, loads)
	if err != nil {
		return err
	}

	report := aiInventoryReport(g, scan)

	switch *format {
	case "json":
		return aiusage.JSON(os.Stdout, report, version, time.Now().UTC().Format(time.RFC3339))
	case "human":
		aiusage.Human(os.Stdout, report)
		return nil
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
}

// aiInventoryReport is the wiring, in a function so it can be tested.
//
// The observed vocabulary comes from the sensor that owns it. Passing it here
// rather than importing it inside internal/aiusage keeps that package free of
// the detectors, so a report never depends on a detector's internals for the
// sake of one map.
//
// That parameter is also why this function exists rather than a line inside
// runAIInventory. internal/aiusage takes its matcher from the caller, so every
// test in that package supplies a fake, and NONE of them can tell whether the
// real vocabulary ever reaches it. A matcher that recognises nothing would
// leave the observed column empty in production while the whole suite stayed
// green, and an empty observed column reads exactly like an estate whose
// agents reach no model. Measured: replacing the argument below with a
// matcher that always returns false left both packages green until this seam
// had a test of its own.
func aiInventoryReport(g graph.Reader, scan *aiusage.CodeScan) aiusage.Report {
	return aiusage.Build(g, detectors.MatchLLMHost, scan)
}

// defaultServeAddr is the default bind address for `idryx serve`: loopback
// only. internal/server has no authentication, authorization, CORS policy or
// rate limiting on /api/alerts, /api/identities or /api/remediations --
// together the whole identity graph, every alert summary, and every
// generated remediation -- and SECURITY.md documents that gap deliberately,
// on the assumption the operator reaches it over a WireGuard/SSH tunnel.
// That is a documented constraint, not a defect; defaulting the *bind* to
// every interface made it easy to violate by accident. An operator who
// genuinely wants a wider bind passes -addr explicitly and gets
// warnIfNonLoopback's warning below.
const defaultServeAddr = "127.0.0.1:8080"

// isLoopbackHost reports whether host -- the host part of an -addr value,
// e.g. from net.SplitHostPort -- is loopback-only. An empty host (as in
// ":8080", -addr's previous default) means "every interface" to net/http, so
// it is NOT loopback. Beyond the literal 127.0.0.1, this accepts the whole
// 127.0.0.0/8 range and ::1 (net.IP.IsLoopback), plus the "localhost" name,
// mirroring the precedent in tokenfuse's control plane
// (TOKENFUSE_CLOUD_HOST, crates/cloud/src/main.rs), which checks
// "127.0.0.1" | "localhost" | "::1".
func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// warnIfNonLoopback prints a loud, unmissable warning to w when addr's host
// is not loopback-only, mirroring the precedent in tokenfuse's control plane
// (TOKENFUSE_CLOUD_HOST: binds to loopback by default, warns loudly on a
// wider bind; see crates/cloud/src/main.rs). The dashboard's lack of auth is
// a deliberate, documented constraint (SECURITY.md), so a wider bind is
// meant to be a visible, deliberate operator choice, not a silent default.
// A malformed addr (fails SplitHostPort, e.g. a bare hostname with no port)
// is still checked against its own literal value, so a typo does not dodge
// the warning by accident.
func warnIfNonLoopback(w io.Writer, addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if isLoopbackHost(host) {
		return
	}
	fmt.Fprintf(w, "idryx: warning: serving on %s, which is not loopback-only: the dashboard is now reachable from the network. SECURITY.md documents /api/alerts, /api/identities, /api/risk, /api/delegation and /api/remediations as having no authentication, authorization, CORS policy or rate limiting; restrict this with a firewall or a WireGuard/SSH tunnel (the assumed deployment model), or bind to 127.0.0.1, unless this exposure is deliberate and already secured another way.\n", addr)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var (
		addr       = fs.String("addr", defaultServeAddr, "address to listen on")
		privileged = fs.String("privileged", "", "comma-separated privileged identities (emails)")
		source     = fs.String("source", "okta", "source: okta|entra|cloudtrail|egress|aws_iam|gcp_iam|azure|agents|mcp|skills|tokenfuse|wardryx|mockryx|verdryx|scopyx")
		ctPath     = fs.String("cloudtrail", "", "CloudTrail log to enrich aws_iam permission usage (with --source aws_iam or --load aws_iam:<path>; an error when the run reads neither)")
		auditPath  = fs.String("gcp-audit", "", "Cloud Audit Log to enrich gcp_iam permission usage (with --source gcp_iam or --load gcp_iam:<path>; an error when the run reads neither)")
		passports  = fs.String("passports", "", "directory or glob of agent-passport JSON documents to enrich agent identities (owner/runtime/parent/attestation)")
		refresh    = fs.Duration("refresh", 15*time.Second, "re-read the source and rebuild the graph every interval so a long-lived server stays live (0 disables; ignored with --db)")
	)
	settings := riskFlags(fs)
	var loads loadList
	fs.Var(&loads, "load", "source:path to stitch into one graph; repeatable (e.g. --load agents:a.json --load mcp:m.json)")
	db := fs.String("db", "", "Postgres DSN to read the graph from instead of a file")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx serve [flags] <log.json>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := inputArg(fs, *db, loads)
	if err != nil {
		return err
	}

	read := &serveRead{source: *source, privileged: *privileged, path: path, db: *db, ctPath: *ctPath, auditPath: *auditPath, passports: *passports, loads: loads}
	if err := read.declare(settings); err != nil {
		return err
	}
	live, once := *db == "" && *refresh > 0, ""
	if !live {
		once = "--refresh 0"
		if *db != "" {
			once = "--db"
		}
	}
	bus, err := openRiskBus(once)
	if err != nil {
		return err
	}
	defer bus.close()
	g, evidence, err := read.graph()
	if err != nil {
		return err
	}
	alerts := runDetectors(g)

	srv := server.New(g, alerts)
	srv.SetClock(serveClock)
	srv.ReplaceRead(g, alerts, evidence)
	bus.pass(srv)

	// When backed by Postgres, serve any persisted remediations (from
	// `remediate --save-db`) instead of recomputing them from the graph.
	if *db != "" {
		store, err := graph.OpenPg(context.Background(), *db)
		if err != nil {
			return err
		}
		defer store.Close()
		recs, err := store.RemediationRecords(context.Background())
		if err != nil {
			return err
		}
		if len(recs) > 0 {
			srv.SetRemediations(recs)
			fmt.Fprintf(os.Stderr, "idryx: serving %d persisted remediation(s) from postgres\n", len(recs))
		}
	}

	// Keep the served graph live. buildGraph ran once above; without this the
	// server answers from that boot-time snapshot forever, so a dashboard fed
	// by a growing event file goes stale the instant traffic arrives and stays
	// wrong until the process restarts (an identity plane reporting "0 alerts"
	// over a file that already holds detections). Re-read on a ticker and swap
	// the rebuilt graph in atomically. File/--load mode only: --db takes a
	// one-shot Postgres snapshot with its own lifecycle and persisted
	// remediations. A rebuild that errors keeps the last good graph rather than
	// blanking the dashboard.
	if live {
		stop, stopped := make(chan struct{}), make(chan struct{})
		defer func() { close(stop); <-stopped }()
		go func() {
			defer close(stopped)
			t := time.NewTicker(*refresh)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
				}
				g2, evidence, err := read.graph()
				if err != nil {
					fmt.Fprintf(os.Stderr, "idryx: refresh failed, keeping the last good graph: %v\n", err)
				} else {
					srv.ReplaceRead(g2, runDetectors(g2), evidence)
				}
				// Also over the last good graph: it ages, and its levels with it.
				bus.pass(srv)
			}
		}()
	}

	shown := *addr
	if strings.HasPrefix(shown, ":") {
		shown = "localhost" + shown
	}
	refreshNote := "static (refresh off)"
	if live {
		refreshNote = "refreshing every " + refresh.String()
	}
	fmt.Fprintf(os.Stderr, "idryx: serving dashboard on http://%s (%d alerts, %s)\n", shown, len(alerts), refreshNote)
	warnIfNonLoopback(os.Stderr, *addr)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return serveHTTP(httpSrv)
}

func runLoad(args []string) error {
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	var (
		db         = fs.String("db", "", "Postgres DSN (required)")
		source     = fs.String("source", "okta", "source: okta|entra|cloudtrail|egress|aws_iam|gcp_iam|azure|agents|mcp|skills|tokenfuse|wardryx|mockryx|verdryx|scopyx")
		privileged = fs.String("privileged", "", "comma-separated privileged identities (emails)")
		passports  = fs.String("passports", "", "directory or glob of agent-passport JSON documents to enrich agent identities (owner/runtime/parent/attestation)")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx load --db <dsn> [flags] <log.json>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *db == "" {
		fs.Usage()
		return fmt.Errorf("load requires --db")
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("load requires exactly one input file or glob")
	}

	store, err := graph.OpenPg(context.Background(), *db)
	if err != nil {
		return err
	}
	defer store.Close()

	// tokenfuse, wardryx, mockryx and verdryx are hybrid sources on the
	// shared agent-event bus (identities + events from the same NDJSON
	// envelopes) and their path argument may be a glob, so, like populate()
	// for the file-graph path, they are all special-cased ahead of the
	// generic os.ReadFile below.
	if agentBusSources[*source] {
		ids, events, rep, err := loadAgentBus(fs.Arg(0))
		if err != nil {
			return err
		}
		privSet := privilegedSet(*privileged)
		for i := range ids {
			if privSet[ids[i].ID] {
				ids[i].Privileged = true
			}
		}
		covered, err := beginCoverage(store, true, busLoads(*source, rep)...)
		if err != nil {
			return err
		}
		defer covered.Close()
		// A bus file may take back nothing, whatever its lines call themselves.
		if err := store.IngestIdentities(context.Background(), ids, graph.Lists{}); err != nil {
			return err
		}
		if err := store.Ingest(context.Background(), events, privSet); err != nil {
			return err
		}
		read := busSourcesRead(*source, rep)
		if err := store.RecordLoad(context.Background(), read); err != nil {
			return err
		}
		if err := covered.Finish(context.Background()); err != nil {
			return err
		}
		if err := reportStaleChains(store); err != nil {
			return err
		}
		if len(read) == 0 {
			fmt.Fprintf(os.Stderr, "idryx: %s: no source is recorded as loaded: this input was not read to its end, or nothing in it says whose it is\n", *source)
		}
		fmt.Fprintf(os.Stderr, "idryx: ingested %d identities and %d events from %s into postgres\n", len(ids), len(events), *source)
		reportTokenFuse(*source, fs.Arg(0), rep)
		if err := ingestPassportsPg(store, *passports); err != nil {
			return err
		}
		if n := len(rep.Incomplete); n > 0 {
			return fmt.Errorf("%s: %d file(s) not read to the end: what came before is in the database, and the load is not recorded", *source, n)
		}
		return nil
	}

	if *source == skills.Source {
		if err := ingestSkillsPg(store, fs.Arg(0), privilegedSet(*privileged)); err != nil {
			return err
		}
		return ingestPassportsPg(store, *passports)
	}

	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}

	if ids, isInventory, rep, err := parseInventory(*source, data); isInventory {
		if err != nil {
			return err
		}
		// Apply privileged flag from CLI arguments if specified
		privSet := privilegedSet(*privileged)
		for i := range ids {
			if privSet[ids[i].ID] {
				ids[i].Privileged = true
			}
		}
		covered, err := beginCoverage(store, false, described(*source, fs.Arg(0), ids, rep.Malformed))
		if err != nil {
			return err
		}
		defer covered.Close()
		if err := store.IngestIdentities(context.Background(), ids, graph.Lists{Grants: true, Chain: *source == "agents"}); err != nil {
			return err
		}
		if err := recordFileLoad(store, *source, len(ids), rep, data); err != nil {
			return err
		}
		if err := covered.Finish(context.Background()); err != nil {
			return err
		}
		if err := reportStaleChains(store); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "idryx: ingested %d identities into postgres\n", len(ids))
		reportIngest(*source, fs.Arg(0), rep)
		return ingestPassportsPg(store, *passports)
	}

	events, rep, err := parseSource(*source, data)
	if err != nil {
		return fmt.Errorf("parse %s log: %w", *source, err)
	}

	covered, err := beginCoverage(store, true, journal(*source, fs.Arg(0), events, rep.Malformed, time.Now()))
	if err != nil {
		return err
	}
	defer covered.Close()
	if err := store.Ingest(context.Background(), events, privilegedSet(*privileged)); err != nil {
		return err
	}
	if err := recordFileLoad(store, *source, len(events), rep, data); err != nil {
		return err
	}
	if err := covered.Finish(context.Background()); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "idryx: ingested %d events into postgres\n", len(events))
	reportIngest(*source, fs.Arg(0), rep)
	return ingestPassportsPg(store, *passports)
}

// reportStaleChains says which chains, and which words on who is an agent, no load
// has to come and replace, and how each leaves: those stored before their file was
// recorded, those of a source that
// has no load on record, and those of a file nothing declares. A chain goes on
// counting until it is replaced, so without the line a principal taken away since
// would be found with nobody told why.
func reportStaleChains(store *graph.PgStore) error {
	n, err := store.UnownedChains(context.Background())
	if err != nil {
		return err
	}
	if n > 0 {
		fmt.Fprintf(os.Stderr, "idryx: %d identity(ies) have a delegation chain stored before its file was recorded, and it still counts. "+
			"Once every source has been loaded again, remove those: DELETE FROM on_behalf_of WHERE %s;\n", n, graph.UnownedWhere)
	}
	if n, err = store.UnownedWords(context.Background()); err != nil {
		return err
	}
	if n > 0 {
		fmt.Fprintf(os.Stderr, "idryx: %d identity(ies) were called an agent by a bus source before its file was recorded, and it still counts. "+
			"Once every source has been loaded again, remove what is left: DELETE FROM called_agent_by WHERE %s;\n", n, graph.UnownedWordsWhere())
	}
	sources, err := store.UnloadedChainSources(context.Background())
	if err != nil {
		return err
	}
	for i, source := range sources {
		if i == maxStaleSources {
			// What is left out is the end anybody can write to: the order is
			// stream.Order, by which the undeclared come last.
			fmt.Fprintf(os.Stderr, "idryx: ... and %d more source(s) with delegation chains or names of agents that no load has to replace. "+
				"To remove those of every undeclared stream: %s\n", len(sources)-i, graph.RemoveUndeclared)
			break
		}
		why := "no load of it is on record"
		if source.Undeclared {
			why = "nothing declares that stream, so no load has to come and replace them"
		}
		fmt.Fprintf(os.Stderr, "idryx: delegation chains and names of agents given by %s count, and %s. If it is not one of yours, remove them: %s\n",
			source.Named(), why, graph.RemoveSource(source.Source))
	}
	return nil
}

// maxStaleSources bounds how many sources reportStaleChains spells out.
const maxStaleSources = 20

// passportSource is the name --passports is recorded under in source_loads: the
// same one internal/ingest/passport puts on the identities it reads.
const passportSource = "passport"

// busSourcesRead names the sources a bus load read, for source_loads, each with
// how many lines were refused in the files it was read from. A source is there
// because an event was ingested from it, whatever name picked the loader, or
// because its own journal was read and had no line in it.
//
// named is the source the operator asked for. It counts on its own only when
// every file was an empty one of a stream nothing declares, since then nothing
// else says whose silence that was. A file whose every line was refused vouches
// for nobody, and its lines count against its producer if another file does.
//
// A file that was not read to its end vouches for nothing either, and since
// whose events the lost lines were is unknown, it stops the whole load from
// being recorded.
func busSourcesRead(named string, rep tokenfuse.Report) map[string]int {
	out := map[string]int{}
	if len(rep.Incomplete) > 0 {
		return out
	}
	nameless := true
	for _, f := range rep.Files {
		for _, source := range f.Sources {
			out[source] += f.Refused
		}
		if f.Lines == 0 && f.Producer != "" {
			out[f.Producer] += 0
		}
		if f.Lines > 0 || f.Declared {
			nameless = false
		}
	}
	if nameless {
		out[named] = 0
	}
	for _, f := range rep.Files {
		if _, read := out[f.Producer]; read && len(f.Sources) == 0 {
			out[f.Producer] += f.Refused
		}
	}
	return out
}

// recordFileLoad records a single-file source as loaded, with how many of its
// records were refused. A file nothing was read from counts only if it is that
// source's own document and says its list is empty: every parser here takes a
// document of another kind as one with no records, without an error, and a file
// whose every record was malformed is not a source with nothing to say.
func recordFileLoad(store *graph.PgStore, source string, read int, rep ingest.Report, data []byte) error {
	if read == 0 && !ingest.ListsNoRecords(source, data) {
		fmt.Fprintf(os.Stderr, "idryx: %s: nothing was read, and the file is not an empty %s document, so the source is not recorded as loaded\n", source, source)
		return nil
	}
	return store.RecordLoad(context.Background(), map[string]int{source: rep.Malformed})
}

// beginCoverage opens the record, for `idryx risk --db`, of what the files of this
// load give. It is called before their data is written, and the files count as not
// read until it is finished: a load that ends in between leaves no old word
// standing for a graph it has changed. A file that gave nothing is recorded too,
// which is what keeps its plane from passing for read.
//
// journal says which way the files came: as logs of events, the bus among them, or
// as an inventory, whose latest load replaces its source's other files. It is the
// loader that knows, never the name of a source, which on the bus is written by
// whoever writes the file.
func beginCoverage(store *graph.PgStore, journal bool, loads ...risk.Load) (*graph.CoverageWrite, error) {
	return store.BeginCoverage(context.Background(), coverageOf(journal, loads))
}

func coverageOf(journal bool, loads []risk.Load) []graph.CoverageLoad {
	recorded := make([]graph.CoverageLoad, len(loads))
	for i, l := range loads {
		recorded[i] = graph.CoverageLoad{
			Source: l.Source, File: l.File, Journal: journal,
			Records: l.Records, Refused: l.Refused, Newest: l.Newest, Identities: l.Identities,
		}
	}
	return recorded
}

// ingestPassportsPg loads every Agent Passport document under dirOrGlob and
// ingests each as an identity into the Postgres graph, mirroring the
// tokenfuse hybrid-source ingestion above. A no-op when dirOrGlob is empty.
func ingestPassportsPg(store *graph.PgStore, dirOrGlob string) error {
	if dirOrGlob == "" {
		return nil
	}
	ids, rep, err := passport.Load(dirOrGlob)
	if err != nil {
		return fmt.Errorf("load passports: %w", err)
	}
	covered, err := beginCoverage(store, false, described(passportSource, dirOrGlob, ids, rep.Malformed))
	if err != nil {
		return err
	}
	defer covered.Close()
	if err := store.IngestIdentities(context.Background(), ids, graph.Lists{Models: true}); err != nil {
		return err
	}
	// A directory with no passport in it was read; one whose every passport was
	// refused was not.
	if len(ids) > 0 || rep.Files == 0 {
		if err := store.RecordLoad(context.Background(), map[string]int{passportSource: rep.Malformed}); err != nil {
			return err
		}
	}
	if err := covered.Finish(context.Background()); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "idryx: ingested %d identities from passports into postgres\n", len(ids))
	reportPassports(dirOrGlob, rep)
	return nil
}

func parseSeverity(s string) (model.Severity, bool) {
	switch s {
	case "low":
		return model.SeverityLow, true
	case "medium":
		return model.SeverityMedium, true
	case "high":
		return model.SeverityHigh, true
	case "critical":
		return model.SeverityCritical, true
	default:
		return model.SeverityNone, false
	}
}

// parseInventory handles inventory sources (NHI identities, not events). The
// bool reports whether source was an inventory source at all. Each of the five
// counts what it could not read, so a plane made of it does not pass for read.
func parseInventory(source string, data []byte) ([]model.Identity, bool, ingest.Report, error) {
	switch source {
	case "aws_iam":
		ids, rep, err := ingest.AWSIAM(data)
		return ids, true, rep, wrapParse(source, err)
	case "gcp_iam":
		ids, rep, err := ingest.GCPIAM(data)
		return ids, true, rep, wrapParse(source, err)
	case "azure":
		ids, rep, err := ingest.Azure(data)
		return ids, true, rep, wrapParse(source, err)
	case "agents":
		ids, rep, err := ingest.Agents(data)
		return ids, true, rep, wrapParse(source, err)
	case "mcp":
		ids, rep, err := ingest.MCP(data)
		return ids, true, rep, wrapParse(source, err)
	default:
		return nil, false, ingest.Report{}, nil
	}
}

func wrapParse(source string, err error) error {
	if err != nil {
		return fmt.Errorf("parse %s: %w", source, err)
	}
	return nil
}

func parseSource(source string, data []byte) ([]model.Event, ingest.Report, error) {
	switch source {
	case "okta":
		return ingest.Okta(data)
	case "entra":
		return ingest.Entra(data)
	case "cloudtrail":
		return ingest.CloudTrail(data)
	case "egress":
		return ingest.Egress(data)
	default:
		return nil, ingest.Report{}, fmt.Errorf("unknown source %q", source)
	}
}

func privilegedSet(csv string) map[string]bool {
	set := make(map[string]bool)
	for _, p := range strings.Split(csv, ",") {
		if p = strings.TrimSpace(p); p != "" {
			set[p] = true
		}
	}
	return set
}

func runRemediate(args []string) error {
	fs := flag.NewFlagSet("remediate", flag.ContinueOnError)
	var (
		source     = fs.String("source", "aws_iam", "source: aws_iam|gcp_iam|azure|agents|mcp")
		privileged = fs.String("privileged", "", "comma-separated privileged identities (emails)")
		ctPath     = fs.String("cloudtrail", "", "CloudTrail log to enrich aws_iam permission usage (with --source aws_iam or --load aws_iam:<path>; an error when the run reads neither)")
		auditPath  = fs.String("gcp-audit", "", "Cloud Audit Log to enrich gcp_iam permission usage (with --source gcp_iam or --load gcp_iam:<path>; an error when the run reads neither)")
	)
	var loads loadList
	fs.Var(&loads, "load", "source:path to stitch into one graph; repeatable")
	db := fs.String("db", "", "Postgres DSN to read the graph from instead of a file")
	outDir := fs.String("out", "", "write proposed-diff Terraform artifacts (for review, not direct apply) to this directory instead of stdout")
	saveDB := fs.String("save-db", "", "Postgres DSN to persist the generated recommendations into")
	openPR := fs.Bool("open-pr", false, "open a GitHub PR with the remediation artifacts against --repo (needs git + gh)")
	repoDir := fs.String("repo", "", "path to the IaC git repo to open the remediation PR against")
	prBase := fs.String("pr-base", "main", "base branch for the remediation pull request")
	prSubdir := fs.String("pr-subdir", "idryx", "directory within the repo to write artifacts into")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx remediate [flags] <log.json>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := inputArg(fs, *db, loads)
	if err != nil {
		return err
	}

	// remediate has no --passports flag (out of scope: it consumes the
	// graph's permissions/usage, not agent identity metadata), so no
	// passport directory is layered on here.
	g, err := buildGraph(*source, *privileged, path, *db, *ctPath, *auditPath, "", loads)
	if err != nil {
		return err
	}

	var recs []*remediation.Recommendation
	for _, id := range g.Identities() {
		if rem := remediation.Generate(*id); rem != nil {
			recs = append(recs, rem)
		}
		if rem := remediation.GenerateRotation(*id); rem != nil {
			recs = append(recs, rem)
		}
	}

	if *saveDB != "" {
		store, err := graph.OpenPg(context.Background(), *saveDB)
		if err != nil {
			return err
		}
		defer store.Close()
		if err := store.SaveRemediations(context.Background(), recs); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "idryx: persisted %d remediation(s) to postgres\n", len(recs))
		return nil
	}

	if *openPR {
		if *repoDir == "" {
			return fmt.Errorf("--open-pr requires --repo <path to IaC repo>")
		}
		url, err := enforce.OpenPR(context.Background(), enforce.ExecRunner{}, recs, enforce.Options{
			RepoDir: *repoDir,
			SubDir:  *prSubdir,
			Base:    *prBase,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Opened remediation PR: %s\n", url)
		return nil
	}

	if *outDir != "" {
		return writeRemediationArtifacts(*outDir, recs)
	}

	for _, rem := range recs {
		fmt.Printf("================================================================================\n")
		fmt.Printf("REMEDIATION (%s) FOR: %s\n", rem.Kind, rem.IdentityID)
		fmt.Printf("EXPLANATION: %s\n", rem.Explanation)
		fmt.Printf("--------------------------------------------------------------------------------\n")
		fmt.Printf("%s\n", rem.Code)
		fmt.Printf("================================================================================\n\n")
	}

	if len(recs) == 0 {
		fmt.Println("All monitored identities are fully right-sized and within credential-rotation age.")
	} else {
		fmt.Printf("Generated %d remediation recommendation(s).\n", len(recs))
	}

	return nil
}

// writeRemediationArtifacts writes the proposed-diff Terraform files (for
// review, not direct apply; see remediation.WriteArtifacts) plus a
// manifest.json via the shared remediation writer (one source of truth with the
// pull-request flow). idryx stays read-only on the cloud: it emits files to
// review and fold into your own IaC, it never mutates the provider itself.
func writeRemediationArtifacts(dir string, recs []*remediation.Recommendation) error {
	manifest, err := remediation.WriteArtifacts(dir, recs)
	if err != nil {
		return err
	}
	fmt.Printf("Wrote %d remediation artifact(s) and manifest.json to %s\n", len(manifest), dir)
	return nil
}

// ebpfCaptureFunc performs the actual capture; runEBPFCapture is the only
// caller. Exactly one of ebpf_linux.go (the real capture, via
// internal/ebpfcapture.Run) or ebpf_other.go (a clear "not supported"
// error) sets this via init(), selected by GOOS at compile time -- so this
// file needs no build tag of its own even though the real implementation is
// Linux-only.
var ebpfCaptureFunc func(ctx context.Context, duration time.Duration) ([]ebpfcapture.Flow, ebpfcapture.SkippedCounts, error)

// runEBPFCapture drives idryx's Linux-only eBPF network-behavior sensor
// (internal/ebpfcapture): capture live outbound connections and write them
// out in exactly the wire shape internal/ingest/egress.go's Egress already
// parses, so the result plugs straight into the same
// detect/bom/serve/load/remediate pipeline every other source uses, via
// --load egress:<path>.
func runEBPFCapture(args []string) error {
	fs := flag.NewFlagSet("ebpf-capture", flag.ContinueOnError)
	duration := fs.Duration("duration", 30*time.Second, "how long to capture; 0 runs until interrupted (Ctrl+C)")
	out := fs.String("out", "", "write the captured egress log here (default: stdout)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx ebpf-capture [flags]\n\nflags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nrequires Linux 5.7 or later, root (or CAP_BPF+CAP_PERFMON), and a BTF-enabled kernel; see SECURITY.md.\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *duration > 0 {
		fmt.Fprintf(os.Stderr, "idryx: capturing outbound connections via eBPF for %s...\n", *duration)
	} else {
		fmt.Fprintln(os.Stderr, "idryx: capturing outbound connections via eBPF until interrupted (Ctrl+C)...")
	}

	flows, skipped, err := ebpfCaptureFunc(ctx, *duration)
	if err != nil {
		return err
	}

	w := os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return fmt.Errorf("create %s: %w", *out, err)
		}
		defer f.Close()
		w = f
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(ebpfcapture.ToEgressLog(flows)); err != nil {
		return fmt.Errorf("write egress log: %w", err)
	}
	fmt.Fprintf(os.Stderr, "idryx: captured %d flow(s)\n", len(flows))

	// What the sensor did NOT report, said out loud. AGENTS.md invariant 4:
	// idryx must say what it could not observe rather than present a partial
	// graph as a complete one, and "captured 0 flow(s)" alone cannot
	// distinguish a quiet host from a sensor watching the wrong thing.
	//
	// The two out-of-scope counters are informational; a full ring buffer is
	// not, because it means connections this sensor wanted to record were lost,
	// so it is worded as a warning and named last, where an operator reading a
	// terminal stops.
	if skipped.Any() {
		fmt.Fprintf(os.Stderr, "idryx: not reported -- %d connect(s) over other address families (AF_UNIX, netlink, ...), %d with an address shorter than its family needs (the kernel refuses these too), %d unreadable sockaddr(s)\n",
			skipped.OtherFamily, skipped.TooShort, skipped.Unreadable)
	}
	if skipped.Lost() {
		fmt.Fprintf(os.Stderr, "idryx: WARNING: %d connection(s) were dropped because the ring buffer was full; this capture is incomplete\n",
			skipped.RingbufFull)
	}
	return nil
}
