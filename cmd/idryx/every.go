// `detect --every`: one process that runs detect again and again, reading its
// inputs anew each time and delivering each finding once. See README
// "Running detect on an interval" and AGENTS.md invariant 24.

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/report"
	"github.com/TAIPANBOX/idryx/internal/sink"
)

// The range of --every. Below ten minutes a pass over a large estate would be
// most of the interval; above a week the process is a calendar, not a watch.
const (
	minEvery = 10 * time.Minute
	maxEvery = 168 * time.Hour
)

// everyGrace is how long a pass in progress may go on after a signal. It is
// under the ten seconds `docker stop` waits before it kills.
const everyGrace = 8 * time.Second

// everyDatabaseLimit bounds one pass's read of Postgres, so a database that
// accepted the connection and then said nothing cannot hold the process for
// good.
const everyDatabaseLimit = time.Hour

// everyClock is the clock and the wait of the loop, injected so no test sleeps.
type everyClock interface {
	Now() time.Time
	After(time.Duration) <-chan time.Time
}

type wallClock struct{}

func (wallClock) Now() time.Time                         { return time.Now() }
func (wallClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

var detectClock everyClock = wallClock{}

// detectSignals is the context that SIGTERM and SIGINT end. Only a run with
// --every asks for it: a one-shot run keeps the default, which kills it.
var detectSignals = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// parseEvery reads --every. Zero, and the flag left out, are one pass.
func parseEvery(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || (d != 0 && (d < minEvery || d > maxEvery)) {
		return 0, fmt.Errorf("invalid --every %q: give a duration from 10m to 168h, or 0 for one pass", s)
	}
	return d, nil
}

// everyLoop runs pass, waits what is left of the interval since that pass
// began, and runs it again until ctx ends. One pass at a time: a pass longer
// than the interval delays the next one, which then starts at once.
//
// A signal during a pass lets it go on for everyGrace. A pass that has not
// ended by then is left where it is, after abandon has returned, and the
// process ends under it.
func everyLoop(ctx context.Context, clock everyClock, every time.Duration, pass func(context.Context), abandon func()) {
	for ctx.Err() == nil {
		start := clock.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			pass(ctx)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			select {
			case <-done:
			case <-clock.After(everyGrace):
				abandon()
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		wait := max(start.Add(every).Sub(clock.Now()), 0)
		select {
		case <-ctx.Done():
			return
		case <-clock.After(wait):
		}
	}
}

// eventTimed names the detectors that stamp a finding with the time of the
// event it was found in. Every other detector stamps the moment of the run,
// which is no part of what the finding is.
// TestEveryEventTimedDetectorsAreListed reads this list against their source.
var eventTimed = map[string]bool{
	"behavior_anomaly":  true,
	"impossible_travel": true,
	"mfa_fatigue":       true,
	"new_device":        true,
}

// grownFigures matches the parts of a summary that move while the finding stays
// the same one: how many, how long ago, how often, and the example picked from
// what was counted. It is a list of the phrases the detectors write, not every
// number: a phrase missing from it makes a finding be delivered again, and a
// pattern too wide would keep a new one from being delivered at all.
var grownFigures = regexp.MustCompile(`\b\d+d ago\b` +
	`|\b\d+ (connections|connection\(s\)|destination\(s\)|public destination\(s\)|journal event\(s\)|refusal\(s\)|time\(s\)|DLP-blocked|taint-tracked|MCP config|incidents|IPs|countries|devices)` +
	`|every [0-9a-zµ.]+, varying by \d+%` +
	`|\(\d+ destination\(s\), e\.g\. [^)]*\)` +
	`|\(e\.g\. [^)]*\)` +
	`|\b[a-z_]+=\d+`)

// fingerprint is what makes two findings, of two passes, the same finding.
// The severity is not part of it: the ledger holds that beside it.
func fingerprint(a model.Alert) string {
	f := a.Detector + "\x00" + a.IdentityID + "\x00" + grownFigures.ReplaceAllStringFunc(a.Summary, func(m string) string {
		// The words stay, so two phrases never fold into one.
		return figure.ReplaceAllString(m, "#")
	})
	if eventTimed[a.Detector] {
		f += "\x00" + a.Time.UTC().Format(time.RFC3339Nano)
	}
	return f
}

// figure is what is blanked inside a matched phrase: the number, or the example.
var figure = regexp.MustCompile(`e\.g\. [^)]*|every [0-9a-zµ.]+|\d+`)

// ledger is what one sink holds of the last pass: each finding delivered to it
// and the severity it had. Only the last pass is kept, so a finding that went
// away and came back is delivered again, and the memory is as large as what the
// estate shows now.
type ledger map[string]model.Severity

// due lists the findings the sink has not had, or has had at a lower severity.
func (l ledger) due(alerts []model.Alert) []model.Alert {
	var out []model.Alert
	for _, a := range alerts {
		if held, ok := l[fingerprint(a)]; !ok || a.Severity > held {
			out = append(out, a)
		}
	}
	return out
}

// after is the ledger once a pass that found alerts is over, failed naming the
// fingerprints whose delivery did not happen: those keep what was held before,
// so they are due again.
func (l ledger) after(alerts []model.Alert, failed map[string]bool) ledger {
	next := ledger{}
	for _, a := range alerts {
		f := fingerprint(a)
		if failed[f] {
			if held, ok := l[f]; ok {
				next[f] = held
			}
			continue
		}
		next[f] = max(next[f], a.Severity)
	}
	return next
}

// journalGate lets a signal wait for the journal line being written and keeps
// another from beginning, so the process never ends half way through one. A
// channel and not a mutex, so a test's synctest bubble can see the wait.
type journalGate struct {
	turn   chan struct{}
	once   sync.Once
	closed bool
}

var errStopping = errors.New("the process is stopping")

func (g *journalGate) take() func() {
	g.once.Do(func() { g.turn = make(chan struct{}, 1) })
	g.turn <- struct{}{}
	return func() { <-g.turn }
}

func (g *journalGate) do(write func() error) error {
	defer g.take()()
	if g.closed {
		return errStopping
	}
	return write()
}

func (g *journalGate) close() {
	defer g.take()()
	g.closed = true
}

// detectRun is what a run of detect was asked for, kept so every pass can read
// its inputs again.
type detectRun struct {
	format, privileged, source, path, db string
	ctPath, auditPath, passports         string
	loads                                loadList
	slackURL, webhookURL, headerFile     string
	flaggedHeaders                       headerList
	threshold                            model.Severity
}

// knownSource reports whether name is a source detect can read.
func knownSource(name string) bool {
	if agentBusSources[name] {
		return true
	}
	if _, inventory, _, _ := parseInventory(name, []byte("{}")); inventory {
		return true
	}
	_, _, err := parseSource(name, []byte("[]"))
	return err == nil || !strings.Contains(err.Error(), "unknown source")
}

// check refuses at start what no later pass could heal: a flag or a
// configuration that is wrong however long the process waits. A file that is
// not there yet and a database that does not answer are left to the passes.
func (r detectRun) check() error {
	if r.format != "human" && r.format != "json" {
		return fmt.Errorf("unknown format %q", r.format)
	}
	// The sources this run reads, and the files it reads them from.
	var names, paths []string
	switch {
	case len(r.loads) > 0:
		for _, l := range r.loads {
			names, paths = append(names, l.Source), append(paths, l.Path)
		}
	case r.db == "":
		names, paths = []string{r.source}, []string{r.path}
	}
	for _, n := range names {
		if !knownSource(n) {
			return fmt.Errorf("unknown source %q", n)
		}
		if agentBusSources[n] {
			if _, err := stream.ParseExtra(os.Getenv(streamsEnv)); err != nil {
				return fmt.Errorf("%s: %w", streamsEnv, err)
			}
		}
	}
	if err := checkUsageFlags(r.source, r.db, r.ctPath, r.auditPath, r.loads); err != nil {
		return err
	}
	for _, p := range append(paths, r.ctPath, r.auditPath) {
		// A pipe or a terminal gives its bytes once: the second pass would
		// read nothing and take every finding for gone.
		if st, err := os.Stat(p); err == nil && st.Mode()&(fs.ModeNamedPipe|fs.ModeSocket|fs.ModeCharDevice) != 0 {
			return fmt.Errorf("--every reads its inputs again each pass, and %s cannot be read again: give a file", p)
		}
	}
	if r.db != "" {
		if _, err := pgx.ParseConfig(r.db); err != nil {
			return fmt.Errorf("--db: %w", err)
		}
	}
	for _, u := range []struct{ name, value string }{
		{"--slack", r.slackURL},
		{"--webhook", r.webhookURL},
		{"IDRYX_OTLP_ENDPOINT", os.Getenv("IDRYX_OTLP_ENDPOINT")},
	} {
		if u.value == "" {
			continue
		}
		// The value is not printed: a webhook address is often its own secret.
		if p, err := url.Parse(u.value); err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
			return fmt.Errorf("%s is not an http or https URL", u.name)
		}
	}
	bus, err := openJournal("check")
	if err != nil {
		return err
	}
	if bus != nil {
		return bus.Close()
	}
	return nil
}

// repeater is one `detect --every` process: what was asked, what each sink has
// had, and the gate its journal lines pass through.
type repeater struct {
	run     detectRun
	ledgers map[string]ledger
	journal journalGate
}

func runDetectEvery(run detectRun, every time.Duration) error {
	if err := run.check(); err != nil {
		return err
	}
	ctx, stop := detectSignals()
	defer stop()
	r := &repeater{run: run, ledgers: map[string]ledger{}}
	fmt.Fprintf(os.Stderr, "idryx: detect every %s\n", every)
	everyLoop(ctx, detectClock, every, r.pass, r.journal.close)
	fmt.Fprintln(os.Stderr, "idryx: stopped on a signal")
	return nil
}

func (r *repeater) failed(err error) {
	fmt.Fprintf(os.Stderr, "idryx: pass failed: %v; the next pass tries again\n", err)
}

// pass is one run of detect. Nothing it meets ends the process.
func (r *repeater) pass(ctx context.Context) {
	o := r.run
	read, cancel := context.WithTimeout(ctx, everyDatabaseLimit)
	defer cancel()
	g, err := buildGraphContext(read, o.source, o.privileged, o.path, o.db, o.ctPath, o.auditPath, o.passports, o.loads)
	if err != nil {
		if ctx.Err() == nil {
			r.failed(err)
		}
		return
	}
	alerts := runDetectors(g)
	if ctx.Err() != nil {
		return
	}
	if o.format == "json" {
		if err := report.JSON(os.Stdout, alerts); err != nil {
			r.failed(err)
		}
	} else {
		report.Human(os.Stdout, alerts)
	}

	var sinks []sink.Sink
	if o.slackURL != "" {
		sinks = append(sinks, sink.NewSlack(o.slackURL, o.threshold))
	}
	if o.webhookURL != "" {
		// Read again each pass, so a rotated credential is picked up. A file
		// that cannot be read now sends nothing rather than sending without it.
		var hook sink.Sink
		if hdrs, err := webhookHeaders(o.headerFile, o.flaggedHeaders); err != nil {
			hook = refusedSink{"webhook", err}
		} else {
			hook = sink.NewWebhook(o.webhookURL, o.threshold, hdrs)
		}
		sinks = append(sinks, hook)
	}
	if endpoint := os.Getenv("IDRYX_OTLP_ENDPOINT"); endpoint != "" {
		sinks = append(sinks, sink.NewOTLP(endpoint, o.threshold))
	}
	for _, s := range sinks {
		r.deliver(s, alerts)
	}
	r.record(alerts)
}

// deliver gives s the findings it has not had, in one batch as a one-shot run
// does, and keeps them due if it could not.
func (r *repeater) deliver(s sink.Sink, alerts []model.Alert) {
	held := r.ledgers[s.Name()]
	failed := map[string]bool{}
	if due := held.due(alerts); len(due) > 0 {
		if err := s.Send(due); err != nil {
			fmt.Fprintf(os.Stderr, "idryx: sink %s: %v\n", s.Name(), err)
			for _, a := range due {
				failed[fingerprint(a)] = true
			}
		}
	}
	r.ledgers[s.Name()] = held.after(alerts, failed)
}

// record writes the due findings to the journal, opened for this pass so a
// journal rotated or removed since the last one is not written into a file
// nobody reads. One line at a time, so a line that failed is the only one due
// again, and each through the gate.
func (r *repeater) record(alerts []model.Alert) {
	bus, err := openJournal(fmt.Sprintf("idryx-%d", detectClock.Now().UTC().Unix()))
	if err != nil {
		// Nothing is marked delivered, so all of it is due next time.
		fmt.Fprintf(os.Stderr, "idryx: sink agent-event: %v\n", err)
		return
	}
	if bus == nil {
		return
	}
	held := r.ledgers[bus.Name()]
	failed := map[string]bool{}
	var first error
	for _, a := range held.due(alerts) {
		if err := r.journal.do(func() error { return bus.Send([]model.Alert{a}) }); err != nil {
			failed[fingerprint(a)] = true
			if first == nil {
				first = err
			}
		}
	}
	if first != nil {
		fmt.Fprintf(os.Stderr, "idryx: sink agent-event: %d finding(s) not written, the first: %v\n", len(failed), first)
	}
	r.ledgers[bus.Name()] = held.after(alerts, failed)
	closeJournal(bus)
}

// refusedSink stands for a sink whose configuration could not be read in this
// pass.
type refusedSink struct {
	name string
	err  error
}

func (s refusedSink) Name() string             { return s.name }
func (s refusedSink) Send([]model.Alert) error { return s.err }
