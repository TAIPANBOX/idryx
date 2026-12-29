package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// fakeClock is the clock and the wait of `detect --every` under test. A wait
// returns at once, having moved the clock by what was asked for, and hands the
// test the moment between two passes.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waits   []time.Duration
	between func(n int)
	stop    context.CancelFunc
	stopAt  int
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.now = c.now.Add(d)
	n, now := len(c.waits), c.now
	c.mu.Unlock()
	if c.between != nil {
		c.between(n)
	}
	if n >= c.stopAt {
		c.stop()
		return nil // never fires: the loop leaves by its context
	}
	ch := make(chan time.Time, 1)
	ch <- now
	return ch
}

// useClock installs a fake clock that ends the run at its stopAt'th wait, so a
// run of --every makes stopAt passes.
func useClock(t *testing.T, stopAt int, between func(n int)) *fakeClock {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c := &fakeClock{now: time.Unix(1_800_000_000, 0), between: between, stop: cancel, stopAt: stopAt}
	oldClock, oldSignals := detectClock, detectSignals
	detectClock = c
	detectSignals = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	t.Cleanup(func() { detectClock, detectSignals = oldClock, oldSignals; cancel() })
	return c
}

// endpoint is a sink's far end: it records each delivery and can be told to
// refuse.
type endpoint struct {
	*httptest.Server
	mu      sync.Mutex
	bodies  []string
	headers []http.Header
	refuse  bool
}

func newEndpoint(t *testing.T) *endpoint {
	t.Helper()
	e := &endpoint{}
	e.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.refuse {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		e.bodies = append(e.bodies, string(b))
		e.headers = append(e.headers, r.Header.Clone())
	}))
	t.Cleanup(e.Close)
	return e
}

func (e *endpoint) setRefuse(v bool) { e.mu.Lock(); e.refuse = v; e.mu.Unlock() }

func (e *endpoint) count() int { e.mu.Lock(); defer e.mu.Unlock(); return len(e.bodies) }

// findings reads a webhook delivery as "detector identity severity" lines.
func (e *endpoint) findings(t *testing.T, i int) []string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if i >= len(e.bodies) {
		t.Fatalf("delivery %d was never made (%d in all)", i+1, len(e.bodies))
	}
	var in []struct{ Detector, Identity, Severity string }
	if err := json.Unmarshal([]byte(e.bodies[i]), &in); err != nil {
		t.Fatalf("delivery %d is not the webhook's JSON: %v", i+1, err)
	}
	var out []string
	for _, a := range in {
		out = append(out, a.Detector+" "+a.Identity+" "+a.Severity)
	}
	return out
}

const (
	botAdmin  = `{"id":"agent:bot","runtime":"langgraph","owner":"platform","tools":["s3_delete"]}`
	botPlain  = `{"id":"agent:bot","runtime":"langgraph","owner":"platform","tools":["kb_search"]}`
	oldPlain  = `{"id":"agent:old","runtime":"langgraph","owner":"platform","created":"2020-01-01T00:00:00Z","tools":["kb_search"]}`
	oldAdmin  = `{"id":"agent:old","runtime":"langgraph","owner":"platform","created":"2020-01-01T00:00:00Z","tools":["s3_delete"]}`
	lonePlain = `{"id":"agent:lone","runtime":"langgraph","tools":["kb_search"]}`
)

func writeAgents(t *testing.T, path string, agents ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(`{"agents":[`+strings.Join(agents, ",")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func agentsAt(t *testing.T, agents ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agents.json")
	writeAgents(t, path, agents...)
	return path
}

func detectEvery(t *testing.T, every string, args ...string) (string, string, error) {
	t.Helper()
	return runCLI(t, append([]string{"detect", "--every", every, "--source", "agents"}, args...)...)
}

func passes(stdout string) int { return strings.Count(stdout, "alert(s)\n\n") }

func TestDetectWithEveryRunsAgainAfterTheInterval(t *testing.T) {
	c := useClock(t, 2, nil)
	stdout, stderr, err := detectEvery(t, "1h", agentsAt(t, botAdmin))
	if err != nil {
		t.Fatalf("detect --every: %v\n%s", err, stderr)
	}
	if want := []time.Duration{time.Hour, time.Hour}; !slices.Equal(c.waits, want) {
		t.Errorf("waits = %v, want %v", c.waits, want)
	}
	if n := passes(stdout); n != 2 {
		t.Errorf("%d pass(es) printed a report, want 2", n)
	}
}

func TestEveryRefusesAnIntervalOutsideTheRange(t *testing.T) {
	path := agentsAt(t, botAdmin)
	for _, v := range []string{"9m59s", "1ns", "-1h", "168h0m1s", "720h", "soon", "10"} {
		t.Run(v, func(t *testing.T) {
			useClock(t, 1, nil)
			stdout, _, err := detectEvery(t, v, path)
			if err == nil || !strings.Contains(err.Error(), "from 10m to 168h") {
				t.Fatalf("--every %s: error = %v, want a refusal that names the range", v, err)
			}
			if stdout != "" {
				t.Errorf("--every %s: a pass ran before the refusal:\n%s", v, stdout)
			}
		})
	}
}

func TestEveryAcceptsBothEndsOfTheRange(t *testing.T) {
	path := agentsAt(t, botAdmin)
	for v, want := range map[string]time.Duration{"10m": 10 * time.Minute, "168h": 168 * time.Hour} {
		t.Run(v, func(t *testing.T) {
			c := useClock(t, 1, nil)
			if _, _, err := detectEvery(t, v, path); err != nil {
				t.Fatalf("--every %s: %v", v, err)
			}
			if !slices.Equal(c.waits, []time.Duration{want}) {
				t.Errorf("waits = %v, want [%v]", c.waits, want)
			}
		})
	}
}

// TestEveryZeroIsOnePass: 0 is the flag left out, so the run is the one-shot
// run, with its report, its exit code and no wait.
func TestEveryZeroIsOnePass(t *testing.T) {
	path := agentsAt(t, botAdmin)
	c := useClock(t, 1, nil)
	without, _, err := runCLI(t, "detect", "--source", "agents", "--format", "json", path)
	if err != nil {
		t.Fatal(err)
	}
	ep := newEndpoint(t)
	ep.setRefuse(true)
	for _, v := range []string{"0", "0s", ""} {
		with, _, err := detectEvery(t, v, "--format", "json", "--webhook", ep.URL, path)
		if !errors.Is(err, errSinkDelivery) {
			t.Errorf("--every %q: error = %v, want the one-shot's sink-delivery error", v, err)
		}
		if strip(with) != strip(without) {
			t.Errorf("--every %q printed:\n%s\nwant, as without the flag:\n%s", v, with, without)
		}
	}
	if len(c.waits) != 0 {
		t.Errorf("waits = %v, want none", c.waits)
	}
}

// strip removes the finding time, which is the moment of the run.
func strip(s string) string {
	return regexp.MustCompile(`"time": *"[^"]*"`).ReplaceAllString(s, "")
}

func TestEveryDeliversAFindingToEachSinkOnce(t *testing.T) {
	hook, slack, otlp := newEndpoint(t), newEndpoint(t), newEndpoint(t)
	journal := filepath.Join(t.TempDir(), "idryx.ndjson")
	t.Setenv("IDRYX_OTLP_ENDPOINT", otlp.URL)
	t.Setenv("IDRYX_EVENTS", journal)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	var lines []int
	useClock(t, 3, func(int) { lines = append(lines, journalLines(t, journal)) })

	_, stderr, err := detectEvery(t, "1h", "--webhook", hook.URL, "--slack", slack.URL, "--min-severity", "low", agentsAt(t, botAdmin, lonePlain))
	if err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	for name, ep := range map[string]*endpoint{"webhook": hook, "slack": slack, "otlp": otlp} {
		if ep.count() != 1 {
			t.Errorf("%s received %d deliveries over three passes, want 1", name, ep.count())
		}
	}
	if len(lines) != 3 || lines[0] == 0 || lines[1] != lines[0] || lines[2] != lines[0] {
		t.Errorf("journal lines after each pass = %v, want the first pass's and no more", lines)
	}
}

func journalLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if line != "" && !json.Valid([]byte(line)) {
			t.Errorf("journal holds a line that is not JSON: %q", line)
		}
	}
	return strings.Count(string(b), "\n")
}

func TestEveryRetriesAFailedSinkAndOnlyThatSink(t *testing.T) {
	hook, slack := newEndpoint(t), newEndpoint(t)
	slack.setRefuse(true)
	useClock(t, 3, func(n int) { slack.setRefuse(false) })

	_, stderr, err := detectEvery(t, "1h", "--webhook", hook.URL, "--slack", slack.URL, "--min-severity", "low", agentsAt(t, botAdmin))
	if err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	if hook.count() != 1 {
		t.Errorf("webhook received %d deliveries, want 1: it did not fail", hook.count())
	}
	if slack.count() != 1 {
		t.Errorf("slack received %d deliveries, want 1: the refused one, again, with the next pass", slack.count())
	}
	if !strings.Contains(stderr, "idryx: sink slack:") {
		t.Errorf("the failed delivery is not on stderr:\n%s", stderr)
	}
}

func TestEveryDeliversAFindingThatWentAwayAndCameBack(t *testing.T) {
	hook := newEndpoint(t)
	path := agentsAt(t, botAdmin)
	useClock(t, 3, func(n int) {
		if n == 1 {
			writeAgents(t, path, botPlain)
		} else {
			writeAgents(t, path, botAdmin)
		}
	})
	if _, stderr, err := detectEvery(t, "1h", "--webhook", hook.URL, path); err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	if hook.count() != 2 {
		t.Fatalf("webhook received %d deliveries, want 2: found, gone, found again", hook.count())
	}
	want := "over_privileged_nhi agent:bot high"
	for i := range 2 {
		if !slices.Contains(hook.findings(t, i), want) {
			t.Errorf("delivery %d = %v, want it to hold %q", i+1, hook.findings(t, i), want)
		}
	}
}

func TestEveryDeliversAgainWhenSeverityRises(t *testing.T) {
	hook := newEndpoint(t)
	path := agentsAt(t, oldPlain)
	// medium, high, medium, high
	useClock(t, 4, func(n int) {
		writeAgents(t, path, []string{oldAdmin, oldPlain, oldAdmin, oldAdmin}[n-1])
	})
	if _, stderr, err := detectEvery(t, "1h", "--webhook", hook.URL, "--min-severity", "low", path); err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	var stale []string
	for i := range hook.count() {
		for _, f := range hook.findings(t, i) {
			if strings.HasPrefix(f, "stale_nhi ") {
				stale = append(stale, f)
			}
		}
	}
	want := []string{"stale_nhi agent:old medium", "stale_nhi agent:old high", "stale_nhi agent:old high"}
	if !slices.Equal(stale, want) {
		t.Errorf("stale_nhi deliveries = %v, want %v", stale, want)
	}
}

// TestEveryAFailedPassForgetsNothing: a pass that could not read its input is
// not a pass that found nothing, so what was delivered stays delivered.
func TestEveryAFailedPassForgetsNothing(t *testing.T) {
	hook := newEndpoint(t)
	path := agentsAt(t, botAdmin)
	useClock(t, 3, func(n int) {
		if n == 1 {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		} else {
			writeAgents(t, path, botAdmin)
		}
	})
	stdout, stderr, err := detectEvery(t, "1h", "--webhook", hook.URL, path)
	if err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "idryx: pass failed:") || !strings.Contains(stderr, "no such file") {
		t.Errorf("the failed pass and its reason are not on stderr:\n%s", stderr)
	}
	if n := passes(stdout); n != 2 {
		t.Errorf("%d report(s), want 2: the passes before and after the failed one", n)
	}
	if hook.count() != 1 {
		t.Errorf("webhook received %d deliveries, want 1", hook.count())
	}
}

func TestEveryAFirstPassWithNoDatabaseDoesNotEndTheRun(t *testing.T) {
	c := useClock(t, 2, nil)
	_, stderr, err := runCLI(t, "detect", "--every", "1h", "--db", unreachableDSN)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if len(c.waits) != 2 || strings.Count(stderr, "idryx: pass failed: ping postgres") != 2 {
		t.Errorf("waits %v, want two passes, each saying why it failed:\n%s", c.waits, stderr)
	}
}

func TestEveryRefusesAtStartWhatCannotHeal(t *testing.T) {
	path := agentsAt(t, botAdmin)
	headers := filepath.Join(t.TempDir(), "absent")
	for _, c := range []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"format", nil, []string{"--format", "yaml", path}, `unknown format "yaml"`},
		{"severity", nil, []string{"--min-severity", "urgent", path}, "invalid --min-severity"},
		{"source", nil, []string{"--source", "ldap", path}, `unknown source "ldap"`},
		{"load source", nil, []string{"--load", "ldap:" + path}, `unknown source "ldap"`},
		{"usage log", nil, []string{"--cloudtrail", path, path}, "--cloudtrail enriches"},
		{"dsn", nil, []string{"--db", "postgres://x@h:notaport/db"}, "--db"},
		{"streams", map[string]string{"IDRYX_STREAMS": "nonsense"}, []string{"--load", "tokenfuse:" + path}, "IDRYX_STREAMS"},
		{"header file", nil, []string{"--webhook", "http://127.0.0.1:1/h", "--webhook-header-file", headers, path}, "--webhook-header-file"},
		{"webhook url", nil, []string{"--webhook", "hooks.example/no-scheme", path}, "--webhook"},
		{"slack url", nil, []string{"--slack", "ftp://hooks.example/x", path}, "--slack"},
		{"otlp url", map[string]string{"IDRYX_OTLP_ENDPOINT": "collector:4318"}, []string{path}, "IDRYX_OTLP_ENDPOINT"},
		{"journal domain", map[string]string{"IDRYX_EVENTS": filepath.Join(t.TempDir(), "j"), "IDRYX_TRUST_DOMAIN": ""}, []string{path}, "IDRYX_TRUST_DOMAIN is not"},
		{"journal path", map[string]string{"IDRYX_EVENTS": t.TempDir(), "IDRYX_TRUST_DOMAIN": "acme.example"}, []string{path}, "event journal"},
		{"a pipe", nil, []string{os.DevNull}, "cannot be read again"},
		{"a loaded pipe", nil, []string{"--load", "agents:" + os.DevNull}, "cannot be read again"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			clock := useClock(t, 1, nil)
			_, _, err := detectEvery(t, "1h", c.args...)
			wantErrContains(t, err, c.want)
			if len(clock.waits) != 0 {
				t.Errorf("the run waited %v before refusing", clock.waits)
			}
		})
	}
}

func TestEveryReadsTheWebhookHeaderFileEachPass(t *testing.T) {
	hook := newEndpoint(t)
	path := agentsAt(t, botAdmin)
	headers := filepath.Join(t.TempDir(), "headers")
	write := func(v string) {
		if err := os.WriteFile(headers, []byte("X-Test-Mark: "+v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("first")
	useClock(t, 4, func(n int) {
		switch n {
		case 1: // a new finding, and the header rotated
			write("second")
			writeAgents(t, path, botAdmin, lonePlain)
		case 2: // the file gone: nothing is sent without it
			if err := os.Remove(headers); err != nil {
				t.Fatal(err)
			}
			writeAgents(t, path, botAdmin, lonePlain, oldPlain)
		case 3:
			write("third")
		}
	})
	_, stderr, err := detectEvery(t, "1h", "--webhook", hook.URL, "--webhook-header-file", headers, "--min-severity", "low", path)
	if err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	var marks []string
	for _, h := range hook.headers {
		marks = append(marks, h.Get("X-Test-Mark"))
	}
	if want := []string{"first", "second", "third"}; !slices.Equal(marks, want) {
		t.Errorf("headers sent = %v, want %v\n%s", marks, want, stderr)
	}
}

func fingerprintsOf(t *testing.T, detector string, events []model.Event) []string {
	t.Helper()
	g := graph.New(nil)
	for _, e := range events {
		g.AddEvent(e)
	}
	var out []string
	for _, a := range runDetectors(g) {
		if a.Detector == detector {
			out = append(out, fingerprint(a))
		}
	}
	return out
}

func beats(identity, dest string, n int) []model.Event {
	start := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	var out []model.Event
	for i := range n {
		out = append(out, model.Event{IdentityID: identity, Type: model.EventEgress, Resource: dest, Time: start.Add(time.Duration(i) * time.Minute)})
	}
	return out
}

// TestEveryAGrownFigureIsTheSameFinding: a finding's summary counts what it
// saw, and those counts grow between passes without it being another finding.
func TestEveryAGrownFigureIsTheSameFinding(t *testing.T) {
	a := fingerprintsOf(t, "beaconing", beats("proc:x", "beacon.example", 20))
	b := fingerprintsOf(t, "beaconing", beats("proc:x", "beacon.example", 25))
	if len(a) != 1 || !slices.Equal(a, b) {
		t.Errorf("beaconing fingerprints = %q then %q, want one and the same", a, b)
	}
	for _, pair := range [][2]string{
		{"NHI stale: last used 91d ago", "NHI stale: last used 92d ago"},
		{"3 DLP-blocked action(s) within 720h0m0s", "9 DLP-blocked action(s) within 720h0m0s"},
		{"used across 3 IPs, 2 countries, 2 devices", "used across 30 IPs, 4 countries, 9 devices"},
		{"spend: budget_exhausted=2; 5 incidents", "spend: budget_exhausted=7; 12 incidents"},
		{"(4 destination(s), e.g. 10.0.0.1)", "(9 destination(s), e.g. 10.0.0.2)"},
		{"observed 2 time(s)", "observed 40 time(s)"},
		{"(3 refusal(s) of 8 journal event(s)) reached 1 public destination(s)", "(4 refusal(s) of 9 journal event(s)) reached 2 public destination(s)"},
	} {
		x := fingerprint(model.Alert{Detector: "d", IdentityID: "i", Summary: pair[0]})
		y := fingerprint(model.Alert{Detector: "d", IdentityID: "i", Summary: pair[1]})
		if x != y {
			t.Errorf("%q and %q are two findings, want one", pair[0], pair[1])
		}
	}
}

func TestEveryDifferentFindingsStayApart(t *testing.T) {
	two := append(beats("proc:x", "10.0.0.1", 20), beats("proc:x", "10.0.0.2", 20)...)
	if got := fingerprintsOf(t, "beaconing", two); len(got) != 2 || got[0] == got[1] {
		t.Errorf("two beacons to two addresses = %q, want two fingerprints", got)
	}
	at := time.Unix(1_700_000_000, 0)
	base := model.Alert{Detector: "new_device", IdentityID: "a", Summary: `privileged login from new device "d"`, Time: at}
	for name, other := range map[string]model.Alert{
		"detector":   {Detector: "mfa_fatigue", IdentityID: "a", Summary: base.Summary, Time: at},
		"identity":   {Detector: base.Detector, IdentityID: "b", Summary: base.Summary, Time: at},
		"summary":    {Detector: base.Detector, IdentityID: "a", Summary: `privileged login from new device "e"`, Time: at},
		"event time": {Detector: base.Detector, IdentityID: "a", Summary: base.Summary, Time: at.Add(time.Hour)},
	} {
		if fingerprint(base) == fingerprint(other) {
			t.Errorf("findings that differ by %s have one fingerprint", name)
		}
	}
	later := model.Alert{Detector: "stale_nhi", IdentityID: "a", Summary: "s", Time: at.Add(time.Hour)}
	if fingerprint(later) != fingerprint(model.Alert{Detector: "stale_nhi", IdentityID: "a", Summary: "s", Time: at}) {
		t.Error("a finding stamped with the moment of the run is a new one every pass")
	}
}

// TestEveryEventTimedDetectorsAreListed: a detector stamps a finding with the
// moment of the run or with the event's own time, and only the second is part
// of what the finding is. The list is read against the detectors' source.
func TestEveryEventTimedDetectorsAreListed(t *testing.T) {
	files, err := filepath.Glob("../../internal/detect/detectors/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no detector source read: %v", err)
	}
	stamp := regexp.MustCompile(`(?m)^\s+Time:\s+(.*),$`)
	name := regexp.MustCompile(`Name\(\) string\s*\{\s*return "([a-z_]+)"`)
	want := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range stamp.FindAllStringSubmatch(string(src), -1) {
			if m[1] != "now()" {
				n := name.FindStringSubmatch(string(src))
				if n == nil {
					t.Fatalf("%s stamps a time of its own and names no detector", f)
				}
				want[n[1]] = true
			}
		}
	}
	if len(want) == 0 {
		t.Fatal("no event-timed detector found, so nothing was measured")
	}
	for n := range want {
		if !eventTimed[n] {
			t.Errorf("%s stamps its findings with an event's time and is not in eventTimed", n)
		}
	}
	for n := range eventTimed {
		if !want[n] {
			t.Errorf("%s is in eventTimed and stamps no event's time", n)
		}
	}
}

func TestEveryNeverRunsTwoPassesAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		c := &fakeClock{stop: cancel, stopAt: 2}
		release := make(chan struct{})
		started := 0
		done := make(chan struct{})
		go func() {
			defer close(done)
			everyLoop(ctx, c, 10*time.Minute, func(context.Context) {
				started++
				if started == 1 {
					<-release
					c.advance(25 * time.Minute)
				}
			}, func() {})
		}()
		synctest.Wait()
		if started != 1 || len(c.waits) != 0 {
			t.Errorf("while the first pass runs: %d pass(es) started, waits %v; want one and none", started, c.waits)
		}
		close(release)
		<-done
		// The first pass outlasted the interval, so the next starts at once.
		if want := []time.Duration{0, 10 * time.Minute}; !slices.Equal(c.waits, want) {
			t.Errorf("waits = %v, want %v", c.waits, want)
		}
		if started != 2 {
			t.Errorf("%d passes, want 2", started)
		}
	})
}

func TestEveryWaitsWhatThePassLeftOfTheInterval(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := &fakeClock{stop: cancel, stopAt: 1}
	everyLoop(ctx, c, time.Hour, func(context.Context) { c.advance(20 * time.Minute) }, func() {})
	if want := []time.Duration{40 * time.Minute}; !slices.Equal(c.waits, want) {
		t.Errorf("waits = %v, want %v: the interval is from start to start", c.waits, want)
	}
}

// TestEveryASignalDuringAPassIsBounded: a pass that ends within the grace ends
// the run; one that does not is left, after abandon has been told.
func TestEveryASignalDuringAPassIsBounded(t *testing.T) {
	for _, hangs := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			release := make(chan struct{})
			abandoned := false
			done := make(chan struct{})
			go func() {
				defer close(done)
				everyLoop(ctx, wallClock{}, time.Hour, func(context.Context) { <-release }, func() { abandoned = true })
			}()
			synctest.Wait()
			began := time.Now()
			cancel()
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("the run ended with a pass still running and no grace given")
			default:
			}
			if !hangs {
				close(release)
			}
			<-done
			if abandoned != hangs {
				t.Errorf("hangs=%v: abandoned = %v", hangs, abandoned)
			}
			if took := time.Since(began); hangs && took != everyGrace {
				t.Errorf("a hung pass held the run for %v, want %v", took, everyGrace)
			}
			if hangs {
				close(release)
			}
		})
	}
}

// TestEveryAnAbandonedPassWritesNoFurtherLine: leaving a pass waits for the
// journal line being written and lets no other begin.
func TestEveryAnAbandonedPassWritesNoFurtherLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g journalGate
		release := make(chan struct{})
		writing := make(chan error)
		go func() { writing <- g.do(func() error { <-release; return nil }) }()
		synctest.Wait()
		closed := false
		go func() { g.close(); closed = true }()
		synctest.Wait()
		if closed {
			t.Error("close returned while a line was being written")
		}
		close(release)
		if err := <-writing; err != nil {
			t.Errorf("the line being written: %v", err)
		}
		synctest.Wait()
		ran := false
		if err := g.do(func() error { ran = true; return nil }); err == nil || ran {
			t.Errorf("a line was written after close (ran=%v, err=%v)", ran, err)
		}
	})
}

// TestEveryAJournalThatFailedIsWrittenNextPass: the journal is one more sink,
// so what it did not take is due again and what it took is not written twice.
func TestEveryAJournalThatFailedIsWrittenNextPass(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "idryx.ndjson")
	t.Setenv("IDRYX_EVENTS", journal)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	path := agentsAt(t, botAdmin)
	kept := journal + ".kept"
	var first int
	useClock(t, 3, func(n int) {
		switch n {
		case 1:
			first = journalLines(t, journal)
			writeAgents(t, path, botAdmin, lonePlain)
			if err := os.Rename(journal, kept); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(journal, 0o700); err != nil {
				t.Fatal(err)
			}
		case 2:
			if err := os.Remove(journal); err != nil {
				t.Fatal(err)
			}
		}
	})
	_, stderr, err := detectEvery(t, "1h", path)
	if err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "idryx: sink agent-event:") {
		t.Errorf("the journal's failure is not on stderr:\n%s", stderr)
	}
	b, err := os.ReadFile(journal)
	if err != nil {
		t.Fatalf("the third pass wrote no journal: %v", err)
	}
	if first == 0 || strings.Count(string(b), "agent://acme.example/lone") == 0 || strings.Contains(string(b), "agent://acme.example/bot") {
		t.Errorf("the journal after the failure holds:\n%s\nwant only the findings that were never written", b)
	}
}

// TestEveryASignalBeforeDeliverySendsNothing: a pass told to stop before it
// reached its sinks leaves them alone.
func TestEveryASignalBeforeDeliverySendsNothing(t *testing.T) {
	hook := newEndpoint(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &repeater{run: detectRun{source: "agents", path: agentsAt(t, botAdmin), webhookURL: hook.URL, format: "human"}, ledgers: map[string]ledger{}}
	r.pass(ctx)
	if hook.count() != 0 {
		t.Errorf("webhook received %d deliveries after the signal", hook.count())
	}
}

// TestEveryASignalDuringDeliveryEndsWithoutAnError: the delivery under way is
// let finish, the journal holds whole lines, and the run ends clean.
func TestEveryASignalDuringDeliveryEndsWithoutAnError(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "idryx.ndjson")
	t.Setenv("IDRYX_EVENTS", journal)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	c := useClock(t, 1, nil)
	got := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		got++
		c.stop()
	}))
	defer srv.Close()
	_, stderr, err := detectEvery(t, "1h", "--webhook", srv.URL, agentsAt(t, botAdmin))
	if err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	if got != 1 || journalLines(t, journal) == 0 {
		t.Errorf("%d delivery(ies), %d journal line(s); want the pass finished", got, journalLines(t, journal))
	}
}

// TestEveryALineNotWrittenStaysDue: the journal opened and a line in it was
// still not written; that finding is due again, and once written it is not.
func TestEveryALineNotWrittenStaysDue(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "idryx.ndjson")
	t.Setenv("IDRYX_EVENTS", journal)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	useClock(t, 1, nil)
	alerts := []model.Alert{{Detector: "orphaned_nhi", IdentityID: "agent:lone", Severity: model.SeverityLow, Time: time.Now(), Summary: "s"}}
	r := &repeater{ledgers: map[string]ledger{}}
	r.journal.close() // every line is refused
	r.record(alerts)
	if n := journalLines(t, journal); n != 0 {
		t.Fatalf("%d line(s) written through a closed gate", n)
	}
	r.journal = journalGate{}
	r.record(alerts)
	r.record(alerts)
	if n := journalLines(t, journal); n != 1 {
		t.Errorf("%d line(s), want the refused finding written once", n)
	}
}
