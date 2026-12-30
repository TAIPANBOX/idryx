package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"

	"github.com/TAIPANBOX/idryx/internal/events"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

// served runs serve with args and gives do its handler in place of a listener.
// The clock of serve stands at riskNow, as riskOut's does.
func served(t *testing.T, args []string, do func(http.Handler), clock ...func() time.Time) (string, error) {
	t.Helper()
	oldHTTP, oldClock := serveHTTP, serveClock
	t.Cleanup(func() { serveHTTP, serveClock = oldHTTP, oldClock })
	serveClock = func() time.Time { return riskNow }
	if len(clock) > 0 {
		serveClock = clock[0]
	}
	serveHTTP = func(s *http.Server) error {
		if do != nil {
			do(s.Handler)
		}
		return nil
	}
	_, stderr, err := runCLI(t, append([]string{"serve"}, args...)...)
	return stderr, err
}

func fetch(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET %s: %d", path, rr.Code)
	}
	return rr.Body.String()
}

// Invariant 28: the route is the command, byte for byte, whichever way the planes
// and the quiet journals were declared.
func TestTheRiskRouteGivesTheBytesOfTheCommand(t *testing.T) {
	e := writeEstate(t, nil)
	idle := filepath.Join(filepath.Dir(e.bus), "tokenfuse-mcp.ndjson")
	if err := os.WriteFile(idle, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	quiet := filepath.Base(idle)
	for _, c := range []struct {
		name  string
		_     string
		flags []string
		env   map[string]string
		says  []string
	}{
		{name: "nothing declared", says: []string{`"tokenfuse-mcp.ndjson (tokenfuse) gave no record"`}},
		{name: "by flag", flags: []string{"--planes", "registry,spend_firewall", "--quiet", quiet}, says: []string{`"declared_out"`, `"declared_quiet": true`}},
		{name: "by environment", env: map[string]string{riskPlanesEnv: "registry,spend_firewall", riskQuietEnv: quiet}, says: []string{`"declared_out"`, `"declared_quiet": true`}},
		{name: "a flag over the environment", flags: []string{"--planes", "all", "--quiet", quiet}, env: map[string]string{riskPlanesEnv: "mcp", riskQuietEnv: "absent.ndjson"}, says: []string{`"declared_quiet": true`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			args := e.args(nil, append([]string{"--load", "tokenfuse:" + idle}, c.flags...)...)
			want := string(riskOut(t, append([]string{"--format", "json"}, args...)))
			for _, s := range c.says {
				if !strings.Contains(want, s) {
					t.Fatalf("the command does not say %s, so this case measures nothing:\n%s", s, want)
				}
			}
			var got string
			if stderr, err := served(t, args, func(h http.Handler) { got = fetch(t, h, "/api/risk") }); err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			if got != want {
				t.Errorf("the route and the command differ\nroute:\n%s\ncommand:\n%s", got, want)
			}
		})
	}
}

// A plane that does not exist cannot be read later. A journal that is not there yet
// can: a service writes its own at its first event.
func TestServeRefusesAnUnknownPlaneAndWaitsForAQuietJournal(t *testing.T) {
	e := writeEstate(t, nil)
	for _, c := range []struct{ flag, value, want string }{
		{"--planes", "registry,weather", `--planes: unknown plane "weather"`},
		{"--quiet", " , ", `--quiet: " , " names no journal`},
	} {
		_, err := served(t, e.args(nil, c.flag, c.value), nil)
		wantErrContains(t, err, c.want)
	}
	t.Setenv(riskPlanesEnv, "weather")
	_, err := served(t, e.args(nil), nil)
	wantErrContains(t, err, riskPlanesEnv+`: unknown plane "weather"`)
	t.Setenv(riskPlanesEnv, "")

	level := ""
	stderr, err := served(t, e.args(nil, "--quiet", "tokenfuse-mcp.ndjson,tokenfuse.ndjson"), func(h http.Handler) {
		level = strings.Join(levels(t, []byte(fetch(t, h, "/api/risk"))), "\n")
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "idryx: --quiet: no journal named tokenfuse-mcp.ndjson was read"; !strings.Contains(stderr, want) {
		t.Errorf("stderr does not say %q:\n%s", want, stderr)
	}
	if !strings.Contains(level, "calm baseline") {
		t.Errorf("the levels are not those of what was read:\n%s", level)
	}
}

// The command refuses the same name, from its environment as from its flag.
func TestRiskReadsTheQuietJournalsFromTheEnvironment(t *testing.T) {
	e := writeEstate(t, nil)
	t.Setenv(riskQuietEnv, "absent.ndjson")
	_, _, err := runCLI(t, append([]string{"risk"}, e.args(nil)...)...)
	wantErrContains(t, err, riskQuietEnv+`: no journal named "absent.ndjson" was read`)
	_, _, err = runCLI(t, append([]string{"risk"}, e.args(nil, "--quiet", "tokenfuse.ndjson")...)...)
	if err != nil {
		t.Errorf("--quiet does not stand over the environment: %v", err)
	}
}

// journalOf is what the risk journal at path holds: one line a record, its type, its
// agent, its level and the one before it.
func journalOf(t *testing.T, path string) []string {
	t.Helper()
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	evs, err := event.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range evs {
		out = append(out, fmt.Sprintf("%s %s %v from %v", e.Type, strings.TrimPrefix(e.AgentID, td), e.Data["level"], e.Data["previous"]))
	}
	slices.Sort(out)
	return out
}

// eventually waits for what the refresh of serve does in its own time.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("it did not come to be: %s", what)
}

// Invariant 29: serve writes agent_risk to its own journal and nothing else, on a
// change and not on each pass, though it reads that journal back with the bus.
func TestServeWritesOnlyAgentRiskAndOnlyOnAChange(t *testing.T) {
	e := writeEstate(t, nil)
	dir := filepath.Dir(e.bus)
	path := filepath.Join(dir, "idryx-risk.ndjson")
	findings := filepath.Join(dir, "elsewhere", "idryx.ndjson")
	// As a stack does it, whose serve may not make files in the directory.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(riskEventsEnv, path)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	t.Setenv("IDRYX_EVENTS", findings)
	args := e.args(nil, "--refresh", "10ms", "--load", "tokenfuse:"+filepath.Join(dir, "*.ndjson"))
	want := []string{
		"agent_risk calm baseline from <nil>", "agent_risk silent unknown from <nil>",
		"agent_risk stray elevated from <nil>", "agent_risk tainted critical from <nil>",
	}
	passes := func(h http.Handler) {
		// Two readings after the one at the start: the graph is read again and the
		// levels stand.
		agents, err := os.ReadFile(e.agents)
		if err != nil {
			t.Error(err)
			return
		}
		for _, name := range []string{"seen-one", "seen-two"} {
			with := strings.Replace(string(agents), `{"agents":[`, `{"agents":[{"id":"arn:aws:iam::1:role/`+name+`","owner":"o"},`, 1)
			if err := os.WriteFile(e.agents, []byte(with), 0o600); err != nil {
				t.Error(err)
			}
			eventually(t, name+" is served", func() bool { return strings.Contains(fetch(t, h, "/api/identities"), name) })
		}
		if err := os.WriteFile(e.agents, agents, 0o600); err != nil {
			t.Error(err)
		}
	}
	stderr, err := served(t, args, passes)
	if err != nil {
		t.Fatal(err)
	}
	if got := journalOf(t, path); !slices.Equal(got, want) {
		t.Errorf("the journal holds\n%s\nwant\n%s\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"), stderr)
	}
	if _, err := os.Stat(findings); !os.IsNotExist(err) {
		t.Error("serve wrote to the journal of detect")
	}
	if !strings.Contains(stderr, "1 agent(s) have no name on the bus") {
		t.Errorf("an agent that cannot be named on the bus is not said:\n%s", stderr)
	}

	// A restart repeats nothing, and a change is one record.
	bus, err := os.ReadFile(e.bus)
	if err != nil {
		t.Fatal(err)
	}
	_, err = served(t, args, func(h http.Handler) {
		calm := strings.Replace(string(bus), `"type":"tool_call","agent_id":"`+td+`calm"`, `"type":"taint_block","agent_id":"`+td+`calm"`, 1)
		if calm == string(bus) {
			t.Error("the estate has no event of calm to change")
		}
		if err := os.WriteFile(e.bus, []byte(calm), 0o600); err != nil {
			t.Error(err)
		}
		eventually(t, "the rise of calm is on the bus", func() bool { return len(journalOf(t, path)) == 5 })
	})
	if err != nil {
		t.Fatal(err)
	}
	got := journalOf(t, path)
	if !slices.ContainsFunc(got, func(l string) bool {
		return strings.HasPrefix(l, "agent_risk calm ") && strings.HasSuffix(l, " from baseline")
	}) || len(got) != 5 {
		t.Errorf("after the change the journal holds\n%s", strings.Join(got, "\n"))
	}
}

// With no setting serve writes nothing, whatever detect was given.
func TestServeWithoutTheSettingWritesNothing(t *testing.T) {
	e := writeEstate(t, nil)
	dir := filepath.Dir(e.bus)
	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDRYX_EVENTS", filepath.Join(dir, "idryx.ndjson"))
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	if _, err := served(t, e.args(nil), nil); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Errorf("%d file(s) in the directory of the bus, there were %d", len(after), len(before))
	}
}

// A journal that cannot be written is said once, and once more when it can be. The
// dashboard goes on.
func TestAJournalThatCannotBeWrittenDoesNotStopServe(t *testing.T) {
	e := writeEstate(t, nil)
	dir := filepath.Join(t.TempDir(), "bus")
	path := filepath.Join(dir, "idryx-risk.ndjson")
	t.Setenv(riskEventsEnv, path)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	stderr, err := served(t, e.args(nil, "--refresh", "10ms"), func(h http.Handler) {
		time.Sleep(100 * time.Millisecond) // several passes that fail alike
		if body := fetch(t, h, "/api/risk"); !strings.Contains(body, td+"calm") {
			t.Errorf("the route does not answer: %s", body)
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Error(err)
		}
		eventually(t, "the levels are on the bus", func() bool { return len(journalOf(t, path)) == 4 })
		time.Sleep(50 * time.Millisecond)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, once := range []string{"idryx: the risk levels are not on the bus: ", "idryx: the risk levels are on the bus again"} {
		if n := strings.Count(stderr, once); n != 1 {
			t.Errorf("%q is said %d times, want once:\n%s", once, n, stderr)
		}
	}
}

// A setting no later pass could mend ends the start, and so does a serve that reads
// its sources once: what became of an agent after that would never be written.
func TestServeRefusesARiskJournalItCannotKeep(t *testing.T) {
	e := writeEstate(t, nil)
	dir := t.TempDir()
	good := filepath.Join(dir, "idryx-risk.ndjson")
	for name, c := range map[string]struct {
		path, domain, want string
		flags              []string
	}{
		"the journal of detect": {filepath.Join(dir, "idryx.ndjson"), "acme.example", "is not named idryx-risk.ndjson", nil},
		"no trust domain":       {good, "", "IDRYX_TRUST_DOMAIN is not set", nil},
		"sources read once":     {good, "acme.example", "--refresh 0", []string{"--refresh", "0"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(riskEventsEnv, c.path)
			t.Setenv("IDRYX_TRUST_DOMAIN", c.domain)
			_, err := served(t, e.args(nil, c.flags...), nil)
			wantErrContains(t, err, riskEventsEnv)
			wantErrContains(t, err, c.want)
			if _, err := os.Stat(c.path); !os.IsNotExist(err) {
				t.Error("a journal was made though serve did not start")
			}
		})
	}
	// Refused before the database is asked for.
	t.Setenv(riskEventsEnv, good)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	_, err := served(t, []string{"--db", "postgres://idryx@127.0.0.1:1/idryx?connect_timeout=1"}, nil)
	wantErrContains(t, err, "with --db")
}

// The other way round: detect does not write into the journal of serve.
func TestDetectRefusesTheRiskJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idryx-risk.ndjson")
	t.Setenv("IDRYX_EVENTS", path)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	for _, args := range [][]string{{"detect", "../../testdata/events.json"}, {"detect", "--every", "10m", "../../testdata/events.json"}} {
		_, _, err := runCLI(t, args...)
		wantErrContains(t, err, "idryx-risk.ndjson is the journal of idryx serve")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("detect made the file")
	}
}

// While its sources cannot be read serve keeps the last good graph, and the levels
// it writes age with it: a baseline does not outlive its evidence.
func TestTheLevelsOfAGraphThatIsNotReadAgainFall(t *testing.T) {
	e := writeEstate(t, nil)
	path := filepath.Join(t.TempDir(), "idryx-risk.ndjson")
	t.Setenv(riskEventsEnv, path)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	var ahead atomic.Int64
	_, err := served(t, e.args(nil, "--refresh", "10ms"), func(h http.Handler) {
		if err := os.Rename(e.agents, e.agents+".gone"); err != nil {
			t.Error(err)
		}
		ahead.Store(int64(49 * time.Hour))
		eventually(t, "calm is no longer baseline", func() bool {
			return slices.Contains(journalOf(t, path), "agent_risk calm unknown from baseline")
		})
	}, func() time.Time { return riskNow.Add(time.Duration(ahead.Load())) })
	if err != nil {
		t.Fatal(err)
	}
}

// Two serve processes given one journal: the second answers its dashboard, says who
// writes, and writes nothing.
func TestASecondServeLeavesTheJournalToTheFirst(t *testing.T) {
	e := writeEstate(t, nil)
	path := filepath.Join(t.TempDir(), "idryx-risk.ndjson")
	first, err := events.NewRiskJournal(path, "idryx-first", "acme.example")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	if _, err := first.Write(risk.Report{Agents: []risk.Row{{Agent: td + "calm", Level: risk.High}}}, riskNow); err != nil {
		t.Fatal(err)
	}
	t.Setenv(riskEventsEnv, path)
	t.Setenv("IDRYX_TRUST_DOMAIN", "acme.example")
	stderr, err := served(t, e.args(nil), func(h http.Handler) { fetch(t, h, "/api/risk") })
	if err != nil {
		t.Fatal(err)
	}
	if got := journalOf(t, path); !slices.Equal(got, []string{"agent_risk calm high from <nil>"}) {
		t.Errorf("the journal holds %v, want the one record of the first", got)
	}
	if !strings.Contains(stderr, "another process writes it") || !strings.Contains(stderr, "takes over when that one ends") {
		t.Errorf("the second does not say who writes:\n%s", stderr)
	}
}
