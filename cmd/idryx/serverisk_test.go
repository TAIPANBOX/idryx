package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// served runs serve with args and gives do its handler in place of a listener.
// The clock of serve stands at riskNow, as riskOut's does.
func served(t *testing.T, args []string, do func(http.Handler)) (string, error) {
	t.Helper()
	oldHTTP, oldClock := serveHTTP, serveClock
	t.Cleanup(func() { serveHTTP, serveClock = oldHTTP, oldClock })
	serveClock = func() time.Time { return riskNow }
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
		{"--planes", "registry,skills", `--planes: unknown plane "skills"`},
		{"--quiet", " , ", `--quiet: " , " names no journal`},
	} {
		_, err := served(t, e.args(nil, c.flag, c.value), nil)
		wantErrContains(t, err, c.want)
	}
	t.Setenv(riskPlanesEnv, "skills")
	_, err := served(t, e.args(nil), nil)
	wantErrContains(t, err, riskPlanesEnv+`: unknown plane "skills"`)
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
