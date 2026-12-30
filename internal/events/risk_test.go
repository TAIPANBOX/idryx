package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"

	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

var riskT0 = time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)

const (
	riskBiller = "agent://acme.example/biller"
	riskHelper = "agent://acme.example/ops-helper"
)

func riskPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), RiskFile)
}

// process is one `idryx serve` over the journal at path.
func process(t *testing.T, path, run string) *RiskJournal {
	t.Helper()
	j, err := NewRiskJournal(path, run, "acme.example")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

// row is an agent at a level, with reasons written detector:severity.
func row(agent string, level risk.Level, reasons ...string) risk.Row {
	r := risk.Row{Agent: agent, Level: level}
	for _, s := range reasons {
		i := strings.LastIndex(s, ":")
		r.Reasons = append(r.Reasons, risk.Reason{Detector: s[:i], Severity: s[i+1:]})
	}
	return r
}

func write(t *testing.T, j *RiskJournal, now time.Time, rows ...risk.Row) RiskWritten {
	t.Helper()
	w, err := j.Write(risk.Report{Agents: rows}, now)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	return w
}

type riskLine struct {
	Agent, Severity, Run, TS string
	Level, Previous          string
	Reasons                  []string
	Refresh, AtLeast         bool
	first                    bool
}

// lines is what a consumer reads from the journal: every line has to parse.
func lines(t *testing.T, path string) []riskLine {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []riskLine
	for _, l := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
		if l == "" {
			continue
		}
		e, err := event.Unmarshal([]byte(l))
		if err != nil {
			continue // a torn line; the tests that make one count what is left
		}
		str := func(k string) string { s, _ := e.Data[k].(string); return s }
		r := riskLine{Agent: e.AgentID, Severity: e.Severity, Run: e.RunID, TS: e.TS, Level: str("level"), Previous: str("previous")}
		_, had := e.Data["previous"]
		r.first = !had
		r.Refresh, _ = e.Data["refresh"].(bool)
		r.AtLeast, _ = e.Data["at_least"].(bool)
		list, _ := e.Data["reasons"].([]any)
		for _, x := range list {
			r.Reasons = append(r.Reasons, x.(string))
		}
		out = append(out, r)
	}
	return out
}

func wantLines(t *testing.T, path string, want int) []riskLine {
	t.Helper()
	got := lines(t, path)
	if len(got) != want {
		body, _ := os.ReadFile(path)
		t.Fatalf("%d record(s), want %d:\n%s", len(got), want, body)
	}
	return got
}

// Invariant 29: a level is a change or a daily refresh, never one line a pass, and
// a restart is no change.
func TestTheSameLevelIsNotWrittenTwiceAndAChangeIs(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "run-1")
	now := riskT0
	pass := func(rows ...risk.Row) { now = now.Add(15 * time.Second); write(t, j, now, rows...) }

	pass(row(riskBiller, risk.Elevated, "a:medium", "b:medium"), row(riskHelper, risk.Baseline))
	for range 20 {
		pass(row(riskBiller, risk.Elevated, "a:medium", "b:medium"), row(riskHelper, risk.Baseline))
	}
	got := wantLines(t, path, 2)
	if !got[0].first || !got[1].first {
		t.Errorf("the first records of two agents name a previous level: %+v", got)
	}
	// The same set in another order is the same set.
	pass(row(riskBiller, risk.Elevated, "b:medium", "a:medium"), row(riskHelper, risk.Baseline))
	wantLines(t, path, 2)

	// Another process reads what this one wrote.
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = process(t, path, "run-2")
	pass(row(riskBiller, risk.Elevated, "a:medium", "b:medium"), row(riskHelper, risk.Baseline))
	wantLines(t, path, 2)

	pass(row(riskBiller, risk.High, "a:high", "b:medium"), row(riskHelper, risk.Baseline))
	if got = wantLines(t, path, 3); got[2].Agent != riskBiller || got[2].Level != "high" || got[2].Previous != "elevated" || got[2].Run != "run-2" || got[2].Refresh {
		t.Errorf("the rise: %+v", got[2])
	}
	// The level stands and what it stands on does not.
	pass(row(riskBiller, risk.High, "a:high"), row(riskHelper, risk.Baseline))
	if got = wantLines(t, path, 4); got[3].Previous != "high" || got[3].Refresh || !slices.Equal(got[3].Reasons, []string{"a:high"}) {
		t.Errorf("the change of reasons: %+v", got[3])
	}
}

func TestALevelOlderThanADayIsWrittenAgainAsRefresh(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "run-1")
	r := row(riskBiller, risk.High, "a:high")
	write(t, j, riskT0, r)
	write(t, j, riskT0.Add(24*time.Hour), r)
	wantLines(t, path, 1)
	write(t, j, riskT0.Add(24*time.Hour+time.Second), r)
	got := wantLines(t, path, 2)
	if !got[1].Refresh || got[1].Previous != "high" || got[1].Level != "high" {
		t.Errorf("the refresh: %+v", got[1])
	}
	write(t, j, riskT0.Add(47*time.Hour), r)
	wantLines(t, path, 2)
	// A change past the day is a change.
	write(t, j, riskT0.Add(72*time.Hour), row(riskBiller, risk.Critical, "a:critical"))
	if got = wantLines(t, path, 3); got[2].Refresh {
		t.Errorf("a change says it is a refresh: %+v", got[2])
	}
}

func TestAFallIsWrittenWithThePreviousLevel(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "run-1")
	severity := map[risk.Level]string{risk.Critical: "critical", risk.High: "high", risk.Elevated: "medium", risk.Unknown: "low", risk.Baseline: "info"}
	order := []risk.Level{risk.Critical, risk.High, risk.Elevated, risk.Unknown, risk.Baseline}
	for i, l := range order {
		write(t, j, riskT0.Add(time.Duration(i)*time.Minute), row(riskBiller, l))
	}
	for i, got := range wantLines(t, path, len(order)) {
		if got.Level != string(order[i]) || got.Severity != severity[order[i]] {
			t.Errorf("record %d: level %q severity %q, want %q %q", i, got.Level, got.Severity, order[i], severity[order[i]])
		}
		if i > 0 && got.Previous != string(order[i-1]) {
			t.Errorf("the fall to %s names %q before it, want %q", got.Level, got.Previous, order[i-1])
		}
	}
}

// The whole record, as agent-passport SPEC 6.2 gives it, out of a graph whose
// findings name a person.
func TestRiskDataCarriesNoSummaryAndNoPerson(t *testing.T) {
	const person = "j.doe@corp.example"
	path := riskPath(t)
	ids := []*model.Identity{
		{ID: "agent:ops-helper", Type: model.IdentityAgent, Owner: person, OnBehalfOf: model.ChainFrom("agents", "user://"+person)},
		{ID: person, Type: model.IdentityHuman},
	}
	r := risk.Assess(risk.Input{Identities: ids, At: riskT0, DeclaredOut: []risk.Plane{risk.MCP},
		Loads: []risk.Load{{Source: "agents", File: "/home/" + person + "/agents.json", Records: 1}},
		Alerts: []model.Alert{
			{Detector: "tainted_agent", IdentityID: "agent:ops-helper", Severity: model.SeverityHigh, Summary: "tainted by " + person},
			{Detector: "excessive_agency", IdentityID: "agent:ops-helper", Severity: model.SeverityHigh, Summary: person},
			{Detector: "new_device", IdentityID: "agent:ops-helper", Severity: model.SeverityLow, Summary: person},
			{Detector: "mfa_fatigue", IdentityID: person, Severity: model.SeverityCritical, Summary: person},
		}})
	if w, err := process(t, path, "idryx-1").Write(r, riskT0); err != nil || w != (RiskWritten{Changed: 1}) {
		t.Fatalf("Write: %+v, %v, want one change", w, err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	if err := json.Unmarshal([]byte(`{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-30T09:00:00.000Z",
		"source":"idryx","type":"agent_risk","severity":"critical","agent_id":"agent://acme.example/ops-helper","run_id":"idryx-1",
		"data":{"schema":"idryx.risk/v1","level":"critical",
		"reasons":["excessive_agency:high","tainted_agent:high","not_observed:registry","not_observed:permissions"],
		"compound":["tainted_agent","excessive_agency"],"at_least":true,"not_read":["spend_firewall","egress","skills"],
		"declared_out":["mcp"],"refresh":false}}`), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the record is\n%s\nwant\n%v", body, want)
	}
	if bytes.Contains(body, []byte("doe")) {
		t.Errorf("a person is in the record: %s", body)
	}
}

// An agent with no name the envelope takes is counted, and nothing is made up.
func TestAnAgentTheEnvelopeCannotNameIsCounted(t *testing.T) {
	path := riskPath(t)
	w := write(t, process(t, path, "run-1"), riskT0,
		row("arn:aws:iam::1:role/bot", risk.High, "a:high"), row("agent:///bot", risk.High), row("claimed:"+riskBiller, risk.High), row(riskBiller, risk.Unknown))
	if w != (RiskWritten{Changed: 1, NoSubject: 3}) {
		t.Errorf("%+v, want one written and three with no subject", w)
	}
	if got := wantLines(t, path, 1); got[0].Agent != riskBiller {
		t.Errorf("%+v", got)
	}
}

// Nothing is written about an agent that is gone: its last record ages, and past
// 48 hours it reads as unknown. If it comes back, its last level is still known.
func TestAnAgentThatIsGoneIsLeftToAge(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "run-1")
	write(t, j, riskT0, row(riskBiller, risk.High, "a:high"), row(riskHelper, risk.Baseline))
	write(t, j, riskT0.Add(time.Hour), row(riskHelper, risk.Baseline))
	write(t, j, riskT0.Add(2*time.Hour))
	wantLines(t, path, 2)
	write(t, j, riskT0.Add(3*time.Hour), row(riskBiller, risk.High, "a:high"))
	wantLines(t, path, 2)
	write(t, j, riskT0.Add(4*time.Hour))
	write(t, j, riskT0.Add(5*time.Hour), row(riskBiller, risk.Baseline))
	if got := wantLines(t, path, 3); got[2].Previous != "high" {
		t.Errorf("an agent that came back lost its level: %+v", got[2])
	}
}

func TestAClockThatJumpsWritesEachLevelOnce(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "run-1")
	r := row(riskBiller, risk.High, "a:high")
	write(t, j, riskT0, r)
	ahead := riskT0.Add(400 * 24 * time.Hour)
	for i := range 5 {
		write(t, j, ahead.Add(time.Duration(i)*time.Minute), r)
	}
	wantLines(t, path, 2)
	// Set right again: the newest record is dated ahead, and would hold its place
	// for 400 days.
	for i := range 5 {
		write(t, j, riskT0.Add(time.Duration(i+1)*time.Minute), r)
	}
	if got := wantLines(t, path, 3); !got[2].Refresh || got[2].TS != "2026-12-30T09:01:00.000Z" {
		t.Errorf("after the clock was set right: %+v", got[2])
	}
	// A small step back is not a jump.
	write(t, j, riskT0.Add(-30*time.Minute), r)
	wantLines(t, path, 3)
}

// A line that was cut ends where it was cut: the next record starts a line of its
// own, and a record that lacks only its newline is read.
func TestATornLastLineTakesNothingWithIt(t *testing.T) {
	for _, whole := range []bool{false, true} {
		t.Run(fmt.Sprintf("whole %v", whole), func(t *testing.T) {
			path := riskPath(t)
			j := process(t, path, "run-1")
			write(t, j, riskT0, row(riskHelper, risk.Baseline), row(riskBiller, risk.High, "a:high"))
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cut := body[:len(body)-1]
			want := 2
			if !whole {
				cut, want = body[:len(body)-40], 2 // the torn one is written again
			}
			if err := os.WriteFile(path, cut, 0o600); err != nil {
				t.Fatal(err)
			}
			j = process(t, path, "run-2")
			write(t, j, riskT0.Add(time.Minute), row(riskHelper, risk.Baseline), row(riskBiller, risk.High, "a:high"))
			got := wantLines(t, path, want)
			if torn := got[1].Run == "run-2"; torn == whole {
				t.Errorf("the last record is of %s: %+v", got[1].Run, got[1])
			}
			write(t, j, riskT0.Add(2*time.Minute), row(riskHelper, risk.High, "a:high"), row(riskBiller, risk.High, "a:high"))
			wantLines(t, path, want+1)
		})
	}
}

// A disk that fills in the middle of a line: what was not written is due, and is
// written when there is room, each once.
func TestARecordThatWasNotWrittenIsDue(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "run-1")
	old := appendTo
	t.Cleanup(func() { appendTo = old })
	n := 0
	appendTo = func(f *os.File, b []byte) (int, error) {
		if n++; n == 2 {
			k, _ := f.Write(b[:len(b)/2])
			return k, errors.New("no space left on device")
		}
		return f.Write(b)
	}
	rows := []risk.Row{row(riskBiller, risk.High, "a:high"), row(riskHelper, risk.High, "a:high"), row("agent://acme.example/z", risk.Unknown)}
	w, err := j.Write(risk.Report{Agents: rows}, riskT0)
	if err == nil || !strings.Contains(err.Error(), "no space left") || w.Changed != 1 {
		t.Fatalf("Write: %+v, %v, want one written and the error", w, err)
	}
	wantLines(t, path, 1)
	appendTo = old
	if w := write(t, j, riskT0.Add(time.Minute), rows...); w.Changed != 2 {
		t.Errorf("%+v once there is room, want the two that were due", w)
	}
	wantLines(t, path, 3)
}

func TestAJournalThatCannotBeOpenedIsAnErrorUntilItCan(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "events")
	path := filepath.Join(dir, RiskFile)
	j := process(t, path, "run-1")
	r := risk.Report{Agents: []risk.Row{row(riskBiller, risk.High, "a:high")}}
	if _, err := j.Write(r, riskT0); err == nil {
		t.Fatal("no error for a directory that is not there")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Write(r, riskT0); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a directory in its place: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(t, j, riskT0.Add(time.Hour), r.Agents...)
	wantLines(t, path, 1)
}

// Two processes over one journal: one writes, the other says so and takes over
// when the first ends, from where it ended.
func TestTwoProcessesNeverWriteOneJournal(t *testing.T) {
	path := riskPath(t)
	first, second := process(t, path, "run-1"), process(t, path, "run-2")
	write(t, first, riskT0, row(riskBiller, risk.High, "a:high"))
	for range 3 {
		if _, err := second.Write(risk.Report{Agents: []risk.Row{row(riskBiller, risk.Baseline)}}, riskT0.Add(time.Minute)); !errors.Is(err, ErrHeld) {
			t.Fatalf("the second process: %v, want ErrHeld", err)
		}
	}
	write(t, first, riskT0.Add(2*time.Minute), row(riskBiller, risk.Elevated, "a:medium"))
	wantLines(t, path, 2)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	write(t, second, riskT0.Add(3*time.Minute), row(riskBiller, risk.Elevated, "a:medium"))
	wantLines(t, path, 2)
	write(t, second, riskT0.Add(4*time.Minute), row(riskBiller, risk.Baseline))
	if got := wantLines(t, path, 3); got[2].Previous != "elevated" || got[2].Run != "run-2" {
		t.Errorf("the second process did not go on from the first: %+v", got[2])
	}
}

// The journal is what a reader has. One that was moved away, removed or emptied
// says nothing of anybody, so everybody is written again.
func TestAJournalThatWasRotatedIsWrittenAgain(t *testing.T) {
	r := row(riskBiller, risk.High, "a:high")
	for name, rotate := range map[string]func(string) error{
		"moved":    func(p string) error { return os.Rename(p, p+".1") },
		"removed":  os.Remove,
		"emptied":  func(p string) error { return os.Truncate(p, 0) },
		"replaced": func(p string) error { return errors.Join(os.Rename(p, p+".1"), os.WriteFile(p, nil, 0o600)) },
	} {
		t.Run(name, func(t *testing.T) {
			path := riskPath(t)
			j := process(t, path, "run-1")
			write(t, j, riskT0, r)
			write(t, j, riskT0.Add(time.Second), r) // it has read its own record by now
			if err := rotate(path); err != nil {
				t.Fatal(err)
			}
			for i := range 3 {
				write(t, j, riskT0.Add(time.Duration(i+1)*time.Minute), r)
			}
			if got := wantLines(t, path, 1); !got[0].first {
				t.Errorf("a previous level nobody can read: %+v", got[0])
			}
		})
	}
}

// The registered contract holds 16 reasons. The worst stand first, and what falls
// off the end is no change by itself.
func TestAtMostSixteenReasonsTheWorstFirst(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "run-1")
	r := row(riskBiller, risk.Critical, "worst:critical")
	for i := range 20 {
		r.Reasons = append(r.Reasons, risk.Reason{Detector: fmt.Sprintf("d%02d", i), Severity: "medium"})
	}
	r.NotObserved = []risk.Plane{risk.Egress}
	write(t, j, riskT0, r)
	got := wantLines(t, path, 1)
	if len(got[0].Reasons) != 16 || got[0].Reasons[0] != "worst:critical" {
		t.Errorf("%d reasons: %v", len(got[0].Reasons), got[0].Reasons)
	}
	r.NotObserved = nil
	write(t, j, riskT0.Add(time.Minute), r)
	wantLines(t, path, 1)
}

// The inventory's short id and the Passport's whole one are one subject on the
// bus. Two records of two levels would take turns, one each pass.
func TestTwoIdsOfOneSubjectAreOneRecord(t *testing.T) {
	for name, c := range map[string]struct {
		lower risk.Row
		want  []string
	}{
		"a finding of its own": {row(riskHelper, risk.Elevated, "b:medium"), []string{"a:high", "b:medium"}},
		// The contract: a level above unknown does not list a claim.
		"a claim of the name": {row(riskHelper, risk.Unknown, "claimed:shadow_ai:high"), []string{"a:high"}},
	} {
		t.Run(name, func(t *testing.T) {
			path := riskPath(t)
			j := process(t, path, "run-1")
			c.lower.NotRead = []risk.Plane{risk.Egress}
			for i := range 3 {
				write(t, j, riskT0.Add(time.Duration(i)*time.Minute), row("agent:ops-helper", risk.High, "a:high"), c.lower)
			}
			got := wantLines(t, path, 1)
			if g := got[0]; g.Agent != riskHelper || g.Level != "high" || !g.AtLeast || !slices.Equal(g.Reasons, c.want) {
				t.Errorf("%+v, want the worse level, a lower bound, with the reasons %v", g, c.want)
			}
		})
	}
}

// Lines that are not its own records are passed over, however long, and so is a
// level this release does not know: the agent is due.
func TestWhatIsNotItsOwnRecordIsPassedOver(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "run-1")
	r := row(riskBiller, risk.High, "a:high")
	write(t, j, riskT0, r)
	_ = j.Close()
	own, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := func(from, to string) string {
		if !bytes.Contains(own, []byte(from)) {
			t.Fatalf("the record has no %s", from)
		}
		return strings.Replace(strings.Replace(string(own), `"level":"high"`, `"level":"baseline"`, 1), from, to, 1)
	}
	for name, c := range map[string]struct {
		add  string
		want int
	}{
		"another source":                     {other(`"source":"idryx"`, `"source":"wardryx"`), 0},
		"another type":                       {other(`"type":"agent_risk"`, `"type":"identity_finding"`), 0},
		"no time":                            {other(`"ts":"2026-12-30T09:00:00.000Z"`, `"ts":"yesterday"`), 0},
		"not JSON":                           {"]\n\n", 0},
		"a line of 5 MB":                     {strings.Repeat("x", 5<<20) + "\n", 0},
		"a record at the end of a long line": {strings.Repeat("x", maxRiskLine) + other("{", "{"), 0},
		"a newer level":                      {strings.Replace(string(own), `"level":"high"`, `"level":"severe"`, 1), 1},
	} {
		t.Run(name, func(t *testing.T) {
			path := riskPath(t)
			if err := os.WriteFile(path, append(slices.Clone(own), c.add...), 0o600); err != nil {
				t.Fatal(err)
			}
			if w := write(t, process(t, path, "run-2"), riskT0.Add(time.Minute), r); w.Changed != c.want || w.Refreshed != 0 {
				t.Errorf("%+v, want %d change(s)", w, c.want)
			}
		})
	}
}

func TestTheRiskJournalHasOneNameAndNeedsADomain(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct{ path, domain, want string }{
		{filepath.Join(dir, "idryx.ndjson"), "acme.example", RiskFile},
		{filepath.Join(dir, "risk"), "acme.example", RiskFile},
		{filepath.Join(dir, RiskFile), "", "IDRYX_TRUST_DOMAIN"},
		{filepath.Join(dir, RiskFile), "Acme.Example", "lowercase"},
	} {
		if _, err := NewRiskJournal(c.path, "run-1", c.domain); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s with domain %q: %v, want an error naming %s", c.path, c.domain, err, c.want)
		}
	}
}

// A model that keeps every record in memory and never a file decides the same
// writes, through restarts, torn lines, clocks that jump and agents that come and
// go.
func TestTheJournalAgreesWithAReferenceModel(t *testing.T) {
	rnd := rand.New(rand.NewSource(29))
	path := riskPath(t)
	j := process(t, path, "run-0")
	agents := []string{riskBiller, riskHelper, "agent://acme.example/a", "agent://acme.example/b"}
	levels := []risk.Level{risk.Critical, risk.High, risk.Elevated, risk.Unknown, risk.Baseline}
	type last struct {
		level, set string
		at         time.Time
	}
	model := map[string]last{}
	now, written := riskT0, 0
	outcomes := map[string]int{}
	state := map[string]risk.Row{}
	for step := range 1500 {
		switch rnd.Intn(12) {
		case 0:
			now = now.Add(time.Duration(rnd.Intn(40)) * time.Hour)
		case 1:
			now = now.Add(-time.Duration(rnd.Intn(5)) * time.Hour)
		default:
			now = now.Add(15 * time.Second)
		}
		if rnd.Intn(15) == 0 {
			_ = j.Close()
			if rnd.Intn(2) == 0 {
				f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				if err == nil {
					_, _ = f.WriteString(`{"schema":"torn`)
					_ = f.Close()
				}
			}
			j = process(t, path, fmt.Sprintf("run-%d", step))
			outcomes["restart"]++
		}
		if rnd.Intn(3) == 0 {
			r := row(agents[rnd.Intn(len(agents))], levels[rnd.Intn(len(levels))])
			for _, d := range []string{"a", "b"} {
				if rnd.Intn(2) == 0 {
					r.Reasons = append(r.Reasons, risk.Reason{Detector: d, Severity: "high"})
				}
			}
			state[r.Agent] = r
		}
		var rows []risk.Row
		var want RiskWritten
		for _, a := range agents {
			r, known := state[a]
			if !known || rnd.Intn(8) == 0 {
				continue
			}
			rows = append(rows, r)
			set := ""
			for _, x := range r.Reasons {
				set += x.Detector
			}
			was, had := model[a]
			switch {
			case !had, was.level != string(r.Level), was.set != set:
				want.Changed++
				outcomes["change"]++
			case now.Sub(was.at) > 24*time.Hour:
				want.Refreshed++
				outcomes["refresh"]++
			case was.at.Sub(now) > time.Hour:
				want.Refreshed++
				outcomes["ahead"]++
			default:
				outcomes["nothing"]++
				continue
			}
			model[a] = last{string(r.Level), set, now}
		}
		if got := write(t, j, now, rows...); got != want {
			t.Fatalf("step %d: %+v, the model says %+v", step, got, want)
		}
		written += want.Changed + want.Refreshed
	}
	wantLines(t, path, written)
	for _, o := range []string{"restart", "change", "refresh", "ahead", "nothing"} {
		if outcomes[o] < 40 {
			t.Errorf("%s came %d times, so the model says little about it", o, outcomes[o])
		}
	}
}
