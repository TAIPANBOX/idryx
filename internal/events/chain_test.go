package events

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"

	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

// witnessRestarts is the rule keyryx's witness applies to the lines of a stream
// (keyryx v0.2.4, internal/witness/witness.go, the loop of (*Witness).stream),
// and the numbers of the lines it takes for a restart: a line after the first
// with no prev_hash, or one whose prev_hash is not the chain hash of the line
// before. After a line that is not JSON there is no hash to compare with.
func witnessRestarts(t *testing.T, path string) []int {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	head, n := "", 0
	for line := range strings.Lines(string(body)) {
		content, whole := strings.CutSuffix(line, "\n")
		if !whole {
			break
		}
		n++
		var probe struct {
			PrevHash *string `json:"prev_hash"`
		}
		next := ""
		if json.Unmarshal([]byte(content), &probe) == nil {
			if (probe.PrevHash == nil && n > 1) || (probe.PrevHash != nil && head != "" && *probe.PrevHash != head) {
				out = append(out, n)
			}
			next, _ = event.ChainHashRaw([]byte(content))
		}
		head = next
	}
	return out
}

// wantChain holds the file to the witness's rule and to the one of the shared
// module: restarts are exactly at these lines, and nothing is a break.
func wantChain(t *testing.T, path string, restarts ...int) {
	t.Helper()
	if got := witnessRestarts(t, path); !slices.Equal(got, restarts) {
		t.Errorf("the witness takes lines %v for restarts, want %v", got, restarts)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := event.VerifyChain(f)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Ok() {
		t.Errorf("VerifyChain reports breaks: %+v", rep.Breaks)
	}
}

func rawAppend(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

// unchained is a record as 1.6.0 wrote it, with no prev_hash. size pads it.
func unchained(t *testing.T, agent string, size int) string {
	t.Helper()
	line, err := event.Marshal(event.Event{
		Schema: Schema, TS: riskT0.Format(time.RFC3339), Source: Source, Type: TypeAgentRisk,
		AgentID: agent, Severity: "info", RunID: "idryx-0",
		Data: map[string]any{"level": "baseline", "reasons": []string{}, "pad": strings.Repeat("x", size)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(line) + "\n"
}

var (
	biller = func(level risk.Level) risk.Row { return row(riskBiller, level, "least_privilege:high") }
	helper = func(level risk.Level) risk.Row { return row(riskHelper, level, "over_privileged_nhi:high") }
)

func TestTheRiskJournalIsChainedThroughRestarts(t *testing.T) {
	path := riskPath(t)
	first := process(t, path, "idryx-1")
	write(t, first, riskT0, biller(risk.High), helper(risk.High))
	write(t, first, riskT0.Add(time.Minute), biller(risk.Critical), helper(risk.High))
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	write(t, process(t, path, "idryx-2"), riskT0.Add(time.Hour), biller(risk.High), helper(risk.Elevated))
	wantLines(t, path, 5)
	wantChain(t, path)
}

// The first record after the upgrade chains from the last one of 1.6.0, so the
// witness has nothing to say from there on. The old lines stay what they were.
func TestAnUnchainedJournalIsChainedFromItsLastLine(t *testing.T) {
	path := riskPath(t)
	rawAppend(t, path, unchained(t, "agent://acme.example/old-a", 0)+unchained(t, "agent://acme.example/old-b", 0))
	write(t, process(t, path, "idryx-1"), riskT0, biller(risk.High), helper(risk.High))
	wantLines(t, path, 4)
	wantChain(t, path, 2)
}

func TestATornLastLineIsOneRestart(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "idryx-1")
	write(t, j, riskT0, biller(risk.High))
	rawAppend(t, path, `{"schema":"taipanbox.dev/agent-ev`)
	write(t, j, riskT0.Add(time.Minute), biller(risk.Critical), helper(risk.High))
	write(t, j, riskT0.Add(2*time.Minute), biller(risk.High), helper(risk.High))
	wantChain(t, path, 3)
}

func TestARotatedRiskJournalStartsAChainOfItsOwn(t *testing.T) {
	path := riskPath(t)
	j := process(t, path, "idryx-1")
	write(t, j, riskT0, biller(risk.High), helper(risk.High))
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	write(t, j, riskT0.Add(time.Minute), biller(risk.High), helper(risk.High))
	wantChain(t, path)
	wantChain(t, path+".1")
	if got := wantLines(t, path, 2); got[0].Agent == got[1].Agent {
		t.Errorf("both records are of %s", got[0].Agent)
	}
}

// A last line longer than any record of a level, and than one read of the tail,
// is still the line the next record chains from.
func TestTheChainHoldsAfterALongLine(t *testing.T) {
	path := riskPath(t)
	rawAppend(t, path, unchained(t, "agent://acme.example/old", 3*maxRiskLine)+"  \n")
	write(t, process(t, path, "idryx-1"), riskT0, biller(risk.High), helper(risk.High))
	got := witnessRestarts(t, path)
	// Line 2 is the blank one, which is no event and no link; the witness's rule
	// has no hash after it and raises nothing at line 3.
	if !slices.Equal(got, []int(nil)) {
		t.Errorf("the witness takes lines %v for restarts, want none", got)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	want, err := event.ChainHashRaw([]byte(all[0]))
	if err != nil {
		t.Fatal(err)
	}
	if e, err := event.Unmarshal([]byte(all[2])); err != nil || e.PrevHash != want {
		t.Errorf("prev_hash after the long line = %q (%v), want %q", e.PrevHash, err, want)
	}
}

func TestTheFindingsJournalIsChainedAcrossRuns(t *testing.T) {
	s, path := open(t)
	if err := s.Send([]model.Alert{
		alert("least_privilege", "agent:biller", model.SeverityHigh),
		alert("shadow_mcp", "agent:ops-helper", model.SeverityHigh),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := New(path, "idryx-2", "acme.example")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Send([]model.Alert{alert("least_privilege", "agent:biller", model.SeverityHigh)}); err != nil {
		t.Fatal(err)
	}
	wantChain(t, path)
}
