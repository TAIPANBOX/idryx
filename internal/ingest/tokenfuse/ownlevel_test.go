package tokenfuse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
)

// A level idryx wrote is a summary of its own findings. Read back as something the
// agent did, it would keep an agent in the graph that every source has dropped, and
// give the next level a reason of its own making.
func TestALevelIdryxWroteIsNoObservation(t *testing.T) {
	line := func(source, kind string) string {
		return `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-30T09:00:00.000Z","source":"` + source + `","type":"` + kind +
			`","agent_id":"agent://acme.example/gone","run_id":"r","severity":"high","data":{"level":"high"}}` + "\n"
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"idryx-risk.ndjson": line("idryx", "agent_risk") + line("idryx", "agent_risk"),
		"tokenfuse.ndjson":  "",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ids, events, rep, err := LoadWith(filepath.Join(dir, "*.ndjson"), stream.Default())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 || len(events) != 0 {
		t.Errorf("%d identit(ies) and %d event(s) out of idryx's own levels, want none", len(ids), len(events))
	}
	if rep.OwnLevels != 2 || rep.ForeignSource != 0 || rep.Malformed != 0 {
		t.Errorf("own levels %d, refused %d, malformed %d, want 2, 0 and 0", rep.OwnLevels, rep.ForeignSource, rep.Malformed)
	}
	if got := StderrSummary(rep); !strings.Contains(got, "2 risk level(s) idryx wrote itself, not ingested") {
		t.Errorf("the summary does not say it: %q", got)
	}
	// Only its own: another producer's line of that type is that producer's word.
	if ids, _, rep := Parse([]byte(line("wardryx", "agent_risk"))); len(ids) != 1 || rep.OwnLevels != 0 {
		t.Errorf("a line of wardryx: %d identit(ies), own levels %d, want 1 and 0", len(ids), rep.OwnLevels)
	}
}
