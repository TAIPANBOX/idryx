package tokenfuse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAStreamTooLongToReadIsNotCalledVerified: a line past the verifier's
// buffer means the chain was not checked through, and saying "intact" or
// "absent" there would be a claim nothing supports.
func TestAStreamTooLongToReadIsNotCalledVerified(t *testing.T) {
	long := `{"x":"` + strings.Repeat("a", 5<<20) + `"}` + "\n"
	c := verifyChain([]byte(long), "bus.ndjson")
	if c.Verified || c.Intact() {
		t.Errorf("chain over an unreadable stream = %+v, want not verified", c)
	}
}

// TestAFileCutShortIsNamed: a line past the reader's buffer ends the scan of
// that file, and everything after it is not ingested. The report said nothing,
// so a load that lost half a journal read like one that did not.
func TestAFileCutShortIsNamed(t *testing.T) {
	good := `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-10T14:08:37Z","source":"wardryx","type":"dlp_block","agent_id":"agent://x/bot"}` + "\n"
	long := strings.Repeat("a", 5<<20) + "\n"
	dir := t.TempDir()
	for name, body := range map[string]string{"scopyx": long, "tokenfuse": "", "wardryx": good + long + good} {
		if err := os.WriteFile(filepath.Join(dir, name+".ndjson"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, events, rep, err := Load(filepath.Join(dir, "*.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Errorf("%d events, want the 1 before the cut", len(events))
	}
	got := StderrSummary(rep)
	if !strings.Contains(got, `2 file(s) NOT read to the end`) || !strings.Contains(got, `"scopyx.ndjson", "wardryx.ndjson"`) || strings.Contains(got, "tokenfuse.ndjson") {
		t.Errorf("summary = %q, want it to name scopyx.ndjson and wardryx.ndjson as cut short, and not tokenfuse.ndjson", got)
	}
}

func TestLoadRefusesAMalformedGlob(t *testing.T) {
	_, _, _, err := Load("bus/[.ndjson")
	if err == nil || !strings.Contains(err.Error(), "bad glob") {
		t.Errorf("Load(malformed glob) error = %v, want a bad-glob error", err)
	}
}
