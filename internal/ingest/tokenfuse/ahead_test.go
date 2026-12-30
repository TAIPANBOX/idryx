package tokenfuse

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A line dated further ahead than an hour is ingested, and counted apart from the
// newest one of its source.
func TestALineFromAheadIsCountedAndIsNotTheNewest(t *testing.T) {
	at := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	was := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = was })

	var body string
	for _, ago := range []time.Duration{3 * time.Hour, time.Hour, 2 * time.Hour, -time.Hour - time.Second} {
		body += fmt.Sprintf(`{"schema":"taipanbox.dev/agent-event/v0.2","ts":%q,"source":"tokenfuse","type":"taint_block","agent_id":"agent://a/b","severity":"info"}`+"\n", at.Add(-ago).Format(time.RFC3339))
	}
	path := filepath.Join(t.TempDir(), "tokenfuse.ndjson")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, events, rep, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Files[0]
	if len(events) != 4 || f.Ahead != 1 || f.Refused != 0 || !f.Newest["tokenfuse"].Equal(at.Add(-time.Hour)) {
		t.Errorf("%d events, tally %+v; want 4, one ahead, and the newest an hour old", len(events), f)
	}
	if msg := StderrSummary(rep); !strings.Contains(msg, "1 line(s) dated more than 1h0m0s ahead") {
		t.Errorf("stderr says nothing of it: %q", msg)
	}
}
