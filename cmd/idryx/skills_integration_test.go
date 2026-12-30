//go:build integration

package main

import (
	"strings"
	"testing"
	"time"
)

// An old clean report does not take the finding of a newer one away: it is counted as
// refused, so the plane is not read, and the newer word stays until a newer one comes.
func TestAnOlderSkillsReportIsRefusedAndTheFindingStays(t *testing.T) {
	dsn := emptyDSN(t)
	bot := td + "bot"
	report := func(state string, age time.Duration) string {
		return strings.Replace(skillsReport(bot, state, ""), riskNow.Add(-time.Hour).Format(time.RFC3339), time.Now().Add(-age).UTC().Format(time.RFC3339), 1)
	}
	state := func() (drift bool, plane string) {
		g, err := buildGraph("", "", "", dsn, "", "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(strings.Join(answers(t, g), "\n"), "skill_drift"), string(riskOut(t, []string{"--db", dsn}))
	}
	loadOne(t, dsn, "skills", skillFiles(t, report("changed", time.Hour)))
	if drift, _ := state(); !drift {
		t.Fatal("no skill_drift to begin with")
	}
	said := captureStderr(t, func() { loadOne(t, dsn, "skills", skillFiles(t, report("pinned", 48*time.Hour))) })
	drift, out := state()
	if !drift || !strings.Contains(out, "skills          not_read") || !strings.Contains(out, "refused 1 record(s)") {
		t.Errorf("after an older report: drift %t, want it to stay and the plane not read:\n%s", drift, out)
	}
	if !strings.Contains(said, "older than the ones loaded before") {
		t.Errorf("stderr does not say so: %s", said)
	}
	loadOne(t, dsn, "skills", skillFiles(t, report("pinned", time.Minute)))
	if drift, out := state(); drift || !strings.Contains(out, "skills          read") {
		t.Errorf("after a newer report: drift %t:\n%s", drift, out)
	}
}
