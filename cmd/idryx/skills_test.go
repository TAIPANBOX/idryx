package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

// skillFiles writes each report into a directory of its own.
func skillFiles(t *testing.T, reports ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, r := range reports {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", i)), []byte(r), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// skillsLoad reads the reports as --load does, and gives what the run holds of them.
func skillsLoad(t *testing.T, dir string) (*graph.Store, risk.Load) {
	t.Helper()
	g, read := graph.New(nil), &coverage{at: riskNow}
	if err := populate(g, loadSpec{Source: "skills", Path: dir}, read); err != nil {
		t.Fatal(err)
	}
	if len(read.loads) != 1 {
		t.Fatalf("loads = %+v, want one", read.loads)
	}
	return g, read.loads[0]
}

func TestAReportNamingNoAgentIsCountedAndAttachedToNobody(t *testing.T) {
	bot := td + "bot"
	nobody := strings.Replace(skillsReport("x", "changed", ""), `"agent_id":"x"`, `"agent_id":null`, 1)
	var g *graph.Store
	var l risk.Load
	said := captureStderr(t, func() { g, l = skillsLoad(t, skillFiles(t, skillsReport(bot, "pinned", ""), nobody)) })
	if ids := g.Identities(); len(ids) != 1 || ids[0].ID != bot || len(ids[0].Skills) != 1 {
		t.Errorf("identities = %+v, want the one agent a report names", ids)
	}
	if l.Refused != 1 || !slices.Equal(l.Identities, []string{bot}) {
		t.Errorf("load = %+v, want one refused and one agent", l)
	}
	if !strings.Contains(said, "1 naming no agent and attached to nobody") {
		t.Errorf("stderr does not count it: %s", said)
	}
}

func TestAReportThatLeavesSomethingOpenIsSaidAndIsNotAReadPlane(t *testing.T) {
	bot := td + "bot"
	whole := skillsReport(bot, "pinned", "")
	for _, c := range []struct{ name, report, says string }{
		{"a newer schema", strings.Replace(whole, "skill-scan/v1", "skill-scan/v2\\u001b[2J", 1), "tokenfuse.skill-scan/v2"},
		{"not a report", `{}`, "1 refused"},
		{"a scan cut short", strings.Replace(strings.Replace(whole, `"not_searched":[]`, `"not_searched":[{"path":"a","reason":"link"}]`, 1), `],"complete":true`, `],"complete":false`, 1), "1 of a scan that did not look at everything"},
	} {
		var l risk.Load
		said := captureStderr(t, func() { _, l = skillsLoad(t, skillFiles(t, c.report)) })
		if l.Refused != 1 || !strings.Contains(said, c.says) || strings.Contains(said, "\x1b") {
			t.Errorf("%s: refused %d, stderr %q; want one, and %q", c.name, l.Refused, said, c.says)
		}
	}
	many := make([]string, 60)
	for i := range many {
		many[i] = "{}"
	}
	if said := captureStderr(t, func() { skillsLoad(t, skillFiles(t, many...)) }); strings.Count(said, "\n") > skillNotes+2 || !strings.Contains(said, "and 50 more") {
		t.Errorf("sixty refused reports fill the terminal: %s", said)
	}
}

func TestTwoLoadsOfSkillsAreRefusedAndAGlobIsNot(t *testing.T) {
	dir := skillFiles(t, skillsReport(td+"bot", "pinned", ""), skillsReport(td+"b", "pinned", ""))
	one := loadSpec{Source: "skills", Path: filepath.Join(dir, "*.json")}
	if _, err := buildGraph("", "", "", "", "", "", "", loadList{one, one}); err == nil || !strings.Contains(err.Error(), "one directory or glob") {
		t.Errorf("two loads: %v, want them refused", err)
	}
	g, err := buildGraph("", "", "", "", "", "", "", loadList{one})
	if err != nil || len(g.Identities()) != 2 {
		t.Errorf("a glob of two reports: %v, %v", g, err)
	}
}

// The operator who runs no scan says so with --planes, and every level is the one the
// five other planes give.
func TestAnOperatorWithNoScanDeclaresTheOtherPlanesAndKeepsTheLevels(t *testing.T) {
	e := writeEstate(t, nil)
	without := e
	without.skills = t.TempDir()
	five := []string{"--planes", "registry,permissions,spend_firewall,egress,mcp", "--format", "json"}
	want := levels(t, riskOut(t, e.args(nil, five...)))
	for i := range want {
		want[i] = strings.ReplaceAll(want[i], " not_observed:skills", "")
	}
	args := without.args(nil, five...)
	i := slices.Index(args, "skills:"+without.skills)
	args = slices.Delete(args, i-1, i+1)
	if got := levels(t, riskOut(t, args)); !slices.Equal(got, want) || !strings.HasPrefix(got[0], "calm baseline") {
		t.Errorf("levels:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	args = args[:len(args)-4]
	if got := levels(t, riskOut(t, append(args, "--format", "json"))); !strings.HasPrefix(got[0], "calm unknown") {
		t.Errorf("no report and nothing declared: %s, want unknown", got[0])
	}
}
