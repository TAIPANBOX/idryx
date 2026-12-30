package bom

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/ingest/skills"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// rendered is the BOM of these identities, as the document and as the table.
func rendered(t *testing.T, ids ...model.Identity) (cyclonedxDoc, string, string) {
	t.Helper()
	g := graph.New(nil)
	g.AddLoad(ids, graph.Lists{})
	b := Build(g)
	var doc cyclonedxDoc
	var out, human bytes.Buffer
	if err := JSON(&out, b, "v"); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	Human(&human, b)
	return doc, out.String(), human.String()
}

func property(c cyclonedxComponent, name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return "absent"
}

func TestBOMCarriesTheSkillDigestAndNeverItsBody(t *testing.T) {
	data, err := os.ReadFile("../../testdata/skills/report.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	ids, _, err := skills.Load(dir, time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	doc, text, human := rendered(t, ids...)
	agent := doc.Components[0]
	if got := property(agent, "idryx:skills"); got != "read" {
		t.Errorf("idryx:skills = %q, want read", got)
	}
	digests := map[string]string{}
	for _, s := range ids[0].Skills {
		digests[s.ID] = s.Digest
	}
	want := map[string][]string{"changed": {"changed", "medium", "0"}, "new": {"unpinned", "critical", "1"}, "pinned": {"pinned", "none", "0"}}
	if len(agent.Components) != len(want) {
		t.Fatalf("%d components, want the %d skills that are there", len(agent.Components), len(want))
	}
	for _, c := range agent.Components {
		w := want[c.Name]
		if w == nil || c.Type != "library" || c.BOMRef != agent.BOMRef+"#skill:"+c.Name || len(c.Hashes) != 1 || c.Hashes[0] != (cyclonedxHash{"SHA-256", digests[c.Name]}) {
			t.Errorf("%+v", c)
			continue
		}
		for name, value := range map[string]string{"idryx:kind": "skill", "idryx:skill:state": w[0], "idryx:skill:maxFinding": w[1], "idryx:skill:uncovered": w[2],
			"idryx:skill:complete": "true", "idryx:skill:scannedAt": "2026-12-30T00:00:00Z"} {
			if got := property(c, name); got != value {
				t.Errorf("%s: %s = %q, want %q", c.Name, name, got, value)
			}
		}
	}
	// Nothing else a report quotes of a skill: its paths, its tools, its findings.
	for _, word := range []string{"run.sh", "SKILL.md", "Bash(", "/etc/hosts", "logo.png", "skills/"} {
		if strings.Contains(text, word) || strings.Contains(human, word) {
			t.Errorf("the BOM holds %q of the report", word)
		}
	}
	if !strings.Contains(human, "1/3 pinned") || strings.Contains(human, "incomplete") {
		t.Errorf("the table does not say one of three is pinned:\n%s", human)
	}
}

func TestABOMWithNoWholeReportNeverReadsAsAllPinned(t *testing.T) {
	agent := func(id string, runComplete, complete bool) model.Identity {
		return model.Identity{ID: id, Type: model.IdentityAgent, Source: "skills", Skills: []model.Skill{{ID: "s", State: model.SkillPinned, Complete: complete, RunComplete: runComplete}}}
	}
	bare := model.Identity{ID: "agent://a.example/none", Type: model.IdentityAgent, Source: "agents"}
	doc, _, human := rendered(t, agent("agent://a.example/a", false, true), agent("agent://a.example/b", true, false), bare)
	for i, want := range []string{"incomplete", "incomplete", "no_report"} {
		if got := property(doc.Components[i], "idryx:skills"); got != want {
			t.Errorf("%s: idryx:skills = %q, want %q", doc.Components[i].Name, got, want)
		}
	}
	if got := property(doc.Components[1].Components[0], "idryx:skill:complete"); got != "false" {
		t.Errorf("a skill not read whole is complete = %q", got)
	}
	if strings.Count(human, "incomplete") != 2 || strings.Contains(human, "1/1 pinned\n") {
		t.Errorf("the table reads as all pinned:\n%s", human)
	}
}

func TestANameOfASkillStaysOneNameInTheBOM(t *testing.T) {
	evil := "a\x1b[2J\u009b\u202e\n#tool:x"
	twice := model.Skill{ID: "dup", State: model.SkillDuplicate}
	doc, text, human := rendered(t, model.Identity{ID: "agent://a.example/a", Type: model.IdentityAgent, Source: "skills",
		Permissions: []model.Permission{{Name: "x"}}, Skills: []model.Skill{{ID: evil, State: model.SkillUnpinned}, twice, twice, {ID: "dup#2", State: model.SkillPinned}}})
	for _, out := range []string{text, human} {
		if strings.ContainsFunc(out, func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') }) {
			t.Errorf("not all printable: %q", out)
		}
	}
	refs := map[string]bool{}
	for _, c := range doc.Components[0].Components {
		if refs[c.BOMRef] {
			t.Errorf("two components have the bom-ref %s", c.BOMRef)
		}
		refs[c.BOMRef] = true
	}
	if len(refs) != 5 {
		t.Errorf("%d components, want 5: %v", len(refs), refs)
	}
}
