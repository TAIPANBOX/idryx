package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// chainLine is one event of source about agent, on behalf of PRINCIPAL.
func chainLine(source, agent string) string {
	return `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-29T09:00:00Z","source":"` + source + `","type":"policy_deny","agent_id":"` + agent + `","on_behalf_of":["PRINCIPAL"]}` + "\n"
}

// chainFiles writes an inventory where agent://x/lead holds an admin tool, and
// bus files, one line per "source>principal", all about agent://x/bot.
func chainFiles(t *testing.T, files map[string][]string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("agents.json", `{"agents":[{"id":"agent://x/bot","owner":"p"},{"id":"agent://x/lead","owner":"p","tools":["shell_exec"]}]}`)
	for name, says := range files {
		var b strings.Builder
		for _, s := range says {
			source, principal, _ := strings.Cut(s, ">")
			fmt.Fprintf(&b, `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-29T09:00:00Z","source":%q,"type":"policy_deny","agent_id":"agent://x/bot","on_behalf_of":[%q]}`+"\n", source, principal)
		}
		write(name+".ndjson", b.String())
	}
	return dir
}

// agencyOver runs excessive_agency over the files as one "--load" each, or as
// one glob with names of "*", and returns what it says of agent://x/bot.
func agencyOver(t *testing.T, dir string, names ...string) string {
	t.Helper()
	loads := loadList{}
	if err := loads.Set("agents:" + filepath.Join(dir, "agents.json")); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := loads.Set("tokenfuse:" + filepath.Join(dir, n+".ndjson")); err != nil {
			t.Fatal(err)
		}
	}
	g, err := buildGraph("", "", "", "", "", "", "", loads)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range runDetectors(g) {
		if a.Detector == "excessive_agency" && a.IdentityID == "agent://x/bot" {
			return a.Summary
		}
	}
	return ""
}

// TestAnotherFileOfTheSameSourceHidesNothing: tokenfuse writes several files and
// they all carry one source, so keeping one chain per source let a line in
// tokenfuse-mcp.ndjson silence what tokenfuse.ndjson said.
func TestAnotherFileOfTheSameSourceHidesNothing(t *testing.T) {
	lead, other := []string{"tokenfuse>agent://x/lead"}, []string{"tokenfuse>user://nobody"}
	for name, files := range map[string]map[string][]string{
		"the admin in the second file by name": {"tokenfuse": lead, "tokenfuse-mcp": other},
		"the admin in the first file by name":  {"tokenfuse": other, "tokenfuse-mcp": lead},
		"two lines, the admin last":            {"tokenfuse": append(other[:1:1], lead...)},
		"two lines, the admin first":           {"tokenfuse": append(lead[:1:1], other...)},
	} {
		dir := chainFiles(t, files)
		orders := [][]string{{"*"}}
		if len(files) == 2 {
			orders = append(orders, []string{"tokenfuse", "tokenfuse-mcp"}, []string{"tokenfuse-mcp", "tokenfuse"})
		}
		for _, order := range orders {
			if got := agencyOver(t, dir, order...); !strings.HasPrefix(got, "agent reaches admin via agent://x/lead (delegation depth 1), named by tokenfuse") {
				t.Errorf("%s, loaded as %v: %q", name, order, got)
			}
		}
	}
	dir := chainFiles(t, map[string][]string{"keyryx": {"keyryx>agent://x/lead"}, "keyryx-custody": {"keyryx>user://nobody"}})
	if got := agencyOver(t, dir, "*"); !strings.Contains(got, "via agent://x/lead") {
		t.Errorf("keyryx and its custody stream: %q", got)
	}
}

// TestAFileNamedLikeAnInventoryDoesNotPassForIt.
func TestAFileNamedLikeAnInventoryDoesNotPassForIt(t *testing.T) {
	dir := chainFiles(t, map[string][]string{"agents ": {"agents >agent://x/lead"}, "\u0430gents": {"\u0430gents>agent://x/lead"}})
	want := `agent reaches admin via agent://x/lead (delegation depth 1), named by "agents " (undeclared stream), "\u0430gents" (undeclared stream)`
	if got := agencyOver(t, dir, "*"); got != want {
		t.Errorf(" got %s\nwant %s", got, want)
	}
}

// users is n lines, each for another user of agent://x/bot.
func users(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("tokenfuse>user://c%05d", i)
	}
	return out
}

// TestAnAdminIsNamedHoweverManyChainsAFileHas: past the bound the finding used to
// read word for word like that of an agent with 65 harmless users, so it told
// nobody which principal to look at.
func TestAnAdminIsNamedHoweverManyChainsAFileHas(t *testing.T) {
	lead := "tokenfuse>agent://x/lead"
	for name, says := range map[string][]string{
		"last":  append(users(65), lead),
		"first": append([]string{lead}, users(65)...),
	} {
		if got := agencyOver(t, chainFiles(t, map[string][]string{"tokenfuse": says}), "tokenfuse"); !strings.HasPrefix(got, "agent reaches admin via agent://x/lead (delegation depth 1") {
			t.Errorf("66 chains, the admin %s: %q", name, got)
		}
	}
	if got := agencyOver(t, chainFiles(t, map[string][]string{"tokenfuse": users(10000)}), "tokenfuse"); got != "" {
		t.Errorf("10,000 users and no admin: %q, want no finding", got)
	}
}

// TestTheNameOfAFileIsItsWholeName: a load takes the place of what the same file
// said before, and tokenfuse.log is not tokenfuse.ndjson.
func TestTheNameOfAFileIsItsWholeName(t *testing.T) {
	dir := chainFiles(t, map[string][]string{"tokenfuse": {"tokenfuse>agent://x/lead"}})
	line := `{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-12-29T09:00:00Z","source":"tokenfuse","type":"policy_deny","agent_id":"agent://x/bot","on_behalf_of":["user://nobody"]}` + "\n"
	for _, other := range []string{"tokenfuse.log", "tokenfuse"} {
		if err := os.WriteFile(filepath.Join(dir, other), []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		loads := loadList{}
		for _, l := range []string{"agents:agents.json", "tokenfuse:tokenfuse.ndjson", "tokenfuse:" + other} {
			source, file, _ := strings.Cut(l, ":")
			if err := loads.Set(source + ":" + filepath.Join(dir, file)); err != nil {
				t.Fatal(err)
			}
		}
		g, err := buildGraph("", "", "", "", "", "", "", loads)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range runDetectors(g) {
			found = found || a.Detector == "excessive_agency" && strings.Contains(a.Summary, "via agent://x/lead")
		}
		if !found {
			t.Errorf("%s took away the admin that tokenfuse.ndjson names", other)
		}
	}
}

// TestALongChainHidesNeitherTheAgentNorWhatItDid, over the files: the agent spends
// past its budget, and one entry too many in its chain used to drop the line.
func TestALongChainHidesNeitherTheAgentNorWhatItDid(t *testing.T) {
	dir := chainFiles(t, nil)
	long := `"agent://x/lead"` + strings.Repeat(`,"user://ann"`, 32)
	line := fmt.Sprintf(`{"schema":"taipanbox.dev/agent-event/v0.2","ts":%q,"source":"tokenfuse","type":"budget_exhausted","agent_id":"agent://x/bot","on_behalf_of":[%s]}`+"\n",
		time.Now().UTC().Format(time.RFC3339), long)
	if err := os.WriteFile(filepath.Join(dir, "tokenfuse.ndjson"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := agencyOver(t, dir, "tokenfuse"); !strings.HasPrefix(got, "agent reaches admin via agent://x/lead (delegation depth 1") || !strings.Contains(got, "tokenfuse") {
		t.Errorf("excessive_agency: %q, want the admin in the chain of 33 by name", got)
	}
	loads := loadList{}
	for _, l := range []string{"agents:" + filepath.Join(dir, "agents.json"), "tokenfuse:" + filepath.Join(dir, "tokenfuse.ndjson")} {
		if err := loads.Set(l); err != nil {
			t.Fatal(err)
		}
	}
	g, err := buildGraph("", "", "", "", "", "", "", loads)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range runDetectors(g) {
		if a.Detector == "runaway_agent" && a.IdentityID == "agent://x/bot" && strings.Contains(a.Summary, "budget_exhausted=1") && strings.Contains(a.Summary, "blast radius 1 permission(s)") && strings.Contains(a.Summary, "AT LEAST") {
			return
		}
	}
	t.Error("runaway_agent does not report the incident with what the admin holds and the depth as a lower bound")
}
