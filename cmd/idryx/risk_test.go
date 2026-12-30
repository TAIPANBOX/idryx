package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/ingest/tokenfuse"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

var riskNow = time.Now().UTC().Truncate(time.Second)

const td = "agent://acme.example/"

// riskEstate writes a small estate: every plane, and agents that differ in one
// thing each.
//
//	calm    seen by every plane, nothing against it
//	tainted a blocked taint action and an admin principal
//	silent  in the inventory, in no journal and no egress log
//	stray   only on the bus, in no inventory
type estate struct {
	agents, bus, egress, iam, mcp, passports, skills string
}

func writeEstate(t *testing.T, shuffle *rand.Rand) estate {
	t.Helper()
	dir := t.TempDir()
	mix := func(rows []string) []string {
		out := slices.Clone(rows)
		if shuffle != nil {
			shuffle.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		}
		return out
	}
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ago := func(d time.Duration) string { return riskNow.Add(-d).Format(time.RFC3339) }
	line := func(agent, kind string, at time.Duration) string {
		return fmt.Sprintf(`{"schema":"taipanbox.dev/agent-event/v0.2","ts":%q,"source":"tokenfuse","type":%q,"agent_id":%q,"run_id":"r","severity":"info","data":{}}`, ago(at), kind, td+agent)
	}
	var agents, flows, passports []string
	for _, a := range []string{"calm", "tainted", "silent"} {
		boss := ""
		if a == "tainted" {
			boss = `,"onBehalfOf":"arn:aws:iam::1:user/boss"`
		}
		agents = append(agents, fmt.Sprintf(`{"id":%q,"owner":"team","runtime":"k8s","tools":["read"],"usedTools":["read"]%s}`, td+a, boss))
		if a != "silent" {
			flows = append(flows, fmt.Sprintf(`{"time":%q,"identity":%q,"destination":"files.internal:443"}`, ago(time.Hour), td+a))
		}
		passports = append(passports, a)
	}
	bus := []string{
		line("calm", "tool_call", 2*time.Hour),
		line("tainted", "taint_block", 3*time.Hour),
		line("stray", "tool_call", time.Hour),
	}
	pdir := filepath.Join(dir, "passports")
	if err := os.Mkdir(pdir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, a := range passports {
		write("passports/"+a+".json", fmt.Sprintf(`{"schema":"taipanbox.dev/agent-passport/v0.1","id":%q,"owner":"team","runtime":"k8s","attestation":{"method":"oidc"}}`, td+a))
	}
	sdir := filepath.Join(dir, "skills")
	if err := os.Mkdir(sdir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, a := range passports {
		write("skills/"+a+".json", skillsReport(td+a, "pinned", ""))
	}
	return estate{
		agents:    write("agents.json", `{"agents":[`+strings.Join(mix(agents), ",")+`]}`),
		bus:       write("tokenfuse.ndjson", strings.Join(mix(bus), "\n")+"\n"),
		egress:    write("egress.json", `{"flows":[`+strings.Join(mix(flows), ",")+`]}`),
		iam:       write("iam.json", `{"UserDetailList":[{"UserName":"boss","Arn":"arn:aws:iam::1:user/boss","AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}]}`),
		mcp:       write("mcp.json", `{"registry":["files"],"servers":[{"name":"files","url":"https://files.internal","tools":["read"]}]}`),
		passports: pdir,
		skills:    sdir,
	}
}

// skillsReport is a finished scan of one agent, an hour old, whose one skill has this
// state. more is put before its last member.
func skillsReport(agent, state, more string) string {
	return fmt.Sprintf(`{"schema":"tokenfuse.skill-scan/v1","tool_version":"1","scanned_at":%q,"agent_id":%q,"fail_on":"high","require_pinned":true,"skills":[
		{"id":"deploy","path":"skills/deploy","digest":%q,"state":%q,"changed_paths":[],"uncovered":[],"findings":[],"acknowledged":[],"findings_omitted":0,
		 "max_finding":null,"not_scanned":[],"declared_tools":[],"error":null,"complete":true}],"not_searched":[],"complete":true%s,"exit_code":0,"error":null}`,
		riskNow.Add(-time.Hour).Format(time.RFC3339), agent, strings.Repeat("ab", 32), state, more)
}

func (e estate) args(shuffle *rand.Rand, extra ...string) []string {
	specs := []string{"agents:" + e.agents, "aws_iam:" + e.iam, "tokenfuse:" + e.bus, "egress:" + e.egress, "mcp:" + e.mcp, "skills:" + e.skills}
	if shuffle != nil {
		shuffle.Shuffle(len(specs), func(i, j int) { specs[i], specs[j] = specs[j], specs[i] })
	}
	args := []string{"--passports", e.passports}
	for _, s := range specs {
		args = append(args, "--load", s)
	}
	return append(args, extra...)
}

func riskOut(t *testing.T, args []string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := writeRisk(&b, args, func() time.Time { return riskNow }); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// levels is one line an agent: its name, level and what explains it.
func levels(t *testing.T, out []byte) []string {
	t.Helper()
	var r risk.Report
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var rows []string
	for _, a := range r.Agents {
		var why []string
		for _, x := range a.Reasons {
			why = append(why, x.Detector+":"+x.Severity)
		}
		for _, p := range a.NotRead {
			why = append(why, "not_read:"+string(p))
		}
		for _, p := range a.NotObserved {
			why = append(why, "not_observed:"+string(p))
		}
		rows = append(rows, strings.TrimPrefix(a.Agent, td)+" "+string(a.Level)+" "+strings.Join(why, " "))
	}
	sort.Strings(rows)
	return rows
}

func TestRiskGivesEachAgentItsLevelFromTheFiles(t *testing.T) {
	e := writeEstate(t, nil)
	got := levels(t, riskOut(t, e.args(nil, "--format", "json")))
	want := []string{
		"calm baseline ",
		"silent unknown not_observed:spend_firewall not_observed:egress",
		// On the bus alone: its BOM is incomplete, and no inventory saw it.
		"stray elevated bom_incomplete:medium not_observed:registry not_observed:permissions not_observed:egress not_observed:skills",
		"tainted critical excessive_agency:high tainted_agent:high",
	}
	if !slices.Equal(got, want) {
		t.Errorf("levels:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSameGraphSameOutputByteForByte(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	e := writeEstate(t, nil)
	first := riskOut(t, e.args(nil, "--format", "json"))
	human := riskOut(t, e.args(nil))
	for n := range 200 {
		for _, f := range []string{e.agents, e.egress, e.bus} {
			reorder(t, r, f)
		}
		if got := riskOut(t, e.args(r, "--format", "json")); !bytes.Equal(got, first) {
			t.Fatalf("permutation %d:\n%s\nfirst:\n%s", n, got, first)
		}
		if got := riskOut(t, e.args(r)); !bytes.Equal(got, human) {
			t.Fatalf("permutation %d:\n%s\nfirst:\n%s", n, got, human)
		}
	}
}

// reorder puts the records of a file in another order.
func reorder(t *testing.T, r *rand.Rand, path string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var head, tail, sep string
	s := strings.TrimSuffix(string(body), "\n")
	switch {
	case strings.HasPrefix(s, `{"agents":[`):
		head, tail, sep = `{"agents":[`, "]}", "},{"
	case strings.HasPrefix(s, `{"flows":[`):
		head, tail, sep = `{"flows":[`, "]}", "},{"
	default:
		sep = "\n"
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, head), tail)
	if sep == "},{" {
		s = strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}")
	}
	parts := strings.Split(s, sep)
	r.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	s = strings.Join(parts, sep)
	if sep == "},{" {
		s = "{" + s + "}"
	}
	if err := os.WriteFile(path, []byte(head+s+tail+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A file that gives less than it should takes baseline away from the calm agent.
func TestAFileThatReadsShortLeavesNoBaseline(t *testing.T) {
	calm := func(out []byte) string {
		for _, row := range levels(t, out) {
			if strings.HasPrefix(row, "calm ") {
				return row
			}
		}
		return ""
	}
	for name, c := range map[string]struct {
		change func(estate) []string
		want   string
	}{
		"an inventory of nothing": {func(e estate) []string {
			os.WriteFile(e.agents, []byte(`{"agents":[]}`), 0o600)
			return nil
		}, "calm unknown not_read:registry not_read:permissions"},
		"a document of another kind": {func(e estate) []string {
			os.WriteFile(e.mcp, []byte(`{"error":"forbidden"}`), 0o600)
			return nil
		}, "calm unknown not_read:mcp"},
		"an empty journal": {func(e estate) []string {
			os.WriteFile(e.bus, nil, 0o600)
			return nil
		}, "calm unknown not_read:spend_firewall"},
		"a torn line in the journal": {func(e estate) []string {
			f, _ := os.OpenFile(e.bus, os.O_APPEND|os.O_WRONLY, 0o600)
			f.WriteString(`{"schema":` + "\n")
			f.Close()
			return nil
		}, "calm unknown not_read:spend_firewall"},
		"a line too long to read": {func(e estate) []string {
			f, _ := os.OpenFile(e.bus, os.O_APPEND|os.O_WRONLY, 0o600)
			f.WriteString(strings.Repeat("x", 5<<20) + "\n")
			f.Close()
			return nil
		}, "calm unknown not_read:spend_firewall"},
		"a flow with no time": {func(e estate) []string {
			body, _ := os.ReadFile(e.egress)
			os.WriteFile(e.egress, bytes.Replace(body, []byte(`{"flows":[`), []byte(`{"flows":[{"identity":"x","time":"no"},`), 1), 0o600)
			return nil
		}, "calm unknown not_read:egress"},
		"a second inventory of nothing": {func(e estate) []string {
			p := filepath.Join(filepath.Dir(e.agents), "azure.json")
			os.WriteFile(p, []byte(`{}`), 0o600)
			return []string{"--load", "gcp_iam:" + p}
		}, "calm unknown not_read:permissions"},
		"a second journal that is quiet": {func(e estate) []string {
			p := filepath.Join(filepath.Dir(e.agents), "tokenfuse-mcp.ndjson")
			os.WriteFile(p, nil, 0o600)
			return []string{"--load", "tokenfuse:" + p}
		}, "calm unknown not_read:spend_firewall"},
		"the main journal cut to nothing beside another": {func(e estate) []string {
			p := filepath.Join(filepath.Dir(e.bus), "tokenfuse-openai.ndjson")
			body, _ := os.ReadFile(e.bus)
			os.WriteFile(p, body, 0o600)
			os.WriteFile(e.bus, nil, 0o600)
			return []string{"--load", "tokenfuse:" + p}
		}, "calm unknown not_read:spend_firewall"},
		"a second journal declared quiet": {func(e estate) []string {
			p := filepath.Join(filepath.Dir(e.agents), "tokenfuse-mcp.ndjson")
			os.WriteFile(p, nil, 0o600)
			return []string{"--load", "tokenfuse:" + p, "--quiet", "tokenfuse-mcp.ndjson"}
		}, "calm baseline "},
		"a second agent inventory of nothing": {func(e estate) []string {
			p := filepath.Join(filepath.Dir(e.agents), "empty.json")
			os.WriteFile(p, []byte(`{"agents":[]}`), 0o600)
			return []string{"--load", "agents:" + p}
		}, "calm unknown not_read:registry not_read:permissions"},
		"an agent record with no id": {func(e estate) []string {
			body, _ := os.ReadFile(e.agents)
			os.WriteFile(e.agents, bytes.Replace(body, []byte(`{"agents":[`), []byte(`{"agents":[{"owner":"x"},`), 1), 0o600)
			return nil
		}, "calm unknown not_read:registry not_read:permissions"},
		"a Passport that does not parse": {func(e estate) []string {
			os.WriteFile(filepath.Join(e.passports, "broken.json"), []byte(`{broken`), 0o600)
			return nil
		}, "calm unknown not_read:registry"},
		"a policy that does not decode": {func(e estate) []string {
			os.WriteFile(e.iam, []byte(brokenPolicy), 0o600)
			return nil
		}, "calm unknown not_read:permissions"},
		"a policy that does not decode, with CloudTrail": {func(e estate) []string {
			os.WriteFile(e.iam, []byte(brokenPolicy), 0o600)
			p := filepath.Join(filepath.Dir(e.iam), "cloudtrail.json")
			os.WriteFile(p, []byte(`{"Records":[]}`), 0o600)
			return []string{"--cloudtrail", p}
		}, "calm unknown not_read:permissions"},
		"an inventory of nothing, with a Cloud Audit Log": {func(e estate) []string {
			p, log := filepath.Join(filepath.Dir(e.iam), "gcp.json"), filepath.Join(filepath.Dir(e.iam), "audit.json")
			os.WriteFile(p, []byte(`{}`), 0o600)
			os.WriteFile(log, []byte(`[]`), 0o600)
			return []string{"--load", "gcp_iam:" + p, "--gcp-audit", log}
		}, "calm unknown not_read:permissions"},
		"a flow from ahead": {func(e estate) []string {
			body, _ := os.ReadFile(e.egress)
			flow := fmt.Sprintf(`{"flows":[{"identity":"x","destination":"h","time":%q},`, riskNow.Add(2*time.Hour).Format(time.RFC3339))
			os.WriteFile(e.egress, bytes.Replace(body, []byte(`{"flows":[`), []byte(flow), 1), 0o600)
			return nil
		}, "calm unknown not_read:egress"},
		"a journal that stopped three days ago": {func(e estate) []string {
			redate(e.bus, 72*time.Hour)
			return nil
		}, "calm unknown not_read:spend_firewall"},
		"scopyx's journal and no flow log": {func(e estate) []string {
			os.WriteFile(e.egress, nil, 0o600)
			p := filepath.Join(filepath.Dir(e.bus), "scopyx.ndjson")
			body, _ := os.ReadFile(e.bus)
			os.WriteFile(p, []byte(strings.NewReplacer(`"tokenfuse"`, `"scopyx"`, "tool_call", "web_fetch").Replace(string(body))), 0o600)
			return []string{"--source", "scopyx", "--load", "scopyx:" + p}
		}, "calm unknown not_read:egress"},
	} {
		e := writeEstate(t, nil)
		extra := c.change(e)
		args := e.args(nil, append(extra, "--format", "json")...)
		if name == "scopyx's journal and no flow log" {
			i := slices.Index(args, "egress:"+e.egress)
			args = slices.Delete(args, i-1, i+1)
		}
		if got := calm(riskOut(t, args)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

const brokenPolicy = `{"UserDetailList":[{"UserName":"boss","Arn":"arn:aws:iam::1:user/boss","UserPolicyList":[{"PolicyName":"p","PolicyDocument":"{broken"}]}]}`

// redate puts every line of a journal at one age.
func redate(path string, ago time.Duration) {
	body, _ := os.ReadFile(path)
	at := riskNow.Add(-ago).Format(time.RFC3339)
	os.WriteFile(path, regexp.MustCompile(`"ts":"[^"]*"`).ReplaceAll(body, []byte(`"ts":"`+at+`"`)), 0o600)
}

// A record dated far ahead raises nothing for as long as it is ahead, and is a
// refused one of its journal.
func TestARecordFromAheadRaisesNothing(t *testing.T) {
	e := writeEstate(t, nil)
	redate(e.bus, -365*24*time.Hour)
	for _, row := range levels(t, riskOut(t, e.args(nil, "--format", "json"))) {
		if strings.HasPrefix(row, "tainted ") && row != "tainted high excessive_agency:high not_read:spend_firewall" {
			t.Errorf("%q: a taint_block a year ahead counts", row)
		}
	}
	if out := string(riskOut(t, e.args(nil))); !strings.Contains(out, "tokenfuse.ndjson (tokenfuse) refused 3 record(s)") {
		t.Errorf("the records from ahead are not counted as refused:\n%s", out)
	}
}

// Somebody else's traffic under calm's name, as the sensor records it: calm is not
// baseline, and a claim of nobody's name is named with no level.
func TestAClaimInTheFlowLogTakesBaselineAwayAndIsNamed(t *testing.T) {
	e := writeEstate(t, nil)
	body, _ := os.ReadFile(e.egress)
	flows := `{"flows":[`
	for _, who := range []string{"calm", "ghost"} {
		flows += fmt.Sprintf(`{"identity":"claimed:%s%s","destination":"api.openai.com:443","time":%q},`, td, who, riskNow.Add(-time.Hour).Format(time.RFC3339))
	}
	os.WriteFile(e.egress, bytes.Replace(body, []byte(`{"flows":[`), []byte(flows), 1), 0o600)
	var r risk.Report
	if err := json.Unmarshal(riskOut(t, e.args(nil, "--format", "json")), &r); err != nil {
		t.Fatal(err)
	}
	if got := levels(t, riskOut(t, e.args(nil, "--format", "json")))[0]; got != "calm unknown claimed:claimed_agent_unattested:medium claimed:shadow_ai:medium" {
		t.Errorf("%q, want calm unknown for the claim", got)
	}
	if !slices.ContainsFunc(r.NoLevel, func(s risk.Subject) bool { return s.Subject == "claimed:"+td+"ghost" }) {
		t.Errorf("no_level = %+v, want the ghost named", r.NoLevel)
	}
}

// The moment a level holds for is taken before anything is read, so no finding
// made after it is past its window.
func TestTheMomentIsTakenBeforeAnythingIsRead(t *testing.T) {
	e := writeEstate(t, nil)
	body, _ := os.ReadFile(e.agents)
	os.Remove(e.agents)
	now := func() time.Time {
		os.WriteFile(e.agents, body, 0o600)
		return riskNow
	}
	if err := writeRisk(&bytes.Buffer{}, e.args(nil), now); err != nil {
		t.Errorf("the inventory was read before the moment was taken: %v", err)
	}
}

func TestRiskHelpIsNoError(t *testing.T) {
	if err := run([]string{"risk", "--help"}); err != nil {
		t.Errorf("risk --help: %v", err)
	}
}

func TestRiskRefusesAQuietJournalItDidNotRead(t *testing.T) {
	e := writeEstate(t, nil)
	err := writeRisk(&bytes.Buffer{}, e.args(nil, "--quiet", "tokenfuse-mcp.ndjson"), time.Now)
	if err == nil || !strings.Contains(err.Error(), "--quiet") {
		t.Errorf("a journal nothing read: %v", err)
	}
}

// An agent the inventory does not list is not baseline on the word of the file
// that lists others.
func TestAnAgentAnotherFileListsIsNotSeen(t *testing.T) {
	e := writeEstate(t, nil)
	out := levels(t, riskOut(t, []string{"--format", "json", "--load", "tokenfuse:" + e.bus, "--load", "mcp:" + e.mcp, "--planes", "registry,mcp"}))
	for _, row := range out {
		if strings.Contains(row, " baseline") {
			t.Errorf("%q: no inventory was read", row)
		}
	}
}

func TestRiskPlanesComeFromTheFlagThenTheEnvironment(t *testing.T) {
	e := writeEstate(t, nil)
	declared := func(extra ...string) []risk.Plane {
		var r risk.Report
		if err := json.Unmarshal(riskOut(t, e.args(nil, append(extra, "--format", "json")...)), &r); err != nil {
			t.Fatal(err)
		}
		return r.DeclaredOut
	}
	t.Setenv(riskPlanesEnv, "registry,permissions,spend_firewall")
	if got := declared(); !slices.Equal(got, []risk.Plane{risk.Egress, risk.MCP, risk.Skills}) {
		t.Errorf("from the environment: %v", got)
	}
	if got := declared("--planes", "registry,permissions,spend_firewall,egress"); !slices.Equal(got, []risk.Plane{risk.MCP, risk.Skills}) {
		t.Errorf("the flag over the environment: %v", got)
	}
	t.Setenv(riskPlanesEnv, "nothing")
	err := writeRisk(&bytes.Buffer{}, e.args(nil), time.Now)
	if err == nil || !strings.Contains(err.Error(), riskPlanesEnv) {
		t.Errorf("a plane that does not exist: %v", err)
	}
}

func TestRiskRefusesAFormatItDoesNotWrite(t *testing.T) {
	e := writeEstate(t, nil)
	if err := run(append([]string{"risk", "--format", "yaml"}, e.args(nil)...)); err == nil {
		t.Error("want an error")
	}
}

// Every detector that runs has a class and a plane, and the table holds no
// detector that does not run.
func TestEveryRegisteredDetectorHasAClassAndAPlane(t *testing.T) {
	var running []string
	for _, d := range registeredDetectors() {
		running = append(running, d.Name())
		got, ok := risk.Detectors[d.Name()]
		if !ok || got.Class == "" || len(got.Planes) == 0 {
			t.Errorf("%s has no class or no plane in internal/risk/classes.go", d.Name())
		}
	}
	for name := range risk.Detectors {
		if !slices.Contains(running, name) {
			t.Errorf("internal/risk/classes.go names %s, which no run has", name)
		}
	}
}

// The name of a file on the bus is anybody's to choose who can write there. It
// gives no source the bus does not carry, so it cannot speak for an inventory.
func TestAFileNameOnTheBusSpeaksForNoInventory(t *testing.T) {
	for _, stem := range model.OffBusNames() {
		for _, stem := range []string{stem, strings.ToUpper(stem)} {
			file := "d/" + stem + ".ndjson"
			got := busLoads("wardryx", tokenfuse.Report{Files: []tokenfuse.FileTally{{File: file, Lines: 1, Refused: 1}}, Incomplete: []string{file}})
			if len(got) != 1 || got[0].Source != "wardryx" || got[0].Records != 0 || got[0].Refused == 0 {
				t.Errorf("%s: %+v, want a refusal on the source the operator named", file, got)
			}
		}
	}
	// Whatever its source is called, a load of the bus is on record as a journal.
	for _, c := range coverageOf(true, []risk.Load{{Source: "agents"}, {Source: "tokenfuse"}}) {
		if !c.Journal {
			t.Errorf("%s from the bus is on record as an inventory", c.Source)
		}
	}
	for _, c := range coverageOf(false, []risk.Load{{Source: "agents"}}) {
		if c.Journal {
			t.Errorf("%s is on record as a journal", c.Source)
		}
	}
}

// What a file lost may be of any source it may carry, so none of them was whole.
func TestAFileOfSeveralSourcesIsShortForAllOfThem(t *testing.T) {
	mix := tokenfuse.FileTally{File: "d/mix.ndjson", Declared: true, Lines: 2, Sources: []string{"wardryx"}, May: []string{"tokenfuse", "wardryx"}}
	of := func(refused int, cut ...string) map[string]int {
		f := mix
		f.Refused = refused
		out := map[string]int{}
		for _, l := range busLoads("wardryx", tokenfuse.Report{Files: []tokenfuse.FileTally{f}, Incomplete: cut}) {
			out[l.Source] = l.Refused
		}
		return out
	}
	for name, c := range map[string]struct{ got, want map[string]int }{
		"whole":         {of(0), map[string]int{"wardryx": 0}},
		"a torn line":   {of(1), map[string]int{"wardryx": 1, "tokenfuse": 1}},
		"cut at a line": {of(0, "d/mix.ndjson"), map[string]int{"wardryx": 1, "tokenfuse": 1}},
	} {
		if !maps.Equal(c.got, c.want) {
			t.Errorf("%s: refused %v, want %v", name, c.got, c.want)
		}
	}
}

func TestBusLoadsOfAnEmptyAndAnUnreadFile(t *testing.T) {
	got := busLoads("wardryx", tokenfuse.Report{})
	if len(got) != 1 || got[0].Source != "wardryx" || got[0].Records != 0 {
		t.Errorf("a load of nothing = %+v", got)
	}
	got = busLoads("tokenfuse", tokenfuse.Report{
		Files:      []tokenfuse.FileTally{{File: "d/tokenfuse.ndjson", Producer: "tokenfuse", Lines: 3, Sources: []string{"tokenfuse"}}},
		Incomplete: []string{"d/tokenfuse.ndjson"},
	})
	if len(got) != 1 || got[0].Records != 3 || got[0].Refused != 1 {
		t.Errorf("a file not read to its end = %+v", got)
	}
	// Whose lines a file refused is not always among those it kept.
	at := riskNow.Add(-time.Hour)
	got = busLoads("tokenfuse", tokenfuse.Report{Files: []tokenfuse.FileTally{
		{File: "d/tokenfuse.ndjson", Producer: "tokenfuse", Lines: 5, Refused: 2, Ahead: 1, Sources: []string{"wardryx"}, Newest: map[string]time.Time{"wardryx": at}},
		{File: "d/new.ndjson"},
	}})
	want := []risk.Load{
		{Source: "wardryx", File: fileKey("d/tokenfuse.ndjson"), Records: 2, Refused: 3, Newest: at},
		{Source: "tokenfuse", File: fileKey("d/tokenfuse.ndjson"), Refused: 3},
		{Source: "tokenfuse", File: fileKey("d/new.ndjson")},
	}
	if !slices.EqualFunc(got, want, func(a, b risk.Load) bool { return fmt.Sprint(a) == fmt.Sprint(b) }) {
		t.Errorf("loads = %+v\nwant %+v", got, want)
	}
}
