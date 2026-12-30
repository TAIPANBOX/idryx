// The risk level of each agent on the bus: `agent_risk`, agent-passport SPEC 6.2.
// It is a journal of its own with one writer, `idryx serve`, beside the findings
// `idryx detect` writes. See AGENTS.md invariant 29.

package events

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"

	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

const (
	// TypeAgentRisk is one level for one agent, a summary of its findings.
	TypeAgentRisk = "agent_risk"

	// RiskFile is the only name the journal has: a reader of the bus goes by the
	// name of a file to say whose word it is (internal/ingest/stream).
	RiskFile = "idryx-risk.ndjson"

	// refreshAfter is how old a record may get before the same level is written
	// again. A consumer reads one of 48 hours as unknown.
	refreshAfter = 24 * time.Hour

	// maxReasons is how many reasons the registered contract lets a record hold.
	maxReasons = 16

	// maxRiskLine is the longest line taken for a record of its own, which is a few
	// kilobytes at most.
	maxRiskLine = 64 * 1024

	// chainWindow is the longest last line a record chains from, and tailChunk the
	// first read from the end that looks for it. Both are those of
	// event.ChainedWriter, so idryx chains from whatever that writer would.
	chainWindow = 4 << 20
	tailChunk   = 8 << 10
)

// ErrHeld says that another process writes the journal.
var ErrHeld = errors.New("another process writes it")

// RiskJournal writes a level when it is a change or its last record is a day old.
// What it goes by is the journal itself, read when it is opened and before each
// pass: so a restart repeats nothing, a record that was not written is still due,
// and a journal that was rotated is written again. It is for one goroutine.
type RiskJournal struct {
	path, runID, trustDomain string

	// file is open and locked from the first pass that could until Close.
	file *os.File
	// read is how far the journal was read, and last the newest record of each
	// agent up to there.
	read int64
	last map[string]riskRecord
}

// riskRecord is what decides whether a level is due. The level is empty where the
// record names one this release does not know.
type riskRecord struct {
	level   risk.Level
	reasons string
	at      time.Time
}

// RiskWritten is what one pass did.
type RiskWritten struct {
	// Changed are the records of a new level or a new set of reasons, and Refreshed
	// those that repeat one.
	Changed, Refreshed int
	// NoSubject are the agents with no name the envelope can carry, such as an IAM
	// role that acts as one.
	NoSubject int
}

// NewRiskJournal checks what no later pass could mend, and opens nothing: a
// journal that cannot be written now is an error of the pass.
func NewRiskJournal(path, runID, trustDomain string) (*RiskJournal, error) {
	if filepath.Base(path) != RiskFile {
		return nil, fmt.Errorf("%s is not named %s, and a reader of the bus goes by that name", path, RiskFile)
	}
	domain, err := checkedDomain(trustDomain)
	if err != nil {
		return nil, err
	}
	if domain == "" {
		return nil, errors.New("IDRYX_TRUST_DOMAIN is not set, and an agent is agent://<trust-domain>/<name> on the bus: set IDRYX_TRUST_DOMAIN=acme.example")
	}
	return &RiskJournal{path: path, runID: runID, trustDomain: domain}, nil
}

// Close ends the writing and lets another process take over.
func (j *RiskJournal) Close() error {
	if j.file == nil {
		return nil
	}
	err := j.file.Close()
	j.file = nil
	return err
}

// Write puts the levels of r that are due on the bus. It stops at the first record
// that could not be written: that one and those after it are due in the next pass.
func (j *RiskJournal) Write(r risk.Report, now time.Time) (RiskWritten, error) {
	var done RiskWritten
	if err := j.open(); err != nil {
		return done, err
	}
	if err := j.catchUp(); err != nil {
		return done, fmt.Errorf("reading %s: %w", j.path, err)
	}
	levels, noSubject := j.subjects(r)
	done.NoSubject = noSubject
	for _, l := range levels {
		was, had := j.last[l.agent]
		changed := !had || was.level != l.level || was.reasons != setOf(l.reasons)
		age := now.Sub(was.at)
		if !changed && age <= refreshAfter && age >= -model.MaxAhead {
			continue
		}
		// SPEC 6.5: each record carries the hash of the line before it, as the
		// file holds it now, so a restart, a torn line and a rotation need no
		// state of their own here either.
		e := l.event(was.level, !changed, j.runID, now)
		prev, err := tailHash(j.file)
		if err != nil {
			return done, fmt.Errorf("reading %s: %w", j.path, err)
		}
		e.PrevHash = prev
		line, err := event.Marshal(e)
		if err != nil {
			return done, fmt.Errorf("the level of %s: %w", l.agent, err)
		}
		if _, err := appendTo(j.file, append(line, '\n')); err != nil {
			return done, fmt.Errorf("writing %s: %w", j.path, err)
		}
		if changed {
			done.Changed++
		} else {
			done.Refreshed++
		}
	}
	return done, nil
}

// tailHash is the SPEC 6.5 hash of the last line of f that is not blank, or
// nothing where the next record heads a chain: an empty file, a last line that
// is no event, such as one that was cut, or one longer than chainWindow. It is
// what event.ChainedWriter does, which cannot write here: its lock would wait
// for the one this process holds.
func tailHash(f *os.File) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := st.Size()
	for n := int64(tailChunk); size > 0; n *= 2 {
		n = min(n, size, chainWindow)
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, size-n); err != nil {
			return "", err
		}
		buf = bytes.TrimRightFunc(buf, unicode.IsSpace)
		start := bytes.LastIndexByte(buf, '\n') + 1
		if start > 0 || n == size {
			line := bytes.TrimSpace(buf[start:])
			if _, err := event.Unmarshal(line); err != nil {
				return "", nil
			}
			h, err := event.ChainHashRaw(line)
			if err != nil {
				return "", nil
			}
			return h, nil
		}
		if n == chainWindow {
			break
		}
	}
	return "", nil
}

// appendTo writes one line in one call. A test makes it fail.
var appendTo = (*os.File).Write

// open holds the journal, open and locked. The lock is on the file for as long as
// the process writes it, so two processes never answer each other with two levels
// of one agent. A file that was moved away or replaced is let go of.
func (j *RiskJournal) open() error {
	now, err := os.Stat(j.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if j.file != nil {
		if held, herr := j.file.Stat(); err == nil && herr == nil && os.SameFile(held, now) {
			return nil
		}
		_ = j.Close()
	}
	if err != nil {
		// Made by the shared writer, which does not make a file in a directory that
		// is somebody else's.
		w, err := event.NewWriter(j.path)
		if err != nil {
			return err
		}
		_ = w.Close()
		if now, err = os.Stat(j.path); err != nil {
			return err
		}
	}
	if !now.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", j.path)
	}
	f, err := os.OpenFile(j.path, os.O_RDWR|os.O_APPEND, 0) // #nosec G304 -- the operator's own setting, and its name is checked
	if err != nil {
		return err
	}
	if err := lockNow(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("%s: %w", j.path, err)
	}
	j.file, j.read, j.last = f, 0, map[string]riskRecord{}
	return nil
}

// catchUp reads what the journal holds since the last pass, its own records
// included. A last line that was cut is ended first, so that the next record does
// not become a part of it: the file is locked, so nobody is writing it now.
func (j *RiskJournal) catchUp() error {
	st, err := j.file.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	if size < j.read {
		j.read, j.last = 0, map[string]riskRecord{}
	}
	if size > 0 {
		var end [1]byte
		if _, err := j.file.ReadAt(end[:], size-1); err != nil {
			return err
		}
		if end[0] != '\n' {
			if _, err := appendTo(j.file, []byte{'\n'}); err != nil {
				return err
			}
			size++
		}
	}
	lines := bufio.NewReaderSize(io.NewSectionReader(j.file, j.read, size-j.read), maxRiskLine)
	long := false
	for {
		line, err := lines.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			long = true
			continue
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if !long {
			j.note(line)
		}
		long = false
	}
	j.read = size
	return nil
}

// note keeps a line if it is a record of a level.
func (j *RiskJournal) note(line []byte) {
	e, err := event.Unmarshal(line)
	if err != nil || e.Source != Source || e.Type != TypeAgentRisk {
		return
	}
	at, err := time.Parse(time.RFC3339, e.TS)
	if err != nil {
		return
	}
	r := riskRecord{at: at}
	if word, _ := e.Data["level"].(string); levelSeverity[risk.Level(word)] != "" {
		r.level = risk.Level(word)
	}
	var reasons []string
	list, _ := e.Data["reasons"].([]any)
	for _, x := range list {
		s, _ := x.(string)
		reasons = append(reasons, s)
	}
	r.reasons = setOf(reasons)
	j.last[e.AgentID] = r
}

// setOf is a list of reasons as a set, to be compared.
func setOf(reasons []string) string {
	s := slices.Clone(reasons)
	slices.Sort(s)
	return strings.Join(slices.Compact(s), "\n")
}

// levelSeverity is the severity of the envelope for each level, by the contract.
var levelSeverity = map[risk.Level]string{
	risk.Critical: "critical",
	risk.High:     "high",
	risk.Elevated: "medium",
	risk.Unknown:  "low",
	risk.Baseline: "info",
}

// subjectLevel is the level of one subject of the bus.
type subjectLevel struct {
	agent                          string
	level                          risk.Level
	findings                       []risk.Reason
	reasons                        []string
	compound                       []string
	notRead, notObserved, declared []risk.Plane
}

// subjects gives each subject of the bus one level, and counts the agents that
// have no name there. Two ids can be one subject, the short one of an inventory
// and the whole one of a Passport: the worse level stands, which is the first, as
// a report is ordered, with the reasons and the gaps of both.
func (j *RiskJournal) subjects(r risk.Report) (out []*subjectLevel, noSubject int) {
	at := map[string]*subjectLevel{}
	for _, row := range r.Agents {
		agent, ok := subjectIn(j.trustDomain, row.Agent)
		if !ok {
			noSubject++
			continue
		}
		l := at[agent]
		if l == nil {
			l = &subjectLevel{agent: agent, level: row.Level, compound: row.Compound}
			at[agent] = l
			out = append(out, l)
		}
		for _, f := range row.Reasons {
			// A claim is why a level is unknown, and no reason for one above it.
			if l.level == risk.Unknown || !strings.HasPrefix(f.Detector, risk.ClaimedReason) {
				l.findings = append(l.findings, f)
			}
		}
		l.notRead = union(l.notRead, row.NotRead)
		l.notObserved = union(l.notObserved, row.NotObserved)
		l.declared = union(l.declared, row.DeclaredOut)
	}
	for _, l := range out {
		l.reasons = l.named()
	}
	return out, noSubject
}

func union(a, b []risk.Plane) []risk.Plane {
	for _, p := range b {
		if !slices.Contains(a, p) {
			a = append(a, p)
		}
	}
	return a
}

// named are the reasons as the contract writes them, the worst finding first, as
// many as a record may hold.
func (l *subjectLevel) named() []string {
	worst := []string{"critical", "high", "medium"}
	slices.SortStableFunc(l.findings, func(a, b risk.Reason) int {
		return cmp.Compare(slices.Index(worst, a.Severity), slices.Index(worst, b.Severity))
	})
	out := []string{}
	add := func(s string) {
		if len(out) < maxReasons && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, f := range l.findings {
		add(f.Detector + ":" + f.Severity)
	}
	for _, p := range l.notObserved {
		add("not_observed:" + string(p))
	}
	return out
}

// event is the record. Its data holds names of detectors and planes, severities
// and levels, and nothing anybody wrote about the agent.
func (l *subjectLevel) event(previous risk.Level, refresh bool, runID string, now time.Time) event.Event {
	data := map[string]any{
		"schema":       risk.Schema,
		"level":        string(l.level),
		"reasons":      l.reasons,
		"compound":     append([]string{}, l.compound...),
		"at_least":     l.level != risk.Baseline && l.level != risk.Unknown && len(l.notRead)+len(l.notObserved) > 0,
		"not_read":     append([]risk.Plane{}, l.notRead...),
		"declared_out": append([]risk.Plane{}, l.declared...),
		"refresh":      refresh,
	}
	if previous != "" {
		data["previous"] = string(previous)
	}
	return event.Event{
		Schema:   Schema,
		TS:       now.UTC().Format("2006-01-02T15:04:05.000Z"),
		Source:   Source,
		Type:     TypeAgentRisk,
		AgentID:  l.agent,
		Severity: levelSeverity[l.level],
		RunID:    runID,
		Data:     data,
	}
}
