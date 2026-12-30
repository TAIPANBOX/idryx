// `idryx risk`: one level for each agent, out of this run's findings and of what
// could be read to make them. See README "One risk level per agent" and
// AGENTS.md invariants 26 and 27.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/TAIPANBOX/idryx/internal/ingest/tokenfuse"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

// riskPlanesEnv names the planes that count where --planes is not given, and
// riskQuietEnv the journals known to be quiet where --quiet is not.
const (
	riskPlanesEnv = "IDRYX_RISK_PLANES"
	riskQuietEnv  = "IDRYX_RISK_QUIET"
	riskEventsEnv = "IDRYX_RISK_EVENTS"
)

// riskSettings are what the operator said about the evidence, which `idryx risk`
// and `idryx serve` take in the same way.
type riskSettings struct {
	planes, quiet *string
}

// noSkillPlanes is what an operator who scans no skills gives.
const noSkillPlanes = "--planes registry,permissions,spend_firewall,egress,mcp"

func riskFlags(fs *flag.FlagSet) riskSettings {
	return riskSettings{
		planes: fs.String("planes", "", "comma-separated planes that count for the risk level: "+risk.PlaneNames()+", or all; the others are declared out and printed (env "+riskPlanesEnv+"; unset: all). Where no skills are scanned: "+noSkillPlanes),
		quiet:  fs.String("quiet", "", "comma-separated file names of journals known to be quiet: such a journal may be empty or hold nothing new, beside another of its source (e.g. tokenfuse-mcp.ndjson; env "+riskQuietEnv+")"),
	}
}

// orEnv is the value of a flag, or of the environment where the flag is empty, and
// which of the two it came from.
func orEnv(flag, value, env string) (from, _ string) {
	if value != "" {
		return flag, value
	}
	return env, os.Getenv(env)
}

// declaredOut are the planes the operator does not run.
func (r riskSettings) declaredOut() ([]risk.Plane, error) {
	from, counted := orEnv("--planes", *r.planes, riskPlanesEnv)
	out, err := risk.ParsePlanes(counted)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", from, err)
	}
	return out, nil
}

// coverage collects what a run read, file by file. A nil one collects nothing,
// which is what every command but risk asks for.
type coverage struct {
	loads []risk.Load
	// at is the run's own moment, which a record is found to be ahead of.
	at time.Time
}

// now is the run's own moment, for a source whose records carry a date.
func (c *coverage) now() time.Time {
	if c == nil || c.at.IsZero() {
		return time.Now()
	}
	return c.at
}

func (c *coverage) add(loads ...risk.Load) {
	if c != nil {
		c.loads = append(c.loads, loads...)
	}
}

// fileKey is what a file is known by. Two files of one name in two directories are
// two: a clean one must not replace what a torn one said.
func fileKey(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// described is the load of an inventory or of Passports: the records it gave and
// whom they describe.
func described(source, path string, ids []model.Identity, refused int) risk.Load {
	l := risk.Load{Source: source, File: fileKey(path), Records: len(ids), Refused: refused}
	for _, id := range ids {
		l.Identities = append(l.Identities, id.ID)
	}
	return l
}

// journal is the load of an event log. A record dated further ahead than
// model.MaxAhead counts as refused: no detector with a window counts it, and it
// says nothing of how new the log is.
func journal(source, path string, events []model.Event, refused int, at time.Time) risk.Load {
	l := risk.Load{Source: source, File: fileKey(path), Records: len(events), Refused: refused}
	ahead := 0
	for _, e := range events {
		if e.Time.After(at.Add(model.MaxAhead)) {
			ahead++
		} else if e.Time.After(l.Newest) {
			l.Newest = e.Time
		}
	}
	l.Records, l.Refused = l.Records-ahead, l.Refused+ahead
	if ahead > 0 {
		fmt.Fprintf(os.Stderr, "idryx: %s %s: %d record(s) dated more than %v ahead of this clock, which no detector with a window counts\n", source, path, ahead, model.MaxAhead)
	}
	return l
}

// busLoads is what a load of the agent-event bus read, for each source and file.
// Files mode and `idryx load` both go by it, so a plane reads the same in both.
//
// An empty journal is a load of no record. A file that was not read to its end
// lost records nobody can count, and counts as one refused. Where nothing says
// whose file it was, the source the operator named stands for it. A producer whose
// own file kept none of its lines gave no record of it, whoever else's it kept.
//
// The name of a file gives a source only where its stream is a known one. Any
// writer on the bus can name a file as an inventory is named.
func busLoads(named string, rep tokenfuse.Report) []risk.Load {
	var out []risk.Load
	for _, f := range rep.Files {
		name := fileKey(f.File)
		refused := f.Refused + f.Ahead
		short := refused
		if slices.Contains(rep.Incomplete, f.File) {
			short++
		}
		for _, source := range f.Sources {
			out = append(out, risk.Load{Source: source, File: name, Records: f.Lines - refused, Refused: short, Newest: f.Newest[source]})
		}
		var silent []string
		if short > 0 {
			silent = slices.Clone(f.May)
		}
		if f.Producer != "" {
			silent = append(silent, f.Producer)
		}
		if len(f.Sources)+len(silent) == 0 {
			silent = []string{named}
		}
		slices.Sort(silent)
		for _, source := range slices.Compact(silent) {
			if !slices.Contains(f.Sources, source) {
				out = append(out, risk.Load{Source: source, File: name, Refused: short})
			}
		}
	}
	if len(out) == 0 {
		out = []risk.Load{{Source: named, File: named}}
	}
	return oneForEachFile(out)
}

// oneForEachFile adds together what one file of one source gave.
func oneForEachFile(loads []risk.Load) []risk.Load {
	at := map[[2]string]int{}
	var out []risk.Load
	for _, l := range loads {
		key := [2]string{l.Source, l.File}
		i, seen := at[key]
		if !seen {
			at[key] = len(out)
			out = append(out, l)
			continue
		}
		out[i].Records += l.Records
		out[i].Refused += l.Refused
		out[i].Identities = append(out[i].Identities, l.Identities...)
		if l.Newest.After(out[i].Newest) {
			out[i].Newest = l.Newest
		}
	}
	return out
}

func runRisk(args []string) error { return writeRisk(os.Stdout, args, time.Now) }

func writeRisk(w io.Writer, args []string, now func() time.Time) error {
	fs := flag.NewFlagSet("risk", flag.ContinueOnError)
	var (
		format     = fs.String("format", "human", "output format: human|json")
		privileged = fs.String("privileged", "", "comma-separated privileged identities (emails)")
		source     = fs.String("source", "okta", "source: okta|entra|cloudtrail|egress|aws_iam|gcp_iam|azure|agents|mcp|skills|tokenfuse|wardryx|mockryx|verdryx|scopyx")
		ctPath     = fs.String("cloudtrail", "", "CloudTrail log to enrich aws_iam permission usage (with --source aws_iam or --load aws_iam:<path>; an error when the run reads neither)")
		auditPath  = fs.String("gcp-audit", "", "Cloud Audit Log to enrich gcp_iam permission usage (with --source gcp_iam or --load gcp_iam:<path>; an error when the run reads neither)")
		passports  = fs.String("passports", "", "directory or glob of agent-passport JSON documents to enrich agent identities (owner/runtime/parent/attestation)")
	)
	settings := riskFlags(fs)
	var loads loadList
	fs.Var(&loads, "load", "source:path to stitch into one graph; repeatable (e.g. --load agents:a.json --load mcp:m.json)")
	db := fs.String("db", "", "Postgres DSN to read the graph from instead of a file")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx risk [flags] <log.json>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	path, err := inputArg(fs, *db, loads)
	if err != nil {
		return err
	}
	if *format != "human" && *format != "json" {
		return fmt.Errorf("unknown format %q", *format)
	}
	out, err := settings.declaredOut()
	if err != nil {
		return err
	}

	// Taken before anything is read, so a finding the detectors still make is
	// never past its window here.
	read := &coverage{at: now()}
	g, err := buildGraphCovering(context.Background(), read, *source, *privileged, path, *db, *ctPath, *auditPath, *passports, loads)
	if err != nil {
		return err
	}
	from, names := orEnv("--quiet", *settings.quiet, riskQuietEnv)
	journals, err := risk.ParseQuiet(names, read.loads)
	if err != nil {
		return fmt.Errorf("%s: %w", from, err)
	}
	report := risk.Assess(risk.Input{
		Identities:  g.Identities(),
		Alerts:      runDetectors(g),
		Loads:       slices.Clone(read.loads),
		DeclaredOut: out,
		Quiet:       journals,
		At:          read.at,
	})
	if *format == "json" {
		return risk.JSON(w, report)
	}
	risk.Human(w, report)
	return nil
}
