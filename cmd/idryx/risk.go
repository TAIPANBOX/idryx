// `idryx risk`: one level for each agent, out of this run's findings and of what
// could be read to make them. See README "One risk level per agent" and
// AGENTS.md invariants 26 and 27.

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TAIPANBOX/idryx/internal/ingest/stream"
	"github.com/TAIPANBOX/idryx/internal/ingest/tokenfuse"
	"github.com/TAIPANBOX/idryx/internal/model"
	"github.com/TAIPANBOX/idryx/internal/risk"
)

// riskPlanesEnv names the planes that count where --planes is not given.
const riskPlanesEnv = "IDRYX_RISK_PLANES"

// coverage collects what a run read, file by file. A nil one collects nothing,
// which is what every command but risk asks for.
type coverage struct{ loads []risk.Load }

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

// busLoads is what a load of the agent-event bus read, for each source and file.
// Files mode and `idryx load` both go by it, so a plane reads the same in both.
//
// An empty journal is a load of no record. A file that was not read to its end
// lost records nobody can count, and counts as one refused. Where nothing says
// whose file it was, the source the operator named stands for it.
func busLoads(named string, rep tokenfuse.Report) []risk.Load {
	var out []risk.Load
	producer := map[string]string{}
	for _, f := range rep.Files {
		producer[f.File] = f.Producer
		name := fileKey(f.File)
		for _, source := range f.Sources {
			out = append(out, risk.Load{Source: source, File: name, Records: f.Lines - f.Refused, Refused: f.Refused})
		}
		if len(f.Sources) == 0 && f.Producer != "" {
			out = append(out, risk.Load{Source: f.Producer, File: name, Refused: f.Refused})
		}
	}
	for _, file := range rep.Incomplete {
		source := producer[file]
		if source == "" {
			source = stream.Stem(file)
		}
		out = append(out, risk.Load{Source: source, File: fileKey(file), Refused: 1})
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
	}
	return out
}

func runRisk(args []string) error { return writeRisk(os.Stdout, args, time.Now) }

func writeRisk(w io.Writer, args []string, now func() time.Time) error {
	fs := flag.NewFlagSet("risk", flag.ContinueOnError)
	var (
		format     = fs.String("format", "human", "output format: human|json")
		privileged = fs.String("privileged", "", "comma-separated privileged identities (emails)")
		source     = fs.String("source", "okta", "source: okta|entra|cloudtrail|egress|aws_iam|gcp_iam|azure|agents|mcp|tokenfuse|wardryx|mockryx|verdryx|scopyx")
		ctPath     = fs.String("cloudtrail", "", "CloudTrail log to enrich aws_iam permission usage (with --source aws_iam or --load aws_iam:<path>; an error when the run reads neither)")
		auditPath  = fs.String("gcp-audit", "", "Cloud Audit Log to enrich gcp_iam permission usage (with --source gcp_iam or --load gcp_iam:<path>; an error when the run reads neither)")
		passports  = fs.String("passports", "", "directory or glob of agent-passport JSON documents to enrich agent identities (owner/runtime/parent/attestation)")
		planes     = fs.String("planes", "", "comma-separated planes that count: registry,permissions,spend_firewall,egress,mcp; the others are declared out and printed (env "+riskPlanesEnv+"; unset: all)")
	)
	var loads loadList
	fs.Var(&loads, "load", "source:path to stitch into one graph; repeatable (e.g. --load agents:a.json --load mcp:m.json)")
	db := fs.String("db", "", "Postgres DSN to read the graph from instead of a file")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: idryx risk [flags] <log.json>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := inputArg(fs, *db, loads)
	if err != nil {
		return err
	}
	if *format != "human" && *format != "json" {
		return fmt.Errorf("unknown format %q", *format)
	}
	from, counted := "--planes", *planes
	if counted == "" {
		from, counted = riskPlanesEnv, os.Getenv(riskPlanesEnv)
	}
	out, err := risk.ParsePlanes(strings.TrimSpace(counted))
	if err != nil {
		return fmt.Errorf("%s: %w", from, err)
	}

	read := &coverage{}
	g, err := buildGraphCovering(context.Background(), read, *source, *privileged, path, *db, *ctPath, *auditPath, *passports, loads)
	if err != nil {
		return err
	}
	// Taken before the detectors run, so a finding they still make is never past
	// its window here.
	at := now()
	report := risk.Assess(risk.Input{
		Identities:  g.Identities(),
		Alerts:      runDetectors(g),
		Loads:       slices.Clone(read.loads),
		DeclaredOut: out,
		At:          at,
	})
	if *format == "json" {
		return risk.JSON(w, report)
	}
	risk.Human(w, report)
	return nil
}
