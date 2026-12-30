package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/ingest/skills"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// skillNotes is how many of the reports that leave something open are named. The
// others are counted.
const skillNotes = 10

// loadSkills reads the skill-scan reports of a file, a directory or a glob, and says
// on stderr what became of every one that is not whole. Such a report counts as a
// record refused, so the plane it is of does not pass for read.
func loadSkills(path string, at time.Time) ([]model.Identity, skills.Report, error) {
	ids, rep, err := skills.Load(path, at)
	if err != nil {
		return nil, rep, fmt.Errorf("load skills: %w", err)
	}
	if rep.Short() > 0 {
		fmt.Fprintf(os.Stderr, "idryx: skills %s: %d report(s) read: %d refused, %d naming no agent and attached to nobody, %d of a scan that did not look at everything\n",
			path, rep.Files, rep.Refused, rep.NoAgent, rep.Incomplete)
	}
	for i, note := range rep.Notes {
		if i == skillNotes {
			fmt.Fprintf(os.Stderr, "idryx: skills: and %d more\n", len(rep.Notes)-i)
			break
		}
		fmt.Fprintf(os.Stderr, "idryx: skills: %s\n", note)
	}
	return ids, rep, nil
}

// oneSkillsLoad refuses a second load of reports in one run. A load is the whole word
// on the agents it names, here as over --db, so the second would take the skills of
// the first away and nothing would say so.
func oneSkillsLoad(loads loadList) error {
	n := 0
	for _, spec := range loads {
		if spec.Source == skills.Source {
			n++
		}
	}
	if n > 1 {
		return fmt.Errorf("--load %s: is given %d times: name every report in one directory or glob, since a load replaces the skills of the agents it names", skills.Source, n)
	}
	return nil
}

// ingestSkillsPg is a load of skill-scan reports into Postgres.
func ingestSkillsPg(store *graph.PgStore, path string, privileged map[string]bool) error {
	ids, rep, err := loadSkills(path, time.Now())
	if err != nil {
		return err
	}
	for i := range ids {
		ids[i].Privileged = privileged[ids[i].ID]
	}
	covered, err := beginCoverage(store, false, described(skills.Source, path, ids, rep.Short()))
	if err != nil {
		return err
	}
	defer covered.Close()
	if err := store.IngestIdentities(context.Background(), ids, graph.Lists{}); err != nil {
		return err
	}
	if len(ids) > 0 {
		if err := store.RecordLoad(context.Background(), map[string]int{skills.Source: rep.Short()}); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(os.Stderr, "idryx: skills: no report could be placed, so the source is not recorded as loaded")
	}
	if err := covered.Finish(context.Background()); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "idryx: ingested the skills of %d agent(s) into postgres\n", len(ids))
	return nil
}
