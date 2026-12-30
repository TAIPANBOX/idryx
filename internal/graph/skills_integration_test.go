//go:build integration

package graph

import (
	"context"
	_ "embed"
	"reflect"
	"slices"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// schema150 is the schema idryx 1.5.0 applied, byte for byte: the last release with
// no agent_skills.
//
//go:embed testdata/schema-1.5.0.sql
var schema150 string

func skillsIn(t *testing.T, s *PgStore) []model.Skill {
	t.Helper()
	for _, id := range snapshotIdentities(t, s) {
		if id.ID == skilled {
			return id.Skills
		}
	}
	return nil
}

func ingestSkills(t *testing.T, s *PgStore, load []model.Identity) {
	t.Helper()
	if err := s.IngestIdentities(context.Background(), load, Lists{}); err != nil {
		t.Fatal(err)
	}
}

// TestPgSkillsAsInMemory runs the loads of skills_test.go over both stores: each has
// to give every field of every skill as the other does, after each load.
func TestPgSkillsAsInMemory(t *testing.T) {
	s, mem := testDB(t), New(nil)
	for _, l := range skillLoads {
		ingestSkills(t, s, l.load)
		mem.AddLoad(l.load, Lists{})
		var want []model.Skill
		for _, id := range mem.Identities() {
			if id.ID == skilled {
				want = id.Skills
			}
		}
		if got := skillsIn(t, s); !reflect.DeepEqual(got, want) || len(got) != len(l.want) {
			t.Errorf("after %s:\n postgres %+v\n memory   %+v", l.name, got, want)
		}
	}
}

// TestPgADatabaseOf150TakesSkillsAndRunsOn150Again: the table comes with the first
// start of this release, and the statements 1.5.0 runs at its own start and for a
// load work beside it and leave the skills as they are.
func TestPgADatabaseOf150TakesSkillsAndRunsOn150Again(t *testing.T) {
	dsn := emptySchema(t)
	old := openRaw(t, dsn)
	const insert = `INSERT INTO identities (id, type, source) VALUES ($1, 'agent', 'agents') ON CONFLICT (id) DO UPDATE SET source = EXCLUDED.source`
	if _, err := old.Exec(schema150); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(insert, skilled); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, dsn)
	if got := skillsIn(t, s); got != nil {
		t.Errorf("a database of 1.5.0 has skills: %+v", got)
	}
	ingestSkills(t, s, skillLoads[0].load)
	before := skillsIn(t, s)
	if len(before) != 2 {
		t.Fatalf("after the upgrade %+v, want two skills", before)
	}
	if _, err := old.Exec(schema150); err != nil {
		t.Fatalf("1.5.0 cannot start on the upgraded database: %v", err)
	}
	if _, err := old.Exec(insert, skilled); err != nil {
		t.Fatalf("1.5.0 cannot load into the upgraded database: %v", err)
	}
	if got := skillsIn(t, openStore(t, dsn)); !slices.Equal(got, before) {
		t.Errorf("after 1.5.0 ran: %+v, want %+v", got, before)
	}
}
