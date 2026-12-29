//go:build integration

package main

import (
	"context"
	"slices"
	"testing"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// TestEveryReadsTheDatabaseAsItIsNow: each pass of `detect --db --every` opens
// the database again, so what was loaded between two passes is seen by the
// second, and only that is delivered.
func TestEveryReadsTheDatabaseAsItIsNow(t *testing.T) {
	dsn := emptyDSN(t)
	ctx := context.Background()
	store, err := graph.OpenPg(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer store.Close()
	load := func(id string) {
		ids := []model.Identity{{ID: id, Type: model.IdentityAgent, Source: "agents",
			Permissions: []model.Permission{{Name: "s3_delete", Admin: true}}}}
		if err := store.IngestIdentities(ctx, ids, graph.Lists{Grants: true, Chain: true}); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
	load("agent://acme.example/first")

	hook := newEndpoint(t)
	useClock(t, 2, func(n int) {
		if n == 1 {
			load("agent://acme.example/second")
		}
	})
	if _, stderr, err := runCLI(t, "detect", "--every", "1h", "--db", dsn, "--webhook", hook.URL); err != nil {
		t.Fatalf("detect: %v\n%s", err, stderr)
	}
	if hook.count() != 2 {
		t.Fatalf("webhook received %d deliveries, want 2", hook.count())
	}
	for i, id := range []string{"agent://acme.example/first", "agent://acme.example/second"} {
		got := hook.findings(t, i)
		if !slices.Contains(got, "over_privileged_nhi "+id+" high") {
			t.Errorf("delivery %d = %v, want the finding about %s", i+1, got, id)
		}
	}
	if got := hook.findings(t, 1); slices.Contains(got, "over_privileged_nhi agent://acme.example/first high") {
		t.Errorf("the second delivery repeats the first: %v", got)
	}
}
