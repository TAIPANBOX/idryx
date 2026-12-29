package detectors

import (
	"testing"
	"time"

	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/model"
)

// A finding made of events inside a window says when its detector would stop
// making it, and one made of the record says nothing.
func TestWindowedFindingsSayWhenTheyEnd(t *testing.T) {
	withFixedNow(t)
	at := fixedNow()
	for _, c := range []struct {
		detector interface {
			Detect(graph.Reader) []model.Alert
		}
		kind   model.EventType
		ago    []time.Duration
		window time.Duration
		newest time.Duration // the event whose leaving ends the finding
	}{
		{NewRunawayAgent(), model.EventSpendSpike, []time.Duration{72 * time.Hour, time.Hour, 5 * time.Hour}, 30 * 24 * time.Hour, time.Hour},
		{NewTaintedAgent(), model.EventTaintBlock, []time.Duration{72 * time.Hour, 2 * time.Hour}, 30 * 24 * time.Hour, 2 * time.Hour},
		{NewMCPDrift(), model.EventMCPDrift, []time.Duration{3 * time.Hour, 90 * time.Hour}, 30 * 24 * time.Hour, 3 * time.Hour},
		// It takes three inside the window, so it ends when the third newest leaves.
		{NewDataExfiltration(), model.EventDLPBlock, []time.Duration{20 * time.Hour, time.Hour, 3 * time.Hour, 2 * time.Hour}, 24 * time.Hour, 3 * time.Hour},
	} {
		g := graph.New(nil)
		g.AddIdentity(model.Identity{ID: "agent://acme/a", Type: model.IdentityAgent, Source: "agents"})
		for _, ago := range c.ago {
			g.AddEvent(model.Event{IdentityID: "agent://acme/a", Time: at.Add(-ago), Type: c.kind, Source: "tokenfuse"})
		}
		got := c.detector.Detect(g)
		if len(got) != 1 {
			t.Fatalf("%s: %d findings", c.kind, len(got))
		}
		if want := at.Add(c.window - c.newest); !got[0].Until.Equal(want) {
			t.Errorf("%s: until %v, want %v", c.kind, got[0].Until, want)
		}
	}
}
