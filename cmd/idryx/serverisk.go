// What `idryx serve` needs for the risk levels beside the graph. See README "One
// risk level per agent" and AGENTS.md invariants 28 and 29.

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/TAIPANBOX/idryx/internal/events"
	"github.com/TAIPANBOX/idryx/internal/graph"
	"github.com/TAIPANBOX/idryx/internal/risk"
	"github.com/TAIPANBOX/idryx/internal/server"
)

// serveClock is the clock of serve, and serveHTTP what answers its requests. Both
// are variables so that a test needs neither a wait nor a port.
var (
	serveClock = time.Now
	serveHTTP  = func(s *http.Server) error { return s.ListenAndServe() }
)

// serveRead reads the graph of serve and what it was read from, again and again.
type serveRead struct {
	source, privileged, path, db string
	ctPath, auditPath, passports string
	loads                        loadList

	declaredOut []risk.Plane
	quiet       []string
	quietFrom   string
	absent      []string // the quiet journals the last reading did not find
}

// declare takes what the operator said about the evidence. What no later reading
// could mend is refused here.
func (r *serveRead) declare(s riskSettings) (err error) {
	if r.declaredOut, err = s.declaredOut(); err != nil {
		return err
	}
	from, names := orEnv("--quiet", *s.quiet, riskQuietEnv)
	if r.quiet, err = risk.QuietNames(names); err != nil {
		return fmt.Errorf("%s: %w", from, err)
	}
	r.quietFrom = from
	return nil
}

// graph reads the graph. A quiet journal that is not there is said once and not
// refused, since a service makes its own at its first event.
func (r *serveRead) graph() (graph.Reader, server.Evidence, error) {
	read := &coverage{at: serveClock()}
	g, err := buildGraphCovering(context.Background(), read, r.source, r.privileged, r.path, r.db, r.ctPath, r.auditPath, r.passports, r.loads)
	if err != nil {
		return nil, server.Evidence{}, err
	}
	absent := risk.NotAmong(r.quiet, read.loads)
	if len(absent) > 0 && !slices.Equal(absent, r.absent) {
		fmt.Fprintf(os.Stderr, "idryx: %s: no journal named %s was read\n", r.quietFrom, strings.Join(absent, ", "))
	}
	r.absent = absent
	return g, server.Evidence{At: read.at, Loads: read.loads, DeclaredOut: r.declaredOut, Quiet: r.quiet}, nil
}

// riskBus writes the levels of serve to the journal IDRYX_RISK_EVENTS names. A nil
// one, with no such setting, writes nothing.
type riskBus struct {
	journal *events.RiskJournal
	failed  string // the error said last, empty while the journal is written
	unnamed int    // how many agents had no name on the bus when it was said last
}

// openRiskBus takes the setting. What no later pass could mend is refused here, and
// a journal that cannot be written now is not. once says that the sources are read
// once, by which flag: an agent that changes after that would keep its first level
// on the bus, refreshed every day.
func openRiskBus(once string) (*riskBus, error) {
	path := os.Getenv(riskEventsEnv)
	if path == "" {
		return nil, nil
	}
	if once != "" {
		return nil, fmt.Errorf("%s needs sources that are read again, and serve reads them once with %s", riskEventsEnv, once)
	}
	j, err := events.NewRiskJournal(path, fmt.Sprintf("idryx-%d", serveClock().Unix()), os.Getenv("IDRYX_TRUST_DOMAIN"))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", riskEventsEnv, err)
	}
	return &riskBus{journal: j}, nil
}

// pass writes the levels that are due. A fault is said when it begins or changes
// and when it ends, and never stops serve.
func (b *riskBus) pass(srv *server.Server) {
	if b == nil {
		return
	}
	report, err := srv.Risk()
	var w events.RiskWritten
	if err == nil {
		w, err = b.journal.Write(report, serveClock())
	}
	if err != nil {
		if said := err.Error(); said != b.failed {
			b.failed = said
			fmt.Fprintf(os.Stderr, "idryx: the risk levels are not on the bus: %v\n", err)
			if errors.Is(err, events.ErrHeld) {
				fmt.Fprintln(os.Stderr, "idryx: this process takes over when that one ends")
			}
		}
		return
	}
	if b.failed != "" {
		b.failed = ""
		fmt.Fprintln(os.Stderr, "idryx: the risk levels are on the bus again")
	}
	if w.NoSubject != b.unnamed {
		b.unnamed = w.NoSubject
		fmt.Fprintf(os.Stderr, "idryx: %d agent(s) have no name on the bus, so their levels are in /api/risk only\n", w.NoSubject)
	}
}

func (b *riskBus) close() {
	if b != nil {
		_ = b.journal.Close()
	}
}
