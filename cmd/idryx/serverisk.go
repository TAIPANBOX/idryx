// What `idryx serve` needs for the risk levels beside the graph. See README "One
// risk level per agent" and AGENTS.md invariant 28.

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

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
