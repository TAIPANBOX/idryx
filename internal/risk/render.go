package risk

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// JSON writes the report as one document.
func JSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Human writes the report for a terminal: what was read first, then every agent
// with what its level stands on.
func Human(w io.Writer, r Report) {
	fmt.Fprintf(w, "idryx risk: %d agent(s), computed %s\n\nevidence\n", len(r.Agents), r.ComputedAt)
	for _, p := range r.Planes {
		line := fmt.Sprintf("  %-15s %s", p.Plane, p.State)
		if len(p.Why) > 0 {
			line += " (" + strings.Join(p.Why, "; ") + ")"
		}
		fmt.Fprintln(w, line)
		if len(p.Streams) > 0 {
			read := make([]string, len(p.Streams))
			for i, st := range p.Streams {
				read[i] = streamLine(st, r.ComputedAt)
			}
			fmt.Fprintf(w, "    from: %s\n", strings.Join(read, ", "))
		}
		if len(p.Silent) > 0 {
			fmt.Fprintf(w, "    could not answer in full: %s\n", strings.Join(p.Silent, ", "))
		}
	}
	for _, row := range r.Agents {
		bound := ""
		if row.AtLeast {
			bound = " (at least)"
		}
		fmt.Fprintf(w, "\n%s%s  %s\n", strings.ToUpper(string(row.Level)), bound, printable(row.Agent))
		reasons := func(rs []Reason, label string) {
			for _, x := range rs {
				times := ""
				if x.Findings > 1 {
					times = fmt.Sprintf("  x%d", x.Findings)
				}
				fmt.Fprintf(w, "  %s%-24s %-8s %-9s until %s%s\n", label, x.Detector, x.Severity, x.Class, x.Until, times)
			}
		}
		reasons(row.Reasons, "")
		if len(row.Compound) > 0 {
			fmt.Fprintf(w, "  compound: %s\n", strings.Join(row.Compound, " + "))
		}
		reasons(row.Notes, "note: ")
		claims := row.Claimed
		if row.Level == Unknown {
			claims = claims[len(row.Reasons):] // the first are its reasons, printed above
		}
		reasons(claims, "about a claim of this name: ")
		if len(row.NotRead) > 0 {
			fmt.Fprintf(w, "  not read: %s\n", planeList(row.NotRead))
		}
		if len(row.NotObserved) > 0 {
			fmt.Fprintf(w, "  not observed: %s\n", planeList(row.NotObserved))
		}
		if len(row.DeclaredOut) > 0 {
			fmt.Fprintf(w, "  declared out: %s\n", planeList(row.DeclaredOut))
		}
		c := row.Context
		fmt.Fprintf(w, "  context: blast radius %d, delegation depth %d, attestation %s, privileged %t\n",
			c.BlastRadius, c.DelegationDepth, printable(c.Attestation), c.Privileged)
	}
	if len(r.NoLevel) > 0 {
		fmt.Fprint(w, "\nsubjects with findings and no level\n")
	}
	for _, s := range r.NoLevel {
		found := make([]string, len(s.Findings))
		for i, f := range s.Findings {
			found[i] = f.Detector + ":" + f.Severity
		}
		fmt.Fprintf(w, "  %s  %s\n", printable(s.Subject), strings.Join(found, ", "))
	}
}

// streamLine names a journal, with how old its newest record is.
func streamLine(s Stream, at string) string {
	var said []string
	if s.Quiet {
		said = append(said, "declared quiet")
	}
	computed, err := time.Parse(time.RFC3339, at)
	newest, none := time.Parse(time.RFC3339, s.Newest)
	if err != nil || none != nil {
		said = append(said, "no record")
	} else {
		said = append(said, fmt.Sprintf("newest record %s ago", age(computed.Sub(newest))))
	}
	return fmt.Sprintf("%s (%s)", printable(s.File), strings.Join(said, ", "))
}

// age is a length of time in the two units that matter.
func age(d time.Duration) string {
	minutes := max(int(d/time.Minute), 0)
	days, hours, minutes := minutes/1440, minutes/60%24, minutes%60
	big, small, units := days, hours, "dh"
	if days == 0 {
		big, small, units = hours, minutes, "hm"
	}
	switch {
	case big == 0:
		return fmt.Sprintf("%dm", minutes)
	case small == 0:
		return fmt.Sprintf("%d%c", big, units[0])
	}
	return fmt.Sprintf("%d%c%d%c", big, units[0], small, units[1])
}

// printable keeps a name written by somebody else on its own line, and tells it
// from the words around it.
func printable(s string) string {
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return strconv.QuoteToASCII(s)
	}
	return s
}
