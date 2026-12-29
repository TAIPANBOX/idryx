package risk

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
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
		if len(p.Silent) > 0 && p.State != Declared {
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
		reasons(row.Claimed, "about a claim of this name: ")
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
}

// printable keeps a name written by somebody else on its own line.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
		return strconv.QuoteToASCII(s)
	}
	return s
}
