package model

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SkillState is what became of the pin of a skill, in the words of the report.
type SkillState string

// The states a report gives. Only the first says that the bytes are the reviewed
// ones and that they are all of the skill.
const (
	SkillPinned        SkillState = "pinned"
	SkillPinnedExcept  SkillState = "pinned_except" // it reaches content no digest holds
	SkillChanged       SkillState = "changed"
	SkillUnpinned      SkillState = "unpinned"
	SkillRemoved       SkillState = "removed" // pinned, and not there
	SkillDuplicate     SkillState = "duplicate"
	SkillNotComparable SkillState = "not_comparable" // the lock is of another version
	SkillUnreadable    SkillState = "unreadable"
	SkillUnknown       SkillState = "unknown" // a word of a later report, whatever it was
)

// Skill is one agent skill as a scan report named it. idryx reads no skill and
// computes no digest: these are the report's words, and the ID is a name somebody
// else wrote. No text of the skill is in it.
type Skill struct {
	ID     string // the name of its folder, not to be printed as it is: see Quoted
	Digest string // sha-256 in hex, empty where there is none
	State  SkillState
	// MaxFinding is the worst finding of the scan that no pin answers for.
	MaxFinding Severity
	// Uncovered is how much the skill reaches that no digest holds, and Changed how
	// many of its paths differ from the pin.
	Uncovered, Changed int
	// Complete says that the skill was read whole, and RunComplete that its scan
	// looked everywhere it was sent. False is the word for "not known".
	Complete, RunComplete bool
	ScannedAt             time.Time
}

// Open says what leaves a skill open, or nothing where a pin answers for all
// of it. A state this build does not know is open.
func (s Skill) Open() string {
	switch s.State {
	case SkillChanged:
		return ""
	case SkillPinned, SkillRemoved:
		switch {
		case s.MaxFinding >= SeverityMedium:
			return fmt.Sprintf("a %s finding no pin answers for", s.MaxFinding)
		case !s.Complete:
			return "not read whole"
		case !s.RunComplete:
			return "its scan did not look at everything"
		}
		return ""
	case SkillUnpinned:
		return "not pinned"
	case SkillPinnedExcept:
		return "pinned, and it reaches content no digest holds"
	case SkillDuplicate:
		return "two folders have the name"
	case SkillUnreadable:
		return "it could not be read"
	case SkillNotComparable:
		return "the lock is of another version"
	}
	return "its state is not known"
}

// SeenWithin is how recent the word on an agent has to be for the agent to be seen.
const SeenWithin = 30 * 24 * time.Hour

// Current reports whether the scan is recent enough to speak of today: not older than
// SeenWithin, and not dated further ahead than MaxAhead.
func (s Skill) Current(at time.Time) bool {
	old := at.Sub(s.ScannedAt)
	return old <= SeenWithin && old >= -MaxAhead
}

// NewestScan is the time of the latest scan among skills.
func NewestScan(skills []Skill) time.Time {
	var newest time.Time
	for _, s := range skills {
		if s.ScannedAt.After(newest) {
			newest = s.ScannedAt
		}
	}
	return newest
}

// SortSkills puts skills in one order, whatever they were read in, and drops what is
// there twice: one report read twice is one report.
func SortSkills(skills []Skill) []Skill {
	flag := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	slices.SortFunc(skills, func(a, b Skill) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), a.ScannedAt.Compare(b.ScannedAt), cmp.Compare(a.State, b.State),
			cmp.Compare(a.Digest, b.Digest), cmp.Compare(a.MaxFinding, b.MaxFinding), cmp.Compare(a.Uncovered, b.Uncovered),
			cmp.Compare(a.Changed, b.Changed), flag(a.Complete)-flag(b.Complete), flag(a.RunComplete)-flag(b.RunComplete))
	})
	return slices.Compact(skills)
}

// maxQuoted bounds how much of a name somebody else wrote is repeated.
const maxQuoted = 64

// Quoted is a name somebody else wrote for a line a person reads: in quotes, ASCII
// alone, and cut. A name can hold a line end, an order to the terminal or letters
// that turn the text around it.
func Quoted(s string) string {
	if len(s) > maxQuoted {
		return strconv.QuoteToASCII(strings.ToValidUTF8(s[:maxQuoted], "")) + "..."
	}
	return strconv.QuoteToASCII(s)
}
