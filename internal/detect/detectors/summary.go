package detectors

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// text is a piece of a summary in its two forms: as a person reads it, and with
// "#" in place of every figure that moves while the finding stays the same one, and
// a hash in place of every set it does not spell out (model.Alert.Same). Only a detector knows which of its words are figures: read
// back from the finished line, a name from the bus that looks like one would pass
// for one.
type text struct{ shown, same string }

// grown marks an argument of say that moves: how often something happened, how
// long ago, or to and from how many addresses, since those of a cloud service or a
// moving client change from pass to pass. A figure that counts the members of
// another set the finding is about is not one: see members.
type grown struct{ v any }

// members marks an argument of say that stands for a set the line does not spell
// out: a count of countries, or of the admins past the bound. Another member is another
// finding, one put in place of another as well, so the set is part of what the
// finding is, as a hash that is never shown. Its order is not.
type members struct {
	v  any
	of []string
}

// hashed prints as "#" and the hash whatever the verb.
type hashed [sha256.Size]byte

func (h hashed) Format(f fmt.State, _ rune) { fmt.Fprintf(f, "#%x", h[:]) }

func (m members) hash() hashed {
	h := sha256.New()
	for _, name := range slices.Compact(slices.Sorted(slices.Values(m.of))) {
		fmt.Fprintf(h, "%d:%s", len(name), name) // the length keeps ["ab"] from ["a", "b"]
	}
	return hashed(h.Sum(nil))
}

// blank prints as "#" whatever the verb.
type blank struct{}

func (blank) Format(f fmt.State, _ rune) { fmt.Fprint(f, "#") }

// escape keeps a "#" of a name apart from a blanked figure.
var escape = strings.NewReplacer(`\`, `\\`, "#", `\#`)

// say is fmt.Sprintf for a text. An argument may be a grown, a members or
// another text.
func say(format string, args ...any) text {
	shown, same := make([]any, len(args)), make([]any, len(args))
	for i, a := range args {
		switch a := a.(type) {
		case grown:
			shown[i], same[i] = a.v, blank{}
		case members:
			shown[i], same[i] = a.v, a.hash()
		case text:
			shown[i], same[i] = a.shown, a.same
		case string:
			shown[i], same[i] = a, escape.Replace(a)
		default:
			shown[i], same[i] = a, a
		}
	}
	return text{fmt.Sprintf(format, shown...), fmt.Sprintf(format, same...)}
}

func (t text) add(more ...text) text {
	for _, m := range more {
		t.shown, t.same = t.shown+m.shown, t.same+m.same
	}
	return t
}

// on is the alert with t as its summary.
func (t text) on(a model.Alert) model.Alert {
	a.Summary, a.Same = t.shown, t.same
	return a
}

// restsOn ends the summary of a finding that is made only of an agent, when nobody
// but a file nothing declares says that the identity is one.
func restsOn(id *model.Identity) text {
	if who := id.OnlyUndeclared(); who != "" {
		return say("; only %s calls it an agent", who)
	}
	return text{}
}

// restsOnType is restsOn for a finding made of any non-human identity: an IAM user
// is one whoever calls it an agent.
func restsOnType(id *model.Identity) text {
	if id.Type != model.IdentityAgent {
		return text{}
	}
	return restsOn(id)
}
