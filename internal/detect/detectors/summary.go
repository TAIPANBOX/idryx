package detectors

import (
	"fmt"
	"strings"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// text is a piece of a summary in its two forms: as a person reads it, and with
// "#" in place of every figure that moves while the finding stays the same one
// (model.Alert.Same). Only a detector knows which of its words are figures: read
// back from the finished line, a name from the bus that looks like one would pass
// for one.
type text struct{ shown, same string }

// grown marks an argument of say that moves: a count, an age, or the example
// picked from what was counted.
type grown struct{ v any }

// blank prints as "#" whatever the verb.
type blank struct{}

func (blank) Format(f fmt.State, _ rune) { fmt.Fprint(f, "#") }

// escape keeps a "#" of a name apart from a blanked figure.
var escape = strings.NewReplacer(`\`, `\\`, "#", `\#`)

// say is fmt.Sprintf for a text. An argument may be a grown or another text.
func say(format string, args ...any) text {
	shown, same := make([]any, len(args)), make([]any, len(args))
	for i, a := range args {
		switch a := a.(type) {
		case grown:
			shown[i], same[i] = a.v, blank{}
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
