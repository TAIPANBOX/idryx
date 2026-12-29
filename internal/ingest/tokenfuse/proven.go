package tokenfuse

import (
	"encoding/json"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
)

// proven reports whether the plane that wrote env had checked a credential of the
// agent env names, so that the name is what the credential says and not what the
// caller wrote. It is the one list of such events, read from what each producer
// writes; whatever is not here proves nothing, a new type of the same producer
// included. The caller answers for the file: an event from one that nothing
// declares is never asked about.
//
//   - vouchryx delegation_issued: a token was signed for the agent after its
//     credential was verified. A refusal and a revocation carry the name as well,
//     and are no proof of anything about its holder.
//   - wardryx decisions with identity_source "agent-token": the agent's own token
//     was verified, by wardryx where WARDRYX_AGENT_TOKEN_ISSUER is set. Where it is
//     not, which is the default, the word is the caller's, for whichever agent it
//     names, and the event does not say which of the two it is.
//   - tokenfuse, any event with a delegation_proof (agent-passport SPEC 5.2): the
//     record of a verified token bound to a key. It speaks for the current actor,
//     which is the last of on_behalf_of; the agent id itself is a header. As the
//     SPEC says, the record is not taken for a proof of the chain.
//
// A static key proves nothing, in any plane: whoever has it is the agent. That is
// "client-key" of wardryx and every event of scopyx, whose one key behind the
// tokenfuse broker any client of the broker uses.
func proven(env event.Event, line []byte) bool {
	switch env.Source {
	case "vouchryx":
		return env.Type == "delegation_issued"
	case "wardryx":
		switch env.Type {
		case "policy_allow", "policy_deny", "approval_requested":
			return env.Data["identity_source"] == "agent-token"
		}
	case "tokenfuse":
		chain := env.OnBehalfOf
		if len(chain) == 0 || chain[len(chain)-1] != env.AgentID {
			return false
		}
		// The envelope type of agent-stack-go has no such field yet.
		var with struct {
			Proof struct {
				JTI string `json:"jti"`
				JKT string `json:"jkt"`
			} `json:"delegation_proof"`
		}
		return json.Unmarshal(line, &with) == nil && with.Proof.JTI != "" && with.Proof.JKT != ""
	}
	return false
}
