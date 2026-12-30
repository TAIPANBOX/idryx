package risk

// Class says what kind of fact a detector reports.
type Class string

// The four classes, and the word for none.
const (
	Behaviour Class = "behaviour" // the agent did something
	Reach     Class = "reach"     // what it can get at
	Binding   Class = "binding"   // whether its name is tied to anything
	Supply    Class = "supply"    // what it is built of changed or is unsanctioned
	// Unclassified is a detector missing below. The compound rule does not count it.
	Unclassified Class = "unclassified"
)

// Detector is what a level knows of one detector.
type Detector struct {
	Class Class
	// Planes are the source planes without which it is silent.
	Planes []Plane
}

// Detectors holds every registered detector, each once.
// scripts/detectors-complete.sh fails on one that is missing here.
var Detectors = map[string]Detector{
	"runaway_agent":            {Behaviour, []Plane{SpendFirewall}},
	"data_exfiltration":        {Behaviour, []Plane{SpendFirewall}},
	"tainted_agent":            {Behaviour, []Plane{SpendFirewall}},
	"undeclared_llm":           {Behaviour, []Plane{Registry, Egress}},
	"unrouted_egress":          {Behaviour, []Plane{Egress}},
	"shadow_ai":                {Behaviour, []Plane{Egress}},
	"unmanaged_egress":         {Behaviour, []Plane{Egress}},
	"beaconing":                {Behaviour, []Plane{Egress}},
	"behavior_anomaly":         {Behaviour, []Plane{SignIn}},
	"impossible_travel":        {Behaviour, []Plane{SignIn}},
	"mfa_fatigue":              {Behaviour, []Plane{SignIn}},
	"new_device":               {Behaviour, []Plane{SignIn}},
	"shared_credential":        {Behaviour, []Plane{SignIn}},
	"claimed_agent_drift":      {Behaviour, []Plane{Registry, Egress}},
	"excessive_agency":         {Reach, []Plane{Permissions}},
	"over_privileged_nhi":      {Reach, []Plane{Permissions}},
	"privilege_escalation":     {Reach, []Plane{Permissions}},
	"least_privilege":          {Reach, []Plane{Permissions}},
	"attestation_missing":      {Binding, []Plane{Registry}},
	"bom_incomplete":           {Binding, []Plane{Registry}},
	"claimed_agent_unknown":    {Binding, []Plane{Registry, Egress}},
	"claimed_agent_unattested": {Binding, []Plane{Registry, Egress}},
	"orphaned_nhi":             {Binding, []Plane{Permissions}},
	"stale_nhi":                {Binding, []Plane{Permissions}},
	"mcp_drift":                {Supply, []Plane{SpendFirewall}},
	"shadow_mcp":               {Supply, []Plane{MCP}},
	"agent_shadow_tool":        {Supply, []Plane{MCP}},
	"skill_unpinned":           {Supply, []Plane{Skills}},
	"skill_drift":              {Supply, []Plane{Skills}},
}
