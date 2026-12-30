<div align="center">

# idryx - Identity Security Graph

**Read-only connectors stitch humans, service accounts, keys, and AI agents into one identity / access graph, then flag excessive privilege and anomalous behavior.**

[![CI](https://github.com/TAIPANBOX/idryx/actions/workflows/ci.yml/badge.svg)](https://github.com/TAIPANBOX/idryx/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)
![tests](https://img.shields.io/badge/tests-731-brightgreen.svg)
![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Status](https://img.shields.io/badge/phase-3%20%2B%20eBPF%20sensor-success.svg)

<img src="docs/architecture.png" alt="idryx architecture: the whole agent-event bus (TokenFuse, Wardryx, Mockryx, Verdryx, scopyx) and Agent Passports feed the idryx core (graph store, baseline engine, 29 detectors), which builds an identity / access graph and emits detector findings plus an Agent-BOM" width="960">

</div>

idryx is a security layer on top of an organization's existing IdPs, clouds, and
gateways: it reads the data Okta, Entra, AWS, GCP, and Azure already generate,
plus the whole TAIPANBOX agent-event bus, and stitches every identity type,
humans, service accounts, keys, MCP servers, and AI agents, into a single
identity / access graph. Twenty-nine deterministic detectors then surface excessive
privilege and anomalous behavior across that graph. Open source and built for the
enterprise: it reads the identity providers and clouds an organization already
runs, and stays read-only, proposing changes rather than making them. See [`idryx-plan.md`](idryx-plan.md) for the full design and
roadmap.

<div align="center">

<img src="assets/diagram.svg" alt="Idryx architecture: Okta, Entra, AWS, GCP, Azure and the agent-event bus feed one graph core, which emits alerts, an Agent-BOM, a proposed Terraform diff and a read-only dashboard" width="960">

<sub>The same service as its room on <a href="https://it-rat.com/services/idryx.html">it-rat.com</a> draws it, where the diagram sits next to a simulation you can scrub back and forth.</sub>

</div>

---

## Where this fits in the stack

Idryx is the access/identity plane of the TAIPANBOX agent-governance stack: it builds the identity graph and runs detectors (runaway agents, missing attestation, incomplete BOM) from TokenFuse's event stream and Agent Passports.

```mermaid
flowchart TB
  Agent["AI agent (any framework)"] -->|"LLM call (base-URL swap)"| TF["TokenFuse proxy: spend + enforcement"]
  TF -->|"POST /v1/decide (PEP)"| WX["Wardryx: policy PDP"]
  WX -.->|"allow / deny / hold"| TF
  TF -->|"cheapest model, budget OK"| LLM[("LLM provider")]
  TF -->|"CallRecords"| CL["TokenFuse Cloud: control plane, incidents, replay, evidence, kill-switch"]
  VCX["Vouchryx: delegation proved, and endable"] -->|"short-lived token: act + cnf"| TF
  TF -.->|"polls /v1/revocations"| VCX
  VCX ==>|"delegation_issued / denied / revoked"| BUS
  TF ==>|"agent-event NDJSON"| BUS{{"agent-event bus + Agent Passport"}}
  WX ==> BUS
  Agent -->|"web fetch: MCP tools/call"| BRK["TokenFuse MCP broker: the scopyx key from its vault, the run labelled from the act"]
  BRK -->|"last hop"| SCX["Scopyx: governed web egress"]
  BRK -->|"observed act"| TF
  Agent -.->|"or direct, key in a header"| SCX
  SCX -->|"POST /v1/decide"| WX
  SCX ==>|"web_fetch / web_blocked"| BUS
  ENG["Engram: memory"] -->|"reflect via base_url"| TF
  ENG ==> BUS
  BUS ==> IDX["Idryx: identity graph, detectors, Agent-BOM"]
  IDX ==>|"identity_finding"| BUS
  BUS ==> QX["Qryx: crypto / PQC, passport + hash-chain scan"]
  QX ==>|"crypto events"| BUS
  BUS ==> VX["Verdryx: quality / drift"]
  VX ==>|"quality events"| BUS
  VX ==>|"slo_burn: a policy can hold the agent"| WX
  TF -->|"outcome-tagged traces"| VX
  MX["Mockryx: pre-prod safety rehearsal"] -->|"hostile scenarios"| TF
  MX ==>|"sim events"| BUS
  BILL[("cloud, SaaS and model bills")] --> CC["CostCrew: the bill, worked by a crew of agents"]
  CC ==>|"spend_spike / budget_threshold / crew moves"| BUS
  BUS ==> TRX["Trailryx: the record plane, sealed and packed"]
  BUS ==> HX["reads the log, mails you (heraldyx)"]
  HX -->|"one mail, a view and never an action"| OPS["your mailbox"]
  HX ==>|"alert_sent"| HJ[("heraldyx's own hash-chained journal, not this bus")]
  YOU(["you, in a browser over your own tunnel"]) --> GX[["Genaryx: the console over all of it"]]
  GX -->|"commands: the kill, an approval, a policy"| CL
  GX -->|"signed commands"| WX
  GX ==>|"console_command"| BUS
  GX -.->|"reads it"| IDX
  GX -.->|"reads it"| QX
  GX -.->|"reads it"| VX
  GX -.->|"reads it"| MX
  GX -.->|"reads it"| ENG
  GX -.->|"reads it"| SCX
  GX -.->|"reads it"| CC
  TFP["terraform-provider-taipan"] -->|"budgets + passports as code"| CL
  ASG[["agent-stack-go: shared Go contract"]] -.->|imported by| IDX
  ASG -.->|imported by| WX
  ASG -.->|imported by| MX
  ASG -.->|imported by| TFP
  ASG -.->|imported by| HX
  ASG -.->|imported by| QX
  SPEC[["agent-passport: the spec"]] -.->|governs| BUS
```

- **Consumes**: agent-event NDJSON from every bus producer (**TokenFuse**, **Wardryx**,
  **Mockryx**, **Verdryx**, **scopyx**) and Agent Passports, both via **agent-stack-go**.
- **Produces**: the identity graph, detector findings (`runaway_agent`, `attestation_missing`, `bom_incomplete`), and an Agent-BOM (CycloneDX).
- **Talks to**: **TokenFuse**, **Wardryx**, **Mockryx**, **Verdryx**, **scopyx** (event sources), **agent-passport** (identity schema it validates against); imports **agent-stack-go**.

The full stack is TokenFuse (spend), Wardryx (policy), Vouchryx (delegation), Engram (memory), Idryx (access), Qryx (crypto), Verdryx (quality), Mockryx (pre-prod), scopyx (governed web egress), CostCrew (the bill), Trailryx (the record) and heraldyx (the mail out), on the shared Agent Passport + agent-event contract (agent-stack-go / agent-passport), configured via terraform-provider-taipan and driven from Genaryx, the console over all of it.

Run the whole open stack locally with one command via [**stack-up**](https://github.com/TAIPANBOX/stack-up); the stack's home on the web is [**it-rat.com**](https://it-rat.com).

## Live infrastructure validation

Before any public launch, Idryx was run against a real Postgres 16 backend and real agent-fleet event
data: the integration tests passed (VALIDATION.md has the run), the delegation-chain backfill migration is correct and idempotent,
and the full detector suite fires correctly off Postgres-backed state.

![Idryx identity/access dashboard: agent fleet spend by non-human identity, 3 detectors fired live, CycloneDX Agent-BOM generated](assets/06-idryx.png)

Full write-up and all numbers: [`VALIDATION.md`](VALIDATION.md).



### Running it on a Kubernetes cluster

The whole stack was deployed as a five-node k3s cluster on Hetzner, AWS and GCP
between 25 and 27 July 2026 (six clusters, all destroyed afterwards). The
manifests, the traps and the evidence are public in
[stack-k8s](https://github.com/TAIPANBOX/stack-k8s). Idryx is one of the few components that **is** an ordinary
Deployment plus Service (port 8081), and it is also the reason the cluster
needs shared storage at all. It builds its graph by READING the event log the
other planes append to (`--load tokenfuse:<file>`, mounted read-only), so on
one machine that coupling is invisible and on Kubernetes it becomes a
ReadWriteMany claim. That claim turned out to be the single largest price
difference between the clouds: a 5 GiB shared event log costs USD 1.80/month
on EFS and USD 194.56/month on Filestore, which bills a whole TiB (both prices are from the July 2026 deployment and have not been re-checked since). It also
runs a nightly `identity-sweep` CronJob (04:42).

To be clear about scope: those runs verified the deployment shape and the
service coming up correctly on three clouds. They did not drive the detectors at scale: the graph was populated
from a seeded fleet, not from a production estate. The detector evidence in
this file is still the one to read.

---

## What it does

1. **Ingest** - read-only connectors to IdPs (Okta, Entra ID), clouds (AWS
   CloudTrail and IAM, GCP IAM, Azure), network egress, agent and MCP
   inventories, and the agent-event bus, normalized into one model.
2. **Graph** - every identity type and its permissions, events, owners, and
   delegation chains in a single identity / access graph.
3. **Baseline + detection** - per-identity normal behavior; deterministic
   detection of anomalies and excessive privilege (ITDR, NHI, least-privilege).
4. **Remediation** - least-privilege recommendations and credential rotation
   (cloud secrets and agent tokens), delivered as PRs and alerts (SIEM / Slack / OTLP).

idryx is a complete MVP for detection and remediation and has passed a security
self-review (see [`SECURITY.md`](SECURITY.md)). A first eBPF network-behavior
layer has shipped since (the eBPF sensor, a kprobe on `__sys_connect_file`, and its
`unmanaged_egress` detector). Beaconing shipped, and corroborating a claimed
identity against the graph has begun: `unrouted_egress` reads the web-egress
plane's own journal to decide whether a claim names an agent that plane
governs, and judges its direct connections against that. JA3/JA4 and DNS-tunnel
detection are decided against rather than pending, for the same reason: each
needs to read what the application wrote into its socket, the ClientHello in
one case and the DNS query name in the other, and this sensor promises never
to read a payload. Blocking,
`apply`-style enforcement is intentionally out of scope: idryx proposes, it
never mutates.

---

## One graph, every identity

<div align="center">
<img src="docs/identity-graph.png" alt="idryx identity / access graph: node kinds (human, service_account, key, agent, mcp_server) and edge kinds (on_behalf_of delegation chain, owner, has_scope, calls_tool), plus the connectors that populate the graph" width="900">
</div>

Every identity in the graph is one of five node kinds, defined in
[`internal/model/identity.go`](internal/model/identity.go):

| Node kind | Go type | What it is |
|---|---|---|
| `human` | `IdentityHuman` (the zero value) | a person, the default identity type |
| `service_account` | `IdentityServiceAccount` | an IAM user/role, GCP service account, or Azure service principal |
| `key` | `IdentityKey` | an access key or credential |
| `agent` | `IdentityAgent` | an AI agent, carries `OnBehalfOf` and `Runtime` |
| `mcp_server` | `IdentityMCPServer` | an MCP server exposing tools, carries the `Shadow` flag |

Identities are connected by a small set of real edges, resolved by
[`internal/graph`](internal/graph):

| Edge kind | Source field | What it means |
|---|---|---|
| `on_behalf_of` | `Identity.OnBehalfOf` (every chain every source gave, each ordered root-first) | the dynamic delegation chains: who each source says this identity is acting for |
| `owner` | `Identity.Owner` | the human or team accountable for rotating/revoking this identity |
| `has_scope` | `Identity.Permissions[]` | a tool/policy grant, each carrying `Admin` and `Used` flags |
| `calls_tool` | agent `Permissions[].Name` matched against an `mcp_server`'s `Permissions[].Name` | the join `agent_shadow_tool` uses to trace a poisoned tool to the agent that can call it |
| `Parent` | `Identity.Parent` | the agent's *static* provisioning parent (agent-passport SPEC §4.2, an org-chart relationship), distinct from the dynamic `on_behalf_of` chain |

idryx stitches humans, service accounts, keys, and AI agents into a single graph
linked by **ownership** and **`on_behalf_of`** delegation. Resolving those edges
is what lets idryx compute an identity's true blast radius:
`excessive_agency` (OWASP **LLM06**) fires when an AI agent reaches
admin-equivalent permissions **through its delegation chain**, agent -> sub-agent
-> service account -> human. An agent's blast radius is the **union** of what
every identity it can act as may do, and severity rises with delegation depth.

Every distinct chain counts. An inventory that declares one principal and a bus
event that names another are two facts, and so are two events, so an agent that
reaches an admin on the word of any of them is found, in whatever order they were
loaded; the finding names the source. Loading a file again replaces what that
file said before of the agents it names a chain for, which is how a chain is
withdrawn. A file is known by its source and its whole name (`tokenfuse.ndjson`).

An agent the file no longer names **keeps** the chains the file gave it, because a
silence on the bus withdraws nothing. The same goes for its word that the identity
is an agent. In a database an operator withdraws both, for one agent and one file. The last statement takes away
the type as well, where no other file of that source gives it:

```sql
DELETE FROM on_behalf_of WHERE identity_id = 'agent://acme.example/planner' AND source = 'tokenfuse' AND stream = 'tokenfuse.ndjson';
DELETE FROM on_behalf_of_cut WHERE identity_id = 'agent://acme.example/planner' AND source = 'tokenfuse' AND stream = 'tokenfuse.ndjson';
DELETE FROM called_agent_by WHERE identity_id = 'agent://acme.example/planner' AND source = 'tokenfuse' AND stream = 'tokenfuse.ndjson';
UPDATE identities SET type = '', source = '', declared_source = '' WHERE id = 'agent://acme.example/planner' AND source = 'tokenfuse' AND NOT EXISTS (SELECT 1 FROM called_agent_by c WHERE c.identity_id = identities.id AND c.source = identities.source);
```

**Delegation depth** is the number of principals on the longest line of
delegation from the agent. A line goes from an identity to the immediate principal
of one of its chains, along that chain, and at any principal on into that one's
own chains; principals that act for one another in a cycle are all counted, once.
Several sources that name one principal each add one level, not several.

One walk, `graph.Delegations` (cycle-safe), gives the chain, the depth and the
blast radius (the de-duplicated union of every permission reachable through the
chains) to `excessive_agency`, `runaway_agent`, the Agent-BOM, and the dashboard's
delegation view, which asks `/api/delegation?identity=<id>`.

In `/api/identities`, `agent` is true for every identity some source calls an
agent, whatever its `type`: the agent detectors and the Agent-BOM go by it.
`source_shown` is `source` in a form that is safe to draw. `on_behalf_of` is the **union** of every principal any
source named, root first. With more than one chain it is a list and not a chain,
so do not draw arrows through it. `on_behalf_of_by_source` holds the chains: one
entry each, with its `principals`, the `source` as it was written (empty where a
database recorded none), the bus file as `stream`, `undeclared` where it applies,
and `shown`, the source in a form that is safe to draw. `on_behalf_of_order_lost`
names the sources with a chain whose order idryx did not keep: one of more than 32
entries, or one past 64 distinct ones in a file. Every principal in it is there, as
a chain of one, so who the agent reaches, its admins and its blast radius are
exact, and the findings say that the depth is at least what they show.

### Agent identities and the Agent Passport

Agents and the humans in their delegation chain share one identifier scheme,
`agent://` and `user://` URIs, across two complementary connectors that both
speak the [agent-passport](https://github.com/TAIPANBOX/agent-passport) spec:

- **Agent Passport documents** (`--passports <dir-or-glob>`) - one small, static
  JSON file per agent: `owner`, `runtime`, `parent`, `attestation.method`
  (`none` / `oidc` / `spiffe-svid` / `enclave-key` / `mtls-cert`), and the LLM
  providers/models it declares using (`models`, SPEC §4.5, mapped to
  `Identity.DeclaredModels`). Capture-only metadata, layered onto whichever
  graph a `--source`, `--load`, or `--db` already built.
- **Agent-event bus behavioral events** (`--source tokenfuse|wardryx|mockryx|verdryx|scopyx`
  / `--load tokenfuse:` / `wardryx:` / `mockryx:` / `verdryx:` / `scopyx:<path|glob>`): NDJSON
  `taipanbox.dev/agent-event` envelopes (the reader checks the required fields, not the schema string; the registry defines v0.1, v0.2, v0.3 and v1.0), the shared wire
  format every producer on the bus writes: **TokenFuse** (spend), **Wardryx**
  (policy), **Mockryx** (pre-prod rehearsal), **Verdryx** (quality/drift),
  **scopyx** (web egress: one event per fetch and one per refusal), and any
  future emitter. Agent/human identities come from `agent_id`/`on_behalf_of`;
  each event carries its producer's own `source` field verbatim, so a Wardryx
  policy event and a TokenFuse spend event on the same agent are never confused
  with one another. Known TokenFuse event types (`budget_exhausted`,
  `sustained_loop`, `spend_spike`, `fanout_explosion`, `breaker_tripped`,
  `dlp_block`, `taint_block`, `mcp_drift`) and scopyx's two (`web_fetch`,
  `web_blocked`, which `unrouted_egress` reads) map to named constants; any
  other type, from any producer, is tolerated generically. Each ingest says on
  stderr which event types and which sources no detector reads: they are
  ingested as they are, and the line says so rather than calling them unknown.
  Every such stream is checked against the SPEC 6.5 `prev_hash` integrity
  chain on ingest, through `agent-stack-go`'s own `event.VerifyChain`, and
  the verdict goes to stderr: chain intact, chain broken at these lines, or
  no chain present at all. The three are stated separately because "the log
  verified" and "nobody looked" are different facts. A break is reported and
  never fatal: the events are still ingested, since a tool that discards a
  log because the log shows evidence of tampering can be silenced by
  tampering with it.

Three detectors read this agent-governance state directly: `attestation_missing`
(fires on standing privilege alone, a privileged/admin agent with no
attestation on record), `runaway_agent` (correlates a TokenFuse
spend/runaway incident with everything else idryx knows about that agent:
privilege, delegation depth, attestation, and blast radius), and
`undeclared_llm` (correlates a Passport's declared `models` against observed
LLM egress, flagging an agent that reaches a provider it never declared).

---

## Detectors

<div align="center">
<img src="docs/detectors.png" alt="idryx's 29 deterministic detectors grouped into six colored risk cards: ITDR, stale and orphaned NHI, over-privileged and escalation, excessive agency, shadow AI/MCP and skills, agent governance posture, and least-privilege" width="900">
</div>

Detection is **deterministic** (statistics + rules over the graph); the LLM is
used only as an interface (natural-language queries, explanations) and is
**never in the detection path**. `--privileged` raises severity for sensitive
accounts. The **baseline engine** learns what is normal per identity and
suppresses scoring during a learning period to avoid false positives.

| Detector | Family | Severity | What it flags |
|---|---|---|---|
| `impossible_travel` | ITDR | high, critical if privileged | two successful logins too far apart to be feasible |
| `mfa_fatigue` | ITDR | high, critical if privileged | a burst of MFA challenges in a short window (push-bombing) |
| `new_device` | ITDR | high | a privileged identity logging in from an unseen device |
| `behavior_anomaly` | ITDR | medium, high if privileged | login deviating from the identity's learned baseline (new country / device / active-hour) |
| `stale_nhi` | NHI | medium, high if admin | a service account unused past a 90-day window (or never used) |
| `over_privileged_nhi` | NHI | high | an NHI holding admin-equivalent permissions |
| `orphaned_nhi` | NHI | low | an NHI with no mapped owner (nobody to rotate or revoke it) |
| `privilege_escalation` | NHI | high | an NHI holding a stealthy escalation permission (AWS `iam:PassRole`/`PutRolePolicy`, GCP `actAs`/`getAccessToken`, Azure `roleAssignments/write`) that grants a path to admin without holding admin, matched against what the grant allows (an AWS policy document, a GCP predefined role, an Azure built-in role) rather than what it is called |
| `shared_credential` | NHI | high | an NHI whose credential is used across many distinct IPs, countries, or devices, the signature of a leaked or shared key |
| `excessive_agency` | Agents / AI | high, critical at deeper delegation | an AI agent that reaches admin-equivalent permissions through its delegation chain (OWASP LLM06) |
| `shadow_ai` | Agents / AI | medium, high for NHIs/agents | an identity whose egress reaches a known external LLM API (OpenAI, Anthropic, Gemini, Azure OpenAI, Azure AI Foundry and Vertex AI among them). The cloud model surfaces are providers in their own right rather than spellings of OpenAI and Gemini: the provider id names where the bytes go, and through Azure that is Microsoft, through Vertex it is Google Cloud. Azure resources and Vertex regions are matched in the forms a deployment actually uses, `<resource>.openai.azure.com` and `<region>-aiplatform.googleapis.com` |
| `unmanaged_egress` | Agents / AI | medium, high if the destination is a known LLM API | a real outbound connection observed only via the eBPF sensor (`idryx ebpf-capture`), attributable to a process name and nothing else: no IAM, agent-event, or Passport record for it. A provider address wears its hostname only on port 443: resolvers `connect()` every candidate address while choosing a source address (Go on 53, musl on 65535), and a name lookup is not an API call (SECURITY.md) |
| `beaconing` | Agents / AI | medium, high if the destination is a known LLM API | connections to one destination on a regular cadence, measured as the coefficient of variation of their intervals: the shape of a process checking in on a timer rather than doing work. Cron and metrics agents beacon too, so the finding names the cadence for an operator to match against their own schedules |
| `claimed_agent_unknown` | Agents / AI | high, critical if it also reached a known LLM API | a process that declared itself an `agent://` identity via `AGENT_PASSPORT_ID` (agent-passport SPEC 3.3) which no Passport, IAM record or declared agent-event stream in the graph names (a file nothing declares is named in the finding and does not count): an undeclared agent, or a wrong value. A self-declaration, never proof of identity |
| `claimed_agent_drift` | Agents / AI | high | a process that declared itself an `agent://` identity (SPEC 3.3) reached an LLM provider that agent's Passport does not declare. The finding keeps both readings open: the agent drifted from its own declaration, or something else is using its name |
| `claimed_agent_unattested` | Agents / AI | medium, high if the claimed agent is privileged or holds admin | an agent whose Passport declares its identity is bound to a workload (SPEC §4.3) and whose only runtime carrier in the graph is a process that named itself. The binding is never verified and cannot be: idryx has no connector to an attestation plane and reading a handshake is a payload the sensor promises never to read. What it compares is two facts already in the graph. Only an event whose producer records that it had checked a credential of the agent makes it silent: a token issued by vouchryx, a wardryx decision under the agent's own token, or a tokenfuse event with a `delegation_proof` for the agent. A static key is no proof. A stream is known by the name of its file, so keep each journal writable by its own producer only (see [`SECURITY.md`](SECURITY.md)). It judges nothing unless some agent-event producer feeds that graph, so "nothing established this agent" cannot quietly mean "no bus file was loaded" |
| `unrouted_egress` | Agents / AI | medium, high if the plane had already refused that agent, info for a coverage gap | an agent whose web egress is governed by an enforcement point (`scopyx`, from its own journal) which the eBPF sensor nevertheless saw opening its own connections to public addresses. A governed fetch is performed by the enforcement point's process, so those connections cannot have passed it. Private, loopback and carrier-NAT destinations are not judged (the plane's own address rules refuse those ranges) and model APIs are left to the shadow-AI detectors; both are counted in the finding rather than dropped |
| `shadow_mcp` | Agents / AI | high, critical if high-risk tools exposed | an MCP server in use but absent from the sanctioned registry (OWASP MCP Top 10: Shadow MCP Servers) |
| `agent_shadow_tool` | Agents / AI | high, critical if the shared tool is high-risk | an AI agent whose declared tools are exposed by a shadow MCP server, the path a poisoned tool takes to reach a model |
| `runaway_agent` | Agents / AI | medium base, high at 2 corroborating facts, critical at 3+ | a TokenFuse spend/runaway incident correlated with the agent's privilege, delegation depth, attestation, and blast radius |
| `attestation_missing` | Agents / AI | high | a privileged AI agent whose identity has no attestation on record (agent-passport SPEC §4.3) |
| `bom_incomplete` | Agents / AI | medium | an agent missing the governance-critical fields an Agent-BOM needs: owner, runtime, or attestation |
| `data_exfiltration` | Agents / AI | high, critical at 2x threshold or if privileged/admin | an AI agent accumulating DLP-blocked actions within a 24h window, a repeated attempt to move sensitive data out |
| `tainted_agent` | Agents / AI | high, critical on repeat or if privileged/admin | an AI agent with a taint-tracked action blocked, a traced injection/exfiltration attempt stopped before it landed |
| `mcp_drift` | Agents / AI | high, critical on repeat or if privileged/admin | an MCP server's config or exposed tooling changing under an agent, a supply-chain/config-integrity signal |
| `undeclared_llm` | Agents / AI | high, critical if privileged/admin | an AI agent whose Passport declares which LLM providers/models it uses (agent-passport SPEC §4.5) but whose observed egress reaches a different, undeclared one, declared-vs-observed AI inventory drift |
| `skill_unpinned` | Agents / AI | medium, high if privileged/admin or with a finding of high or above | an AI agent with a skill no review stands behind: not pinned, pinned in part, unreadable, not comparable with the lock, or pinned with a finding of medium or above that no pin answers for. A scan that did not look at everything is a reason too |
| `skill_drift` | Agents / AI | high, critical if privileged/admin or with a finding of high or above | an AI agent with a skill whose bytes are no longer the pinned ones, a reviewed folder changed after its review |
| `least_privilege` | Least-privilege | medium, high for an unused admin grant | granted permissions never exercised, with a revocation recommendation |

`agent_shadow_tool` needs the `agents` and `mcp` sources stitched into one
graph: `idryx detect --load agents:agents.json --load mcp:mcp.json`.
`least_privilege` fires only for identities that have usage data, so sources
without an observed-usage signal produce no false recommendations.

`undeclared_llm` is the declared-vs-observed leg of the three-source AI
inventory: what an agent's Passport **declares** it uses (`--passports`,
`models`, SPEC §4.5) against what network egress **observes** it reaching (an
`egress`-shaped source, or `ebpf-capture`). The third leg, what its source
**code** references, has no agent to attach a finding to, so it lives in the
`ai-inventory` report below and not in a detector. `undeclared_llm` needs both a
`--passports` directory/glob *and* an egress-bearing source in the same graph to
have anything to compare; an agent with no declared models at all is out of
scope for it by design (a fresh, un-declared agent's LLM egress is `shadow_ai`'s
finding, not inventory drift). This is an audit tool for an operator checking
their *own* agents' actual AI usage against what those agents' own passports
say, never an enforcement point: idryx only ever reports the discrepancy.

---

## Architecture

One core (graph + baseline + detection), many connectors on the input. Each
direction, ITDR, NHI, least-privilege, eBPF, agents, is a new connector of the
same core, not a separate product. Data flows **source -> graph -> detectors ->
output**:

```
cmd/idryx/main.go          CLI: detect | serve | load | bom | ai-inventory | remediate | ebpf-capture | version
internal/model               Identity, Event, Permission, Alert, Severity (shared types)
internal/ingest               source connectors -> []model.Event or []model.Identity
internal/ingest/tokenfuse       TokenFuse agent-event NDJSON (identities + events)
internal/ingest/passport        Agent Passport JSON documents (identity enrichment)
internal/ingest/stream          which source a stream file may carry: the source-allowlist table and the IDRYX_STREAMS parser
internal/ebpfcapture         Linux amd64/arm64 eBPF sensor: kprobe on __sys_connect_file -> egress-shaped
                              flows (root/CAP_BPF, see SECURITY.md); feeds internal/ingest's
                              egress connector via idryx ebpf-capture -out + --load egress:
internal/graph                Store (in-memory) + PgStore (Postgres); both satisfy graph.Reader
internal/baseline            per-identity behavioral baseline (Build / NewProfile+Observe / Score)
internal/detect               Detector interface
internal/detect/detectors      the concrete detectors
internal/bom                  Agent-BOM builder + CycloneDX-shaped rendering
internal/remediation          right-sizing + credential-rotation Terraform generation
internal/enforce              opens a GitHub PR from remediation output (git+gh; never applies)
internal/report               human + JSON alert rendering
internal/sink                 Slack + generic webhook + OTLP delivery
internal/server               read-only HTTP dashboard + JSON API
```

Design principles, held as hard rules:
- **Deterministic detection.** Detectors are statistics + rules over the graph.
  The LLM is used only as an interface (natural-language queries,
  explanations); it is never in the detection path, which stays deterministic
  and auditable.
- **Read-only.** idryx observes; it never mutates the IdP or cloud. `remediate`
  proposes Terraform and can open a PR; it never applies.
- **One `graph.Reader`.** Detectors depend on the interface, never the concrete
  `*graph.Store`, so the same detectors run unchanged against the Postgres
  backend.

---

## Stack

One language and four direct dependencies. `make build` produces a single binary that carries the dashboard, the detectors and the eBPF program inside it.

- **Core, ingest, baseline, detection, remediation:** Go 1.27. Detection is Go rather than a separate analytics runtime on purpose: it is statistics and rules over the graph, it has to stay deterministic, and somebody eventually has to defend a finding by reading the code that made it.
- **eBPF sensor:** one C program (`internal/ebpfcapture/bpf/connect.c`) on a kprobe on `__sys_connect_file`, compiled with `bpf2go` and embedded as an object in the binary, driven from Go through `cilium/ebpf`. Linux only, on amd64 and arm64, and the only non-Go source in the repository.
- **Graph:** in-memory by default, Postgres (`pgx/v5`, embedded `schema.sql`, additive `IF NOT EXISTS` migrations) as the alternative. Both satisfy the same `graph.Reader`, so detectors run unchanged against either. Delegation chains are walked in Go (`graph.WalkDelegationChain`, cycle-safe), not in SQL.
- **API and dashboard:** Go `net/http`, a JSON API and one self-contained `html/template` page. No frontend build step, no CDN, no framework.
- **Dependencies:** `cilium/ebpf`, `pgx/v5`, `golang.org/x/sys`, and `agent-stack-go` for the shared wire types. That is the entire list of direct dependencies.
- **License:** Apache-2.0, fully open source. There are no paid Idryx tiers: like the rest of the open TAIPANBOX stack, everything in this repo is free to self-host.

---

## Install

Prebuilt binaries (Linux, macOS, Windows) are published on the
[Releases page](https://github.com/TAIPANBOX/idryx/releases) for every `v*` tag,
with a `SHA256SUMS` file for verification:

**The asset names carry no version**, so `releases/latest/download/<name>` is a
permanent address for the current build. You never look up a version number,
and a link to one of these does not rot.

```sh
P=$(uname -s | tr A-Z a-z)_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
U=https://github.com/TAIPANBOX/idryx/releases/latest/download

curl -fsSLO $U/idryx_$P.tar.gz
curl -fsSLO $U/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing

tar -xzf idryx_$P.tar.gz
./idryx_$P/idryx version
```

The version is still there, in the binary rather than in the filename:
`idryx version` prints the tag it was built from. That is the harder of the two
places to fake, since anything between us and you can rename a file.

Or build from source (Go 1.27+):

```sh
make build   # -> ./bin/idryx
```

### The two paths give the same bytes, and you can check that

Downloading the binary and building it yourself are not a choice between trust
and effort. **They produce an identical file**, so you can take the fast path and
still have somebody verify it afterwards.

```sh
# ours: the latest release, at an address that never changes
mkdir -p /tmp/verify && cd /tmp/verify
curl -fsSLO https://github.com/TAIPANBOX/idryx/releases/latest/download/idryx_darwin_arm64.tar.gz
tar -xzf idryx_darwin_arm64.tar.gz
TAG=$(./idryx_darwin_arm64/idryx version | awk '{print $2}')     # what those bytes claim to be

# yours, from a clean tree at exactly that tag
cd /path/to/your/idryx
git checkout "$TAG"
git status --porcelain      # must print nothing at all
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath \
  -ldflags "-s -w -X main.version=$TAG" -o /tmp/verify/mine ./cmd/idryx

sha256sum /tmp/verify/mine /tmp/verify/idryx_darwin_arm64/idryx
# macOS ships shasum -a 256 rather than sha256sum, and this example builds for
# darwin, so that is probably the one you want
```

Two identical digests, and note what the recipe does NOT contain: a version
number. It reads the tag out of the binary it is checking, so the instruction
cannot go stale and the check is stronger for it, since a build that lies about
its own version now fails the comparison it invited.

**Build from a clean tree, and do not unpack our archive inside it.** Go stamps
`vcs.modified` into the binary, and **one untracked file anywhere in the
checkout flips it to true**, which changes the bytes. The release is built from
a clean CI checkout, so it carries `vcs.modified=false`. Unpacking the download
into the repository before building is enough to break the comparison on its
own. `git status --porcelain` is in the recipe for that reason and is not
decoration.

**The same trap has a second door.** Building from a `git archive` extraction or
a detached `git worktree` leaves Go unable to read the VCS at all, so it records
the module as `(devel)` rather than the tag. Both doors lead to a binary that
legitimately differs from the release, and the difference looks enormous because
a version string one byte shorter shifts everything after it. It is one field,
not a different program.

**Compare the binaries, not the archives.** `SHA256SUMS` on the release page
lists the `.tar.gz` and `.zip` files, and it answers a different question: did
your download arrive intact. It cannot answer this one, because `tar` and
`gzip` stamp times into the archive, so the archive is not reproducible even
when every byte of the binary inside it is.

Measured on 5 August 2026 against the real published artifact:
`idryx_v0.3.0_darwin_arm64` from the Releases page (v0.3.0 was the last release whose asset names carried a version), built on a Linux runner
cross-compiling to darwin/arm64, and a local build of that tag on macOS are both

```
8c968574341f48775e898770e98cb586b620101668b86edec24428612e979a80
```

Three flags make that work, `CGO_ENABLED=0`, `-trimpath` and `-s -w`, and losing
any one would break it **silently**: the build would still succeed and only
somebody trying to verify us would find out. CI therefore builds the same source
in two directories of different lengths on every push and refuses if a byte
differs (`scripts/reproducible-build.sh`).

**Check it out, do not export it.** Building from a `git archive` extraction or
a detached `git worktree` leaves Go unable to read the VCS, so it stamps no
revision and records the module as `(devel)` rather than `v0.3.0`. That binary
genuinely differs from the release, and the difference looks enormous because a
version string one byte shorter shifts everything after it. It is one field, not
a different program.

A different Go version will not reproduce these bytes either. `go.mod` pins the
toolchain, and a digest is only meaningful beside the compiler that made it.

> Maintainers: a release is cut automatically by CI on `git tag vX.Y.Z && git push --tags`.

## Verify a download

Every release is signed keyless with Sigstore and carries a build-provenance
attestation and an SBOM. With `cosign` and `gh` installed:

```sh
tag=<tag>
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/TAIPANBOX/idryx/.github/workflows/release.yml@refs/tags/${tag}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify <one downloaded archive> -R TAIPANBOX/idryx
```

The image, published for every `v*` tag (`.github/workflows/release.yml`):

```sh
cosign verify ghcr.io/taipanbox/idryx:<tag> \
  --certificate-identity-regexp '^https://github.com/TAIPANBOX/idryx/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/taipanbox/idryx:<tag> -R TAIPANBOX/idryx
```

Releases before the tag that first carries these have none of this; the tags say so.

## Quick start

```sh
make build

# detect: run detectors, print or deliver alerts
./bin/idryx detect <log.json>                       # human-readable report
./bin/idryx detect --format json <log.json>         # JSON alerts
./bin/idryx detect --source aws_iam <log.json>      # okta|entra|cloudtrail|egress|aws_iam|gcp_iam|azure|agents|mcp|tokenfuse|wardryx|mockryx|verdryx|scopyx
./bin/idryx detect --privileged alice@x.com ...     # mark privileged accounts (also applies with --db)
./bin/idryx detect --slack <url> <log.json>         # deliver alerts to Slack
./bin/idryx detect --webhook <url> <log.json>       # deliver alerts to a SIEM/SOAR
IDRYX_OTLP_ENDPOINT=<url> ./bin/idryx detect ...    # deliver alerts as OTLP/HTTP trace spans
IDRYX_EVENTS=<file> IDRYX_TRUST_DOMAIN=acme.example ./bin/idryx detect ...  # write findings to the agent-event journal (the domain is required with the path)
./bin/idryx detect --every 24h <log.json>             # stay up and run again every day, each finding delivered once
./bin/idryx detect --min-severity critical ...      # delivery threshold (default high)

# least-privilege: enrich inventory with observed usage to flag unused grants
./bin/idryx detect --source aws_iam --cloudtrail ct.json iam.json    # mark used AWS permissions
./bin/idryx detect --source gcp_iam --gcp-audit  audit.json iam.json # mark used GCP roles
./bin/idryx detect --load aws_iam:iam.json --cloudtrail ct.json      # same enrichment in --load mode
# --cloudtrail/--gcp-audit with no aws_iam/gcp_iam source in the run (including
# --db, where enrichment happens at load time) is an error, not a silent no-op.

# agent identities: TokenFuse events + Passport enrichment (owner/runtime/parent/attestation)
./bin/idryx detect --source tokenfuse --passports ./passports tokenfuse.ndjson
./bin/idryx detect --load tokenfuse:tokenfuse.ndjson --passports "passports/*.json"

# whole agent-event bus: stitch every producer into one graph
./bin/idryx detect --load tokenfuse:tokenfuse.ndjson --load wardryx:wardryx.ndjson \
  --load mockryx:mockryx.ndjson --load verdryx:verdryx.ndjson --load scopyx:scopyx.ndjson

# a bus file is read as the source it claims only if its name says it may carry
# that source (see "What a bus file may carry" below)

# unrouted_egress: the web-egress plane's journal beside what the sensor saw
./bin/idryx detect --load scopyx:scopyx.ndjson --load egress:captured.json

# bom: Agent-BOM, a CycloneDX-shaped inventory of every agent identity
./bin/idryx bom <log.json>                          # JSON (CycloneDX-shaped), the default
./bin/idryx bom --format human <log.json>           # human-readable

# where this estate uses AI models, and where the three sources disagree
./bin/idryx ai-inventory --load agents:a.json --load egress:e.json \
  --passports ./passports --code-scan qryx-ai-inventory.json
./bin/idryx ai-inventory --format json ...           # for another program

./bin/idryx remediate --source aws_iam iam.json     # right-size + rotate stale credentials
./bin/idryx remediate --source agents agents.json   # right-size tools + rotate agent tokens
./bin/idryx remediate --source aws_iam --out ./tf iam.json  # write .tf artifacts + manifest.json (read-only)
./bin/idryx remediate --save-db "$DSN" iam.json     # persist recommendations into Postgres
./bin/idryx remediate --open-pr --repo ../iac iam.json  # open a GitHub PR with the .tf (git+gh; never applies)

# risk: one level for each agent, with its reasons and what was not read
./bin/idryx risk --load agents:testdata/demo_agents.json --load mcp:testdata/demo_mcp.json --load tokenfuse:testdata/tokenfuse.ndjson

# serve: read-only web dashboard + JSON API
./bin/idryx serve <log.json>                        # dashboard on 127.0.0.1:8080 (loopback only by default)
./bin/idryx serve --addr :9000 <log.json>           # wider bind, explicit opt-in (warns loudly: see SECURITY.md)

# load: persist a log into a Postgres graph, then read from it
./bin/idryx load --db "$DSN" <log.json>             # ingest into Postgres
./bin/idryx detect --db "$DSN"                      # detect from the DB
./bin/idryx serve  --db "$DSN"                      # dashboard from the DB

# ebpf-capture: Linux 5.7 or later, root (or CAP_BPF+CAP_PERFMON), see SECURITY.md
sudo ./bin/idryx ebpf-capture -duration 30s -out captured.json  # live-capture outbound connections
./bin/idryx detect --load egress:captured.json                  # same pipeline every other source uses
```

Run against the bundled fixtures:

```sh
make detect    # ITDR detectors over the event fixtures
make nhi       # NHI + agent + shadow-ai detectors over the inventory fixtures
make remediate # least-privilege + credential-rotation snippets over the inventory fixtures
make serve     # then open http://localhost:8080
```

---

### One risk level per agent

`idryx risk` takes the source flags of `detect` and gives every agent one level, with the findings behind it and what could not be read. `--format json` writes the document `idryx.risk/v1`. It sends nothing to any sink.

| Level | Means |
|---|---|
| `critical` | a critical finding, or a high finding of the class `behaviour` together with a high finding of another class |
| `high` | the worst finding is high |
| `elevated` | the worst finding is medium |
| `unknown` | no reason found, and not every needed plane was read or saw this agent, or a finding at medium or above stands about a claim of its name |
| `baseline` | no rule fired on the agent or on a claim of its name, and every needed plane was read and saw this agent. It does not say the agent is safe |

A level judges nothing of its own: it is made of the findings of the detectors and of what was read. Low and info findings are shown as notes. Every detector has a class (`behaviour`, `reach`, `binding`, `supply`) and the planes it is silent without (`internal/risk/classes.go`).

A finding about a `claimed:` subject never raises the level of the agent it names, since anybody could otherwise push another agent up by using its name. At medium or above it does take `baseline` away: the agent is `unknown`, with the reason `claimed:<detector>:<severity>`. A subject that has findings and no level (a claim, an MCP server, a service account) is listed at the end, in `no_level`, with detectors and severities only.

**Planes.** Six kinds of evidence a level waits for:

| Plane | Sources | An agent is seen by it when |
|---|---|---|
| `registry` | `agents`, `--passports` | an inventory or a Passport describes it |
| `permissions` | `agents`, `aws_iam`, `gcp_iam`, `azure` | one of them describes it |
| `spend_firewall` | the `tokenfuse` journals, one of a gateway among them | an event of TokenFuse names it, not older than 30 days |
| `egress` | `egress` (also what `ebpf-capture` writes), with the `scopyx` journal beside it | a flow of its own, not older than 30 days |
| `mcp` | `mcp` | the plane has no word on single agents |
| `skills` | `skills` | a report of the latest load names it, and every scan of it there looked at everything and is not older than 30 days |

`sign_in` (`okta`, `entra`, `cloudtrail`) is printed as a seventh row with its own state, `not_waited_for` when none was loaded, and no level waits for it. An agent the sensor never saw while its egress was recorded (`unrouted_egress` at info) counts as not observed in `egress`.

**When a plane is read.** A source of it was loaded, and every FILE that was loaded for it

- gave at least one record and refused none (for `skills` a report that names no agent, or is older than the one held for its agent, counts as refused; records dated more than an hour ahead of this clock count as refused, and no detector with a window counts them);
- was loaded in the last 48 hours, which is about `--db`: in files mode a file is as fresh as the run;
- for a journal, holds a record from the last 48 hours. The output prints how old the newest one is.

Anything else makes the plane `not_read` or `stale`, with the file named. Where the level is `elevated` or higher and a plane is missing, the level is a lower bound and says `at_least`.

**Which journals.** A plane prints the journals it was read from, since one source can be several streams. A detector whose own journal was not among them is named under a plane that is read: `mcp_drift` needs `tokenfuse-mcp.ndjson`, `runaway_agent` needs `tokenfuse-cloud.ndjson` and `unrouted_egress` needs the `scopyx` journal. Neither of the first two alone, nor the `scopyx` journal alone, makes its plane read.

**A journal known to be quiet.** `--quiet tokenfuse-mcp.ndjson` (or `IDRYX_RISK_QUIET`) says that this journal may be empty or hold nothing new. It takes the file name, prints the file as declared quiet, still counts what the file refused, and needs another journal of the plane that is sound.

**Planes you do not run.** `--planes registry,permissions,spend_firewall` (or `IDRYX_RISK_PLANES`; `all` for the six) names the planes that count. The others are `declared_out`: they make no agent unknown, and every output lists them with the detectors that could not answer.
A plane that is read and has nothing to say is not told from one that broke, so an estate with no MCP server declares `mcp` out: its valid and empty inventory is `not_read`.
`skills` is required like the other five. **If you do not scan your agents' skills, no agent is `baseline` until you say so**: run `idryx risk --planes registry,permissions,spend_firewall,egress,mcp ...` (the same for `serve`, or `IDRYX_RISK_PLANES=registry,permissions,spend_firewall,egress,mcp`), and every level is the one those five give.
While `skills` counts, an agent no report names is `unknown`, one that has no skills included.
The network sensor names a process and not an agent (`claimed:`), so an estate whose only flows are the sensor's declares `egress` out, or loads a flow log that carries agent ids.

**What an inventory has to carry.** An AWS export with no `Policies` section gives the names of the managed policies and not their actions, and it is read as a whole one: export with `get-account-authorization-details`. An inventory record with no id, or with a policy that does not decode, is refused and counted, and stderr says how many.

**Over `--db`**, `idryx load` records what each file gave and whom each inventory described. A file is known by its absolute path.

- A load marks its file as not read before it writes anything and records what it gave after the data is in. So a load that ends half way leaves the plane `not_read` until the file is loaded again.
- A load waits up to five minutes for another of the same source, then stops with an error and has written nothing.
- A file on the bus is on record under a source its stream may carry, or the one you named with `--source`, never under a name taken from the file alone. A bus file called `agents.ndjson` touches no inventory.
- The latest load of an inventory is that inventory: it replaces every other file of its source, so a dated export does not leave yesterday's to vouch for an agent it no longer lists. An estate with two AWS accounts gives one file for both.
- A journal replaces a file of the same name in another directory if that one was read whole. A journal of another name is another stream and stays beside it.
- A stream you stopped loading stays `stale` and keeps its plane from being read. So does a short one you replaced. `DELETE FROM coverage_loads WHERE file = '/var/log/idryx/tokenfuse-openai.ndjson';` takes it out.
- A database filled by an earlier release has no such record, so load every source again. Events stored before idryx kept the source of an event have none, and one of type `egress` among them is taken for the flow log's; they leave the evidence once they are 30 days old.
- One database is one environment: a level goes by everything the database holds.

**Reading the reasons.** Each has the time its finding ends (`until`), or stands until the record changes. A severity can fall before that: a detector that grades by how many events are in its window grades lower as they leave it. An agent known by two ids is two rows, since nothing in the graph says they are one; give it one id in the sources.

**In `idryx serve`.** `GET /api/risk` gives the document of `idryx risk --format json`, byte for byte but for the time, on the same sources and the same settings. `serve` takes `--planes` and `--quiet`, and `IDRYX_RISK_PLANES` and `IDRYX_RISK_QUIET`, as `risk` does; a flag stands over the environment.

- An unknown plane ends the start. A quiet journal that is not there yet does not, since a service makes its own at its first event: `serve` says once that it was not read.
- The document is computed at most once a minute for one reading of the sources, and `computed_at` says when.
- Levels go by what was read. Where `serve` keeps the last good graph because a source cannot be read, and with `--db` or `--refresh 0`, which read once, the evidence ages: after 48 hours its planes are `stale` and no agent is `baseline`.
- `no_level` can name a person, as `/api/identities` and `/api/alerts` do. The route has no authentication, like the others: see SECURITY.md.

The dashboard shows the level beside each agent and, when one is opened, its reasons, what was not read and why. `unknown` has a dashed frame of its own, and an agent whose level did not come is `level not reported`, never `baseline`. A subject with no level is shown without one, and its findings are in the alert feed.

**On the event bus.** With `IDRYX_RISK_EVENTS=<dir>/idryx-risk.ndjson` and `IDRYX_TRUST_DOMAIN`, `serve` writes `agent_risk` (agent-passport SPEC 6.2). Without the setting it writes nothing.

- **When.** A record is written when the level or the set of its reasons changes, up or down, with the previous level; and once more, marked `refresh`, when the last one is over a day old. The journal itself is what `serve` goes by, so a restart repeats nothing, a record that could not be written is written later, and a rotated journal is written anew.
- **What.** Levels, detectors, severities and planes. No summary, no person, and no level for people.
- **Who.** An agent the envelope cannot name, such as an IAM role, is counted on stderr and stands in `/api/risk` only. Nothing is written about an agent that is gone: a consumer reads a record older than 48 hours as `unknown`.
- **One writer.** The file has this one name and `serve` holds a lock on it. A second `serve` says that another process writes it and takes over when that one ends (on Windows, keeping one process a journal is yours). `detect` refuses the file, and `serve` never writes the one `IDRYX_EVENTS` names.
- **Faults.** A wrong name, a missing trust domain, `--db` and `--refresh 0` end the start. A journal that cannot be written does not stop `serve`: it is said on stderr when it begins and when it ends. idryx does not make the file in a directory another user owns: create it there first.
- **Chained.** Each record carries the `prev_hash` of the line before it (agent-passport SPEC 6.5), through a restart of `serve`. A new or rotated file starts a chain, and so does the record after a cut line. The findings journal of `detect` (`IDRYX_EVENTS`) is chained the same way. `detect` reads its journal before it appends, so the file has to be readable to it as well as writable, on a filesystem that has `flock`; otherwise `detect` ends at start.
- Read back with the bus (`--load 'tokenfuse:<dir>/*.ndjson'`), these records are counted and not ingested.

### Running detect on an interval

`idryx detect --every 24h ...` stays up and runs detect again and again. The interval is from `10m` to `168h`; `0`, or the flag left out, is one pass, and anything else is refused at start. The first pass runs at once, the next ones at the interval counted from the start of the one before. Two passes never run at once: a pass longer than the interval delays the next, which then starts at once.

**What is read again each pass**, so it cannot go stale: the input file, every `--load` file and glob, `--cloudtrail`, `--gcp-audit`, `--passports`, the file named by `--webhook-header-file` (or `IDRYX_WEBHOOK_HEADER_FILE`), so a rotated credential is picked up, and the event journal, which is opened for each pass, so a rotated or removed one is replaced. With `--db` each pass opens a new connection and reads the graph as it is then, so a connection that died costs at most one pass; one read is bounded at an hour. **What is fixed for the life of the process:** the flags and the environment (`--privileged`, `--slack`, `--webhook`, `--webhook-header`, `IDRYX_STREAMS`, `IDRYX_OTLP_ENDPOINT`, `IDRYX_EVENTS`, `IDRYX_TRUST_DOMAIN`) and the system's certificate roots; restart to change them.

**The other flags.** `--format human|json` prints the whole report of each pass to stdout, delivered or not; with `json` that is one array per pass, one after another. `--min-severity` applies to the sinks as before. There is no flag that changes the exit code of a run with `--every`: a failed delivery is retried, not turned into exit 3.

**Delivery.** Each finding goes to each sink once in the life of the process. A sink that failed gets it again with the next pass, and only that sink. A finding that a pass no longer finds is forgotten, so if it comes back it is delivered again; a finding whose severity rose is delivered again. Two findings are the same one when detector, identity and summary agree, leaving out the figures that move (how often, days ago, an interval, how many addresses). Any other set a summary counts and does not name in full (admins, sources, permissions, countries, devices) is part of the finding, so the finding is delivered again when a member is added, replaced or gone. One more address is not delivered again while the finding lasts: read the current count with a run of `detect` without `--every`. For `mfa_fatigue`, `new_device`, `behavior_anomaly` and `impossible_travel` the time of the event is part of the finding as well. What has been delivered is held in memory, so a restarted process delivers everything once more.

**Failures and stopping.** A pass that fails says why on stderr and the next one tries again, a first pass against a database that is not up yet included. What no later pass could mend ends the run at start: a bad flag or source name, a `--db` string or a sink address that does not parse, an unreadable header file, a journal that cannot be opened, or an input that is a pipe or a terminal and could be read only once. A file that does not exist yet is not such a thing. `SIGINT` and `SIGTERM` end the process with exit 0; a pass in progress has eight seconds to finish, and no journal line is left half written.

The journal named by `IDRYX_EVENTS` takes `identity_finding` events only, and should have this process as its one writer.

### What a bus file may carry

The agent-event bus is one directory with one NDJSON file per writer, and every
plane can append to every file, so the `source` inside a line is not proof of who
wrote it. idryx ingests an event as the source it claims only when the file it
was read from may carry that source. By convention `tokenfuse.ndjson` carries
`tokenfuse`, `wardryx.ndjson` carries `wardryx`, and so on for every source the
agent-passport registry lists; `tokenfuse-cloud.ndjson` and
`tokenfuse-mcp.ndjson` (the control plane's and the MCP broker's own files) carry
`tokenfuse`, and so does `tokenfuse-openai.ndjson` (a second gateway on the OpenAI
wire, which keeps its own file). `demo.ndjson` (what `taipan demo` writes, with lines from six
planes) is not built in, because any co-tenant could create it: declare it with
`IDRYX_STREAMS=demo=tokenfuse|wardryx|engram|qryx|verdryx|mockryx` when you load
the demo. A line that claims anything else is not put in the graph: no
identity, no event, and a stderr line says how many and which file claimed what.
It never stops the load. A file whose name nothing declares is ingested when its
lines claim the file's own name, and stderr names the stream. The names of what
is not read from the bus (`okta`, `entra`, `cloudtrail`, `egress`, `aws_iam`,
`gcp_iam`, `azure`, `agents`, `mcp`, `passport`) are never accepted in a bus file,
declared or not.

If your files are laid out differently, say what each may carry:

```bash
IDRYX_STREAMS='events=tokenfuse|wardryx,mixed=engram|qryx' idryx detect --load tokenfuse:events.ndjson
```

A declaration adds to what a file may carry and never removes from it. A
malformed one refuses the load and names the variable.

## What works today

A CLI that ingests an identity log or inventory, normalizes it into an identity
graph, builds per-identity behavioral baselines, resolves delegation chains, and
runs deterministic detectors.

**Source connectors**

| Connector | Kind | What it reads |
| --- | --- | --- |
| `okta` | events | Okta System Log |
| `entra` | events | Microsoft Entra ID sign-in log |
| `cloudtrail` | events | AWS CloudTrail (ConsoleLogin + API activity) |
| `egress` | events | generic network-egress (identity -> destination host; VPC flow / proxy / CASB, or idryx's own `ebpf-capture` sensor, see below) |
| `aws_iam` | NHI inventory | IAM users/roles as service accounts, with permissions, owner tags, last-used, and the actions each grant actually allows, read out of inline policy documents and the default version of each customer-managed policy (optional CloudTrail usage enrichment via `--cloudtrail`) |
| `gcp_iam` | NHI inventory | GCP service accounts + project IAM policy, with roles, owner hints, and the escalation permissions each predefined role is known to contain (optional Cloud Audit Log usage enrichment via `--gcp-audit`) |
| `azure` | NHI inventory | Azure AD service principals + role assignments, with owners, credential expiry, and the escalation actions each built-in role definition contains |
| `agents` | agent inventory | AI agents with runtime, tools/scopes, used tools, and the identity each acts `on_behalf_of` |
| `mcp` | MCP inventory | MCP servers and their exposed tools, checked against the sanctioned registry to surface shadow servers |
| `skills` | skill inventory | the reports of `tokenfuse skill-scan` (`tokenfuse.skill-scan/v1`): each agent's skills with the digest, the state of the pin and the worst finding. One file, a directory or a glob, given once; see "The skills of an agent" below |
| `tokenfuse` / `wardryx` / `mockryx` / `verdryx` / `scopyx` | agent identities + behavioral events | NDJSON [agent-passport](https://github.com/TAIPANBOX/agent-passport) `taipanbox.dev/agent-event` envelopes (the reader checks the required fields, not the schema string; one file or a glob via `--load tokenfuse:`/`wardryx:`/`mockryx:`/`verdryx:`/`scopyx:path/*.ndjson`), one connector shared by every bus producer |
| `--passports <dir-or-glob>` | agent identity enrichment | static [agent-passport](https://github.com/TAIPANBOX/agent-passport) `taipanbox.dev/agent-passport/v0.1` or `v1.0` JSON documents, one per agent, layered onto whichever source/`--load`/`--db` built the graph, in any order of loading: its owner, runtime, parent and attestation come before an inventory's |

**Detectors** - see the [Detectors](#detectors) table above: 29 detectors across
ITDR, NHI, agents/AI, and least-privilege.

**Baseline engine** (`internal/baseline`) - learns what is normal per identity
and suppresses scoring during a learning period; the same engine extends to
service accounts and AI agents. Detection is deterministic; LLMs are never in
the path.

**Delegation graph** (`internal/graph`) - resolves `on_behalf_of` edges (agent
-> sub-agent -> service account -> human) with cycle protection, computing each
identity's effective permissions and blast radius.

**AI inventory across three sources** (`internal/aiusage`, `idryx ai-inventory`)
answers one question about an operator's own estate: where does it use AI
models, and do the three places that know disagree?

- **Declared**: what an agent's Passport says it is meant to use, agent-passport
  SPEC 4.5's `models`.
- **Observed**: what an identity was seen reaching, from the same egress the
  `shadow_ai` and `undeclared_llm` detectors read.
- **In code**: what a source scan found the code can reach, read from a qryx
  document (`qryx scan --format ai-inventory <path>`) passed with `--code-scan`.

The three are compared on the provider id SPEC 4.7 registers, lowercased on
both sides and not reshaped further, which is what 4.7 obliges a consumer to do
and the most one may do. Before that registry existed the same provider was
`google` in one source and `Google Gemini` in another, and set arithmetic over
the three reported drift that was spelling.

It reports and does not rank. A provider found only in code is often correct, a
provider reached and declared by nobody is often not, and which is which is a
judgement about an estate this tool does not have; the per-identity judgement
belongs to `undeclared_llm`, which can make it because both its sides carry the
identity. **The coded column has no agent at all**: a source scan finds a file
and a line, and nothing binds a repository to an identity, so its counts are
estate-wide and it can never produce a finding about one agent.

Every report carries what none of the three can see, including the scan's own
limits, and says plainly when no scan was supplied, because an empty third
column otherwise reads as an estate whose code reaches no model.

**By agent or service.** The same report has one row for each agent or service
and provider, so a disagreement belongs to a subject and not only to a
provider, and one row for each source it was built from.

```
SOURCE    STATE    WHAT IT HOLDS
declared  present  2 subject(s) carry a declaration, 1 of them name at least one model
bus       present  2 event(s) from tokenfuse about 1 subject(s); the bus names no provider ...
egress    present  1 flow(s) about 1 subject(s), 1 of them to a model provider ...
ebpf      present  1 flow(s) from 1 captured process(es); a flow is attributed by the process's own name ...
code      absent   no code scan was supplied (run `qryx scan --format ai-inventory <path>` ...

SUBJECT                    KIND                   PROVIDER   DECLARED           SEEN            CODE         WHERE THEY DISAGREE
agent://acme.example/bot   agent                  anthropic  claude-sonnet-5-5  bus only (...)  not scanned  declared; active on the bus, which names no provider, ...
proc:python3@cg9           process, process name  anthropic  -                  ebpf api....    not scanned  seen reaching it; this subject declares nothing to compare with
```

A source nobody supplied is a row that says so. The CODE column is per provider
for the whole estate, because a scan has no subject. The provider table above
joins the sides across subjects, so a provider can agree there (one agent declares
it, another process is seen reaching it) while the subject rows below name the
disagreement of each. The bus names no provider,
so an agent active there through an enforcement point is shown as `bus_only`,
which is a different statement from not seen: the provider connection of a
governed agent is made by the gateway's process, where only a capture of that
host sees it. The model names in the DECLARED column are the Passport's own and
are compared with nothing, because the egress side names a host and never a
model.

The disagreements it names (`gap` in the JSON form):

<!-- usage-gaps:begin -->
| Gap | Meaning |
|---|---|
| `agrees` | declared, and seen reaching the provider |
| `declared_not_seen` | declared, and no source saw the subject reach it |
| `declared_bus_only` | declared; the subject is active on the bus, which names no provider, and was not seen reaching it directly |
| `seen_not_declared` | seen reaching it, and the subject declares other providers (the case `undeclared_llm` judges) |
| `seen_no_declaration` | seen reaching it, and the subject declares nothing to compare with (a process, or an agent with no model declared) |
| `declares_no_models` | an agent whose Passport names no model, and no source names a provider for it |
| `no_declaration` | an agent known from another source only, and no source names a provider for it |
| `in_code_not_seen` | on a provider row: found in the code and not seen in operation by any subject |
<!-- usage-gaps:end -->

The sources it states, present or absent:

<!-- usage-sources:begin -->
| Source | Present when |
|---|---|
| `declared` | any subject carries a Passport or a declared model |
| `bus` | any agent-event bus file was loaded, and events with a source are in the graph |
| `egress` | an egress log or a capture was loaded |
| `ebpf` | a flow came from a `proc:` or `claimed:` identity, which is what `ebpf-capture` writes |
| `code` | a qryx document was passed with `--code-scan`, even one that found nothing |
<!-- usage-sources:end -->

Two limits of agent monitoring travel with every report because no further work
removes them. Attribution of a flow to an agent is self-declared: a process
names itself through `AGENT_PASSPORT_ID` (SPEC 3.3), and one that unsets it is
still seen, but unattributed. The eBPF sensor is Linux-only and needs privilege
and a kernel with BTF, so a laptop is not covered, and an absent capture is not a
capture that saw nothing. A process that can execute code can also open a socket
of its own; only the network layer constrains that, and only where the
deployment is owned.

A qryx document is a file somebody else could have edited, so `--code-scan`
reads at most 32 MiB, cuts every string it keeps, carries at most 512 providers
and 32 labels each, sets aside a provider that is not an id, and shows any
control character escaped. Each cut is counted in the limits and never dropped
in silence.

### The skills of an agent

A skill is a folder of instructions and scripts that an agent reads and runs. `tokenfuse skill-scan` computes the digest of each, compares it with the lock file and looks for risky content. idryx reads the reports:

```
tokenfuse skill-scan ./skills --lock .skills.lock.json --agent agent://acme.example/support --json-out reports/support.json
idryx detect --load agents:agents.json --load skills:./reports
idryx load --db "$DSN" --source skills './reports/*.json'
```

- idryx opens no skill folder and computes no digest. It takes what a report says, and keeps the skill's id, digest, state, worst finding, counts of changed and uncovered paths, and the time of the scan. No text of a skill, no path and no text of a finding enters the graph.
- A report that names no agent is counted on stderr and attached to nobody. A report in another format, a newer one included, is refused with the name of its schema.
- An unreadable report and one that names no agent leave the `skills` plane `not_read`. A scan that did not look at everything leaves its own agent not observed, and its skills are never "all pinned".
- A report says whose the skills are. It does not make its agent a known one: `claimed_agent_unknown` still fires for an agent nothing else names.
- A later report of `v1` is read. A member idryx does not know is passed over; an unknown state is not a pin, an unknown reason is something not read, an unknown severity counts as high. A report with a required member missing or of another type is refused.
- A load is the whole word on the agents it names: it replaces their skills. Give all current reports in one directory or glob, one per agent and place. Over `--db` a report older than the one held is refused and the newer word stays. An old report beside a new one in the same folder leaves the agent not observed once it is 30 days old. A second `--load skills:` in one run is refused.
- An agent the latest load no longer names keeps its skills in the database. For one that is gone: `DELETE FROM agent_skills WHERE identity_id = 'agent://...';`
- The BOM lists each skill as a nested component of type `library` with its SHA-256 digest, and says `idryx:skills` = `read`, `stale` (a scan older than 30 days), `incomplete` or `no_report` for every agent.

**Agent-BOM** (`internal/bom`, `idryx bom`) - a defensive governance inventory
of an operator's own AI agent identities: owner, runtime, attestation,
tools/permissions, delegation chain, and blast radius, rendered as a
CycloneDX-shaped document (`internal/bom/cyclonedx.go`). `bom_incomplete` is
its companion detector, flagging agents the BOM cannot yet fully prove.

**Alert delivery** (`internal/sink`) - alerts at or above `--min-severity` are
pushed to a Slack incoming webhook (`--slack`), a generic JSON webhook for
SIEM/SOAR (`--webhook`), and/or an OTLP collector (`IDRYX_OTLP_ENDPOINT`).
Fully-filtered batches make no network call to any of the three.
`--webhook-header "Name: Value"` (repeatable) sets outbound headers, which is
how the destination authenticates the sender. A header typed on the command
line sits in the process list, where other users on the machine can read it,
so `idryx` says so on stderr when the name looks like a credential (for
example `Authorization`, `Cookie`, `X-Api-Key`, or any name with `key`, `token`
or `secret` in it). The value is never printed.

The safer route is a file: `--webhook-header-file <path>`, or the environment
variable `IDRYX_WEBHOOK_HEADER_FILE` naming the same file. The file holds one
`Name: Value` per line, blank lines and `#` comments are skipped. The file must be a
regular file, after links are followed, and it must be either owned by you at
`0600` or stricter, or owned by root at `0640` or stricter (the group read a
Kubernetes Secret mounted with an `fsGroup` presents to a non-root process). A file
owned by another user, a file you own with any group bit, a root-owned file with
group write or execute, and any file with an access bit for other users is refused
before anything is sent. On Windows the owner rule is not made, because Go reports
a writable file there as 0666 whatever its ACL says: a named limit, and the file
must still be a regular file. A header on the command line overrides
the file's header of the same name.

A sink that fails to deliver (a dead webhook, a Slack URL returning 401 after
a rotation) is never silent: `idryx detect` prints one stderr line per
failing sink and exits 3, distinct from exit 1 (a setup/input error) and
exit 0 (a clean run delivered in full). The other configured sinks still
receive the alerts; only the exit code marks that one of them did not, which
is what a cron or CI invocation checking `$?` actually needs.

```sh
idryx detect --load tokenfuse:tokenfuse.ndjson \
  --webhook 'https://cloud.example/v1/findings?source=idryx' \
  --webhook-header-file ~/.config/idryx/webhook.headers
```

where `webhook.headers` holds one line, `Authorization: Bearer <key>`, and is
created with `chmod 600`. The same run with `--webhook-header "Authorization:
Bearer $OPS_KEY"` still works, and prints the warning described above.

The webhook sends the findings as plain JSON to whatever URL you give it, so a
TokenFuse Cloud `/v1/findings` endpoint receives an ordinary webhook body. How that
endpoint presents the findings is the service's own behavior, which this
repository does not test. Headers are outbound only: nothing about what idryx
reads, or how it detects, changes.

Setting `IDRYX_OTLP_ENDPOINT` turns on a hand-rolled OTLP/HTTP JSON exporter
(no OpenTelemetry SDK dependency, same approach as Wardryx's own exporter):
one trace span per alert, POSTed to `<endpoint>/v1/traces`. The resource
carries `service.name=idryx`; each span is named after the detector and
carries `idryx.detector`, `idryx.severity`, `idryx.identity`, and
`idryx.summary` attributes, so the same alert content shows up whichever sink
delivered it. Unset (the default), the sink is never constructed and idryx's
behavior is unchanged:

```sh
IDRYX_OTLP_ENDPOINT=http://localhost:4318 idryx detect --load tokenfuse:tokenfuse.ndjson
```

**Web dashboard** (`internal/server`, `idryx serve`) - a read-only HTTP server
with a self-contained HTML dashboard and a JSON API (`/api/alerts`,
`/api/identities`, `/api/risk`, `/api/delegation`, `/api/remediations`, `/healthz`). Read-only by design: idryx
observes, it never mutates the IdP. The served graph is **live**: a long-lived
`idryx serve` re-reads its source instead of answering from a snapshot frozen
at boot, so a growing event file surfaces new alerts without a restart (found
and fixed on live infrastructure, where the pre-fix behavior reported "0
alerts" while the file already held detections).

**Postgres graph** (`internal/graph`, pgx) - `idryx load --db <dsn>` persists
events into Postgres; `detect` / `serve --db` read a snapshot back. The
snapshot implements the same `graph.Reader` the in-memory store does, so
detectors run unchanged. The schema (`internal/graph/schema.sql`)
additionally carries a producer-assigned `events.severity` column
(`model.Event.Severity`, used by `tokenfuse`), the producer of each event
(`events.source`, with `event_sources` for an event two producers reported), the
time each source was last loaded and how many of its records that load refused
(`source_loads`), the Passport-derived
`identities.parent`/`identities.attestation` columns, the MCP
`identities.shadow` flag, whose word the type of an identity is
(`identities.declared_source`), every file that calls it an agent
(`called_agent_by`), whose word its owner, runtime, parent, attestation and time of
creation are (`field_sources`), whether the plane that wrote an event had checked the
agent's credential (`events.proven`), an ordered `declared_models` join table for the
Passport's declared LLM providers (SPEC §4.5), an ordered `permission_actions`
join table for the cloud actions each grant allows, and an ordered
`on_behalf_of` join table for full delegation chains (agent-passport SPEC §5),
all applied as additive `IF NOT EXISTS` migrations, so an existing database
upgrades in place, and several instances may start on it at once. Events loaded
before 1.4.3 have no recorded producer and read as unknown; load the same files
again to fill it in, which adds no second copy. A delegation chain stored before
1.5.0 has no recorded file, unless it is the inventory's: it still counts, no load
removes it, and `idryx load` says how many there are and how to remove them once
every source has been loaded again. It also lists the sources whose chains and names
of agents no load has to replace, those with no load on record and those nothing declares, with the
statement that removes each. Load the sources one after
another in any order: what one says of an identity is kept when the next one does
not mention it, and a source loaded again replaces what it said before (its
delegation chains file by file, and give two files of one name in one glob). Event
times come back in UTC. `idryx load` exits non-zero when a bus file was not read
to its end; what came before the line that stopped it is stored, and the load is
not recorded. "Detectors run unchanged over either backend" is
only true while every field the detectors read survives the round trip, so CI
runs every detector over both and compares the findings, and two tests hold the
columns with no database at all: one fails when a column is written
and never read back (or read and never written, or named in SQL and never
declared), the other when a field is added to `model.Identity`, `model.Event`,
`model.Permission` or `model.DeclaredModel` without a decision about where
Postgres keeps it. Integration tests live behind the `integration` build tag
and run in CI against a Postgres service (`make test-integration` with
`DATABASE_URL`).

CI measures statement coverage with the unit and the integration profiles merged
(`scripts/coverage-merge.sh`) and fails below the floor in `.coverage-floor`,
which may only be raised: 93.00% against a floor of 92.00% on main on 2026-11-27
(target 90%). A weekly workflow (`mutation.yml`) runs gremlins over every tested
package and reports the kill score on the run page; it measures and gates nothing.

**eBPF network sensor** (`internal/ebpfcapture`, `idryx ebpf-capture`) -
Linux amd64 or arm64 only (5.7 or later), root (or `CAP_BPF`+`CAP_PERFMON`) sensor attached as a
kprobe on `__sys_connect_file` via `cilium/ebpf`, capturing real outbound
connections (pid, process name, destination) with no dependency on IAM,
agent-event, or Passport data. Writes an egress-shaped log consumed by the
same `--load egress:` pipeline every other source uses. Known LLM API
destinations on port 443 are resolved to their hostname so the existing `shadow_ai`
detector reasons over eBPF-captured traffic for free; its own
`unmanaged_egress` detector flags any identity this sensor is the *only*
evidence for, and `unrouted_egress` asks the next question of a governed one:
whether it opened its own connections to the public internet while an
enforcement point was supposed to be doing that for it. See
[`SECURITY.md`](SECURITY.md#ebpf-network-sensor-ebpf-capture) for what it
does and deliberately does not do.

---

## Status

**Phases 0-3 plus the eBPF network-behavior layer shipped, and corroborating a
claimed identity is closed rather than outstanding.** Every comparison the graph
supports now exists: models both ways (`undeclared_llm`, `claimed_agent_drift`),
governance (`unrouted_egress`), and attestation in its one graph-visible form
(`claimed_agent_unattested`).

The other two fields of a Passport are decided AGAINST rather than pending, and
saying which is the point. **Owner** has no observed counterpart at all: no
event, packet or syscall carries ownership, so the only comparison available is
one declaration against another, and even that is merged away before detection.
**Parent** has one, and the spec allows it to differ: SPEC 4.2 is an org chart
and SPEC 5 is a per-request chain, so their inequality is not evidence and a
detector on it would cry wolf by construction.

None of this makes a claim attested, which stays permanently out of scope at
this layer (SPEC 3.3). JA3/JA4 and DNS-tunnel detection are likewise decided
against, both because they would need to read a payload, see
[`idryx-plan.md`](idryx-plan.md)'s Phase 4:

- [x] Phase 0 - ITDR core, in-memory graph, CLI, CI
- [x] Phase 1 - baseline engine, Entra/CloudTrail connectors, Slack/SIEM delivery, web dashboard, Postgres graph
- [x] Phase 2 - NHI (AWS/GCP/Azure), agents + delegation graph, shadow AI/MCP, least-privilege
- [x] Phase 3 - remediation: right-sizing + rotation Terraform, PR enforcement (read-only)
- [x] 29 deterministic detectors across ITDR, NHI, agents/AI, and least-privilege
- [x] Agent-BOM (CycloneDX-shaped) via `idryx bom`, with its `bom_incomplete` companion detector
- [x] Security self-review passed (see [`SECURITY.md`](SECURITY.md))
- [x] eBPF network-behavior layer (descoped first version): Linux sensor on
      a kprobe on `__sys_connect_file` (`idryx ebpf-capture`), its `unmanaged_egress`
      detector, live-validated against real traffic on a disposable VM (see
      [`SECURITY.md`](SECURITY.md#ebpf-network-sensor-ebpf-capture)); the
      original larger spec's beaconing shipped 2026-08-09; JA3/JA4 and
      DNS-tunneling are decided against, and identity correlation is partly
      built: a claim is read and marked as one, and `unrouted_egress` checks it
      against an enforcement point's own journal
- [x] Post-campaign hardening from live infrastructure (2026-07-21): `idryx serve`
      keeps the served graph live against a growing source instead of freezing it
      at boot, and the generic webhook sink can carry credentials
      (`--webhook-header`, repeatable) so alerts reach a SIEM ingest endpoint or
      an admin-gated `/v1/findings`
- [x] OTLP alert delivery (`internal/sink/otlp.go`, `IDRYX_OTLP_ENDPOINT`): a
      hand-rolled OTLP/HTTP JSON exporter, one trace span per alert, no
      OpenTelemetry SDK dependency, so the alert destinations promised at the
      top of this README (SIEM / Slack / OTLP) are now all real

See [`idryx-plan.md`](idryx-plan.md) for the full design and roadmap.

## Security

idryx is a security product, so its own trust boundaries are documented. See
[`SECURITY.md`](SECURITY.md) for the threat model, the read-only / deterministic
design invariants, and how to report a vulnerability privately.

## License

[Apache-2.0](LICENSE).
