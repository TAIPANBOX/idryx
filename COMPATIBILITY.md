# Compatibility

`TAIPANBOX/idryx` promises the surface below from its 1.0 (`compat/1.0.json`, held by `scripts/compat-surface.sh` on every push). A frozen name is not removed or renamed within a major; an additive thing may appear as a minor; an experimental thing may change in any release.

Status: frozen at 1.0.0 (2026-09-13): the surface below is the promise of this major; the gate has held it since the manifest was written ahead of the tag

## Frozen

### cli.exit_codes (1)

- `exitSinkDelivery=3`
- held in: `cmd/idryx/main.go`

### cli.subcommands (8)

- `detect`
- `bom`
- `ai-inventory`
- `serve`
- `load`
- `remediate`
- `ebpf-capture`
- `version`
- held in: `cmd/idryx/main.go`

### env (3)

- `IDRYX_OTLP_ENDPOINT`
- `IDRYX_EVENTS`
- `IDRYX_TRUST_DOMAIN`
- held in: `cmd/idryx/main.go`

### events.consumed (10)

- `budget_exhausted`
- `sustained_loop`
- `spend_spike`
- `fanout_explosion`
- `breaker_tripped`
- `dlp_block`
- `taint_block`
- `mcp_drift`
- `web_fetch`
- `web_blocked`
- held in: `internal/ingest/tokenfuse/tokenfuse.go`

### events.emitted (1)

- `identity_finding`
- held in: `internal/events/events.go`

### formats (2)

- `CycloneDX`
- `1.6`
- held in: `internal/bom/cyclonedx.go`

### http.routes (4)

- `/api/alerts`
- `/api/identities`
- `/api/remediations`
- `/healthz`
- held in: `internal/server/server.go`

## Additive within a major

- a detector: a new one is a new finding, never a removed one
- an optional environment name, such as IDRYX_STREAMS, which only widens what a bus file may carry
- an optional environment name that names a file, such as IDRYX_WEBHOOK_HEADER_FILE, read in place of a value on the command line
- a CLI flag on an existing subcommand, such as detect --every, which left out changes nothing
- a route under /api/, such as /api/delegation, and a field added to the JSON of a listed route or to the BOM's properties
- a field added to the ai-inventory JSON document, whose schema string idryx.ai-inventory/v1 stays
- a connector source
- an event type in events.consumed
- the agent-event schema version this repository emits, which moves in its own release (agent-passport SPEC 6.4.1)

## Experimental

- the egress log JSON that ebpf-capture writes
- the dashboard HTML
- the `risk` subcommand, its flags and its human output
- the `idryx.risk/v1` JSON document of `risk --format json` and of `/api/risk`
- the `/api/risk` route
- the `--planes` and `--quiet` flags of `serve`
- the `IDRYX_RISK_PLANES`, `IDRYX_RISK_QUIET` and `IDRYX_RISK_EVENTS` environment names
- the `skills` source, which follows the report format of `tokenfuse skill-scan`
- the skill components of the BOM and the `idryx:skill` properties
- the `agent_risk` event and its journal `idryx-risk.ndjson`

## Support

The newest minor gets every fix; the previous minor gets security-relevant fixes for 90 days after the newer one is tagged. Before this repository's 1.0, only `main` is supported.
