# Fixtures of the `skills` source

Copied from tokenfuse at 2bdde1bb. When that repository changes either file, copy it again.

- `report.v1.json`: a copy of `docs/schemas/skill-scan-report.v1.example.json` of tokenfuse, a report in the format `tokenfuse.skill-scan/v1` with a skill of each of four states.
- `skill-digest-vectors.json`: a copy of `crates/core/testdata/skill-digest-vectors.json` of tokenfuse. idryx computes no digest; its test holds that every digest of the canonical form is one the source accepts and carries unchanged.
