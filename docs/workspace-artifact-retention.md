# Workspace artifact retention preview

The project retention API reports a projected deadline and the known reasons
an artifact must remain protected. Published artifacts cannot become eligible
through this preview. Their reference inventory requires verification across
projects, conversations, and ontology links. Until that verification is
available, reports have `eligible_at: null` and include
`unverified_inventory`. Older catalog objects also carry a legacy inventory
hold. The existing cleanup worker can still reclaim unfinished uploads.

All routes are under `/projects/{project}`.

| Request | Result or input |
| --- | --- |
| `GET /artifact-retention` | Project defaults for catalog readers |
| `PUT /artifact-retention` | Project administrators set both `finished_days` and `unused_months` |
| `GET /artifact-retention/{id}` | Dry run for a readable artifact |
| `PUT /artifact-retention/{id}` | A catalog writer who owns the object or administers the project sets nullable `finished_days`, nullable `unused_months`, and `pinned` |
| `POST /artifact-retention/{id}/use` | An authorized catalog writer signs an explicit use with JSON body `{}` |

A null override inherits its project default. The allowed windows are 1–365
days and 1–36 months. Reports use the latest of the applicable deadlines.

- Seven days by default after the last known local ticket completes or
  resolves. Reopened tickets block eligibility. The ticket link stays in place
  until it is detached, and a source hold remains effective after completion.
- Three calendar months by default after the last explicitly recorded use.
  The initial use clock starts at the catalog record’s creation time. Month arithmetic preserves UTC
  time of day and clamps to the last day of the target month.
- The existing build-evidence minimum, including applicable evidence pins.

Timestamps are Unix seconds from the server clock. A day is 86,400 seconds.
Terminal events recorded at microsecond precision round up to the next second.
Catalog inspection, download, dry runs, scans, and policy edits leave the use
clock alone. Source reports include references to sanitized previews and
transcripts. Derivative reports signal inherited protection without exposing
the source’s policy, use clock, or references. Derivatives cannot set separate
overrides or usage clocks. CI-log aliases retain their existing deadline rules.
A URL record stores a reference. The retention preview makes no external
requests.

Verify the signed preview and existing archive behaviors on isolated hosts.

```sh
uv run --script qa/workspace_artifacts.py
uv run --script qa/workspace_artifacts.py --workerd
cargo test --locked --manifest-path crates/domain/Cargo.toml --lib workspace_retention::tests
```
