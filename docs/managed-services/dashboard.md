# Follow an assignment in the local dashboard

Select a task and open **Managed resources**. Follow a relationship to
see one resource at a time. The arrow shows the reported direction.
Use the reverse link to retrace the assignment or **Back to ticket** to
start over. Host capacity shows slots in use. A stalled or held resource
includes a reason. The panel provides no execution controls.

## Separate the audiences

Keep the displayed subtree and observations on disjoint task branches.
For example, display `/task/builds/` and create three dedicated tasks
under `/task/observations/` with IDs matching their final path segments.
Give the viewer read access to builds and only the appropriate observation
tasks. Never give a restricted reader a grant on a common ancestor such as
`/task/`. Such a grant would expose all three comment histories.

Start the dashboard outside the signing session with a dedicated read-only
profile. Replace the example target and set REPORTER to the supervisor's
64-character lowercase public key.

```sh
export TIX_DASHBOARD_MANAGED_GRAPH=$(jq -cn --arg reporter "$REPORTER" '{
  origin:"https://tix.example.org",project:"demo",root:"builds",reporter:$reporter,
  observation_prefix:"/task/observations/",
  reader:"obs-reader",supervisor:"obs-supervisor",operator:"obs-operator"
}')
tix dashboard builds --viewer-profile observer --project demo --origin https://tix.example.org
```

The dashboard checks the operator, supervisor and reader tasks in that
order using live Tix reads. Omit unused tiers. A missing grant can select
a lower tier. A malformed report on a readable tier hides the graph.
The mapping cannot grant access. Unset the variable for the ordinary view.

## Publish observations

Use the pinned reporter in a separate process. Publish a complete,
pre-redacted snapshot to each audience's task. Everyone with read access
to that task can read its full history directly, including expired
observations. Use public IDs only. Exclude paths, arguments, transcripts,
keys and other sensitive data before writing. For example, report a
session waiting for capacity with the following comment.

```sh
snapshot=$(jq -cn '{
  version:1,ticket:"build-7",observedAtMs:(now*1000|floor),
  nodes:[
    {kind:"ticket",id:"build-7"},
    {kind:"assignment",id:"a7"},
    {kind:"session",id:"s7",desired:"running",observed:"held",holdReason:"capacity"},
    {kind:"host",id:"h1",capacity:{used:8,total:8}}
  ],
  edges:[
    {kind:"assigned",from:"build-7",to:"a7"},
    {kind:"session",from:"a7",to:"s7"},
    {kind:"hosts",from:"h1",to:"s7"}
  ]
}')
tix comment obs-reader "$snapshot"
```

Only the latest comment is considered. It must target the selected ticket.
Use separate mappings for simultaneous independent traces. Publish within
five minutes of observation. Older snapshots display a stale message
without links. The dashboard reads up to four pages per refresh while
catching up and rechecks the latest row on subsequent reads. It keeps
only a pagination cursor between reads. A newer non-comment
update hides the graph until a new observation arrives.

Keep snapshots within 16 KiB, 128 nodes and 256 edges. IDs use up to
128 ASCII letters, digits, underscores or hyphens. Resource IDs other than the
ticket ID must begin with a letter or digit. Every node must connect to the ticket. See the
[schema](../../crates/cli/src/dashboard/managed_graph/schema.rs) and the
[complete example](../../crates/cli/src/dashboard/managed_graph/tests.rs)
for workflow steps, approvals, artifacts, reviewers, agents and services.
Run `node qa/dashboard_browser.mjs --managed </dev/null` with Chrome and
Node 22 to verify link navigation, capacity, stale observations, access
loss and reconnect using disposable browser data.

## Check access on both hosts

In a development checkout with the native and Worker build prerequisites,
run the signed access fixture from the repository root.

```sh
PYTHONPATH=crates/native/scripts uv run --with rdflib==7.4.0 --with cryptography python -B qa/managed_dashboard.py
```

The fixture checks denial before the grant, access after the grant,
rejection of a reader write, sibling isolation and denial after revocation.
On Apple Silicon ten sequential signed reads of a single observation took
316.8 ms on SQLite and 68.2 ms on local workerd, including signer startup
for each request. These timings exclude compilation and server startup.

## Inspect ticket checks

Open **CI checks** from the ticket view. Request, attempt, and run history
have separate page controls. Open a run to see its admitted receipt metadata
and error tail. **Verify receipt** checks current ledger admission and the
request digest. **Export signed JSON** saves the signed envelope. **Load
authorized logs** requests one archive page under the current reader grant.

The dashboard starts read-only by default. Add `--ci-actions` to allow a
viewer with task write permission to submit **Ready for CI**. Enter the
approved plan digest, acknowledged work revision, and check IDs in execution
order. The server checks the submitted selection against the approved plan.

Cancellation and failed-check reruns use the explicit local single-user CI
mode. Start it with the operator's own Nostr profile and the project target.

```sh
tix dashboard builds --origin https://tix.example.org --project demo \
  --ci-actions --local-ci-profile operator
```

The project still checks operator authority when each cancellation or rerun
arrives. Close the dashboard when the operator session is finished.
