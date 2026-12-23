# Tixology CLI

Use the command-line interface (CLI) to claim a tix and read the project information for that claim. The command names `tix` and `tixology` are equivalent.

## Plan and prioritize work

Run `tix credentials binding` from the checkout before starting a signing
session. An unconfigured linked checkout has no enrolled signer. If the
report says `configuration_directory_unavailable`, check that XDG_CONFIG_HOME
or HOME points to an absolute directory before trying to enroll. Compare its project, origin, profile and public key with the intended
binding. Within a session, `tix context` reports the effective principal and
project. A readable queue alone does not establish workflow approval authority.

For pending cleanup records, run `tix credentials cleanup-status` outside
the signing session. Inspect the credential kind, stage and recommended action
before retrying cleanup.

Use `tix phase list` to discover registered IDs and paths, including phases
with no ready work. Continue with `--after` and the returned `next_after`
until it is null. Use a phase ID with `tix phase status` and a task ID with
`tix read`. A canonical task path ends with a slash. Use `tix phase preview`
and `tix phase apply` for a new batch. If the destination already exists,
choose an unused task ID and append it to that phase.

```sh
tix phase append release check-assets "Verify released assets"
tix create check-docs "Check the upgrade guide" --phase release
tix priority 20 check-assets check-docs
tix accept check-assets
```

Priority changes use the current version of each ticket. If a batch stops,
check the result before retrying the remaining IDs. Zero is valid. New tickets
default to 10. Explicit 255 takes precedence over all derived scores once the
ticket is eligible. Use `tix add --parent ID` for a finding that inherits its
parent's priority. A designated approver accepts ordinary tasks. Use
`tix workflow accept` for acceptance of a pinned workflow digest.

### Read the queue in scripts

```sh
tix list --status held --json | jq '.total, .items[].id'
tix ready --json --limit 5 | jq '.[].id'
tix ready --explain | jq '.tasks[].task.id'
tix why "$id" | jq -r '.blockers[] | .readable_tasks[]?'
tix phase list | jq -r '.items[] | [.id, .path] | @tsv'
tix read "$id" | jq '.document.acceptance_criteria'
tix comments "$id" --json | jq '.updates[] | [.sequence,.comment]'
tix actions list "$id"
```

Use `list` for unfinished work and `ready` for dispatch. The ready limit
accepts 1 through 100. It displays the first matching rows from the current
server page in their original order. It does not reduce the server scan.
To continue the ordinary queue, pass the last displayed task path to
`--after` with the same filters. Workflow queues have separate live claims
and expiry alerts. The limit only trims ready entries.

The ordinary ready response is an array. Explanations wrap each task
inside a row in `.tasks`. Each readable prerequisite in a blocker is already an ID string.
An empty list can mean that access is limited. Inspect the blocker code
before concluding the task is eligible.

Use `--include-completed` to inspect historical dependencies. Depth one
shows direct prerequisites. Run `tix graph compare FIRST SECOND` to see each
task's direct prerequisite IDs and their intersection in `.shared`. Results
are limited to readable relationships. The two reads can observe different
snapshots during concurrent edits. The command refuses incomplete results,
including views exceeding 512 rows per task with advisory relationships. For the full dependency view, use
`tix graph dependencies`. Check `truncated` and follow
`next_cursor` with `--cursor` before treating the result as complete.

```sh
tix graph dependencies --task "$id" --depth 1 --include-completed |
  jq '.rows[] | select(.kind == "depends_on") | .producer.id'
```

### Delegate and close out

Project bootstrap creates the grant IDs `root-task`, `root-spec` and
`root-history`. Knowing an ID confers no authority. See the
[delegation example](../../docs/authority.md#bootstrap-and-handoff).
Use `tix subagent provision --help` to provision a scoped identity.
The existing `tix subagent new` command accepts the same options. If you
omit `--operation`, save the ID printed before provisioning. To retry,
pass that ID with `--operation` and reuse the same signer, origin, project
and arguments.

An authorized closer can use `tix review closeout "$id" --landed origin/main`
after fetching the trusted integration ref and reviewed commit. For a squash,
select the actual landing commit if the branch has advanced. The CLI checks
the signed review revision and verifies local Git ancestry or equality of the
two trees. The operator selects the trusted ref and verifies remote branch
policy. Retrying with the same resolved commit uses the same operation ID.

## Find commands by role

Use `tix help` or `tix --help` for command groups. For a role page, run
`tix help ROLE` with only the role name after `help`. Omit global flags
such as `--project`. Role help is available offline and requires no signer.

| Purpose | Command |
| --- | --- |
| Find work and keep a lease | `tix help agent` |
| Inspect queues and assignments | `tix help coordinator` |
| Review the assigned artifact | `tix help reviewer` |
| Find or record knowledge | `tix help knowledge` |
| Diagnose failures and verify writes | `tix help recovery` |

Here are two ways to read the ready queue.

```sh
tix ready
tix ready --stage build --phase demo-phase
```

The default ready queue contains eligible unfinished tix. The stage
queue also limits the result to the selected phase and role. Ready
is narrower than all unfinished tix. A tix with a blocker, a hold or
a live claim can be absent from the ready queue. Use `tix status demo-17`
to check a known tix.

## List and search tix

Use `tix list` to read one page of unfinished tix. The list includes tix
with blockers, holds, live leases, and pending reviews.

```sh
tix list --phase demo-phase --status blocked
tix list --type bug --owner me --file src/lib.rs
tix list --discovery "test failure" --priority 100 --text retry
tix list --blocker demo-17 --review none --newer-than-seconds 86400
tix search retry --path /task/demo-phase/
tix search retry --completed-only
```

List filters apply together. Use `--path` for a task branch. Use `--phase`
for membership in a readable phase. Use `--owner me` for your signed
identity. The list uses the live lease holder, the review or hold owner,
or the assignee, in that order. The file and discovery filters use exact
values from the ticket document. The age filters use the acceptance time.
Use `--older-than-seconds` for a minimum age. Use `--newer-than-seconds`
for a maximum age.

List and text search omit completed tix by default. Add
`--include-completed` to include them. Use `--completed-only` to read
only completed tix. For list, `--status completed` also selects completed
tix. Search can also return records such as specifications and comments.

The default page has up to five results. Use `--full` for more details
or `--legacy` for the previous text format. Use `--json` to get the
complete page, exact times, and total match count. Both `--legacy`
and `--json` keep the previous default limit of 20. Use `--limit`
to set the page size explicitly. Use `--fields id,status` to select
JSON row fields or `--ids-only` to print one ID per line. Both default
to five results.

List returns tix in path order. Use `--cursor` with the returned
`next_cursor` and the same filters to read the next list page. Search
returns `next_offset` for use with `--offset`. Each page uses the
current project records and read grants.

Use `tix duplicates TICKET` to find related candidates before recording
a duplicate or supersession. See [duplicate ticket candidates](../../docs/workflow/ticket-duplicates.md).

## Read a task and its discussion

Use `tix read ID` or `tix show ID` for the document.
Use a canonical task path if you have the path instead of the ID.
An exact ID takes precedence over a path name. Use a full path for
ambiguous names. Use the native ID for commands that change a task.

```sh
tix read /task/demo-phase/parser/ | jq '.document.description'
tix comments ID --latest 1 --turns-only
tix comments ID --latest 5 | jq '.updates[]'
tix comments ID --all --after 100 | jq '.updates[].sequence'
tix ready --json | jq '.[].id'
tix list --json | jq '.items[].id'
```

A normal comments request returns one page.
Use `--latest` for the last updates in chronological order.
Add `--turns-only` to omit ordinary comments.
On older servers the CLI can scan up to 64 pages in 15 seconds.
For a long history on an older server, supply a recent `--after` cursor. Use `.cursor` with `--after`
to read later changes. The combined modes report an error if the scan
exceeds its limit. Check the claim and revision before you use a report
as evidence for the current work. Use `tix renew` to extend a lease.
Use `tix add` to [capture a finding](#capture-a-finding).

## Register a phase and inspect a detached review

Use a phase ID for `tix phase status PHASE`. For a task group, use
`tix read GROUP` and `tix graph dependencies --task GROUP`.
To register an existing subtree, use a signer with workflow approval
authority on the subtree.

```sh
tix phase register delivery --path /task/delivery/
tix phase status delivery --json | jq '{visibility, reason, ready: .stages.build.ready}'
```

The `.stages` object contains `build`, `review`, and `integration` when visible.
If visibility is incomplete, read `.reason` and `.next_action`. A null readiness
value leaves readiness unknown.

If registration stops before you get the result, check the phase status
before another request.

Use `tix review inspect ID` to check the handoff, revision and accepted
artifact. A coordinator with write authority can close the review.
The coordinator must be independent of the builder and reviewer.
Check the merge before you submit the evidence. Keep one operation ID
for this closeout.

```sh
tix review closeout ID --handoff-operation-id "$HANDOFF" --operation-id "$OP" \
  --revision "$REVISION" --artifact-head "$HEAD_SHA" --merge-commit "$MERGE_SHA" \
  --evidence "$EVIDENCE"
tix review inspect ID --operation-id "$OP"
```

The CLI checks the signed receipt after the write. If the result is
uncertain, use the same signer to inspect the receipt before any retry.

## Diagnose compatibility

Check `tix --version` and the command’s `--help` before scripting a new command.
For example, v1.49.2 predates `tix whoami`. Use `tix pubkey` and
`tix credentials workspace` on that release. To test an unreleased command,
build from its checkout with `cargo build --locked --manifest-path
crates/cli/Cargo.toml --bin tix` and invoke the resulting binary by path.

Run `tix doctor` to check the running CLI, selected agent-turn version,
local hook files, inherited signing session, and service protocols.
Use `--offline` to skip service requests and `--json` for automation.
[Doctor reference](../../docs/workflow/cli-doctor.md).

If credential cleanup is pending, run `tix credentials cleanup-status`.
This command reads the records from the last cleanup attempt.
If a signing session expires, restore the same signer. Inspect the
receipt of each uncertain write before you retry it.
For a final HTTP 503 with `current_revision`, read the current policy
again before you prepare a replacement.

## Capture a finding

Use `tix add "Finding title"` in a bound turn or supply `--parent ID`.
The aliases `tix finding` and `tix report` accept the same arguments.
A creation receipt records capture. Standalone tasks may be accepted automatically.
Check `tix status ID`. Phase tasks and tasks with pending policy need the
appropriate acceptance step before claim. If
capture returns a proposal, an authorized writer first runs
`tix approve PROPOSAL_ID`. For dependencies on an ordinary unclaimed task,
preview with `tix graph check --proposed FILE --json` and submit with
`tix graph suggest`. A 409 on graph suggest can indicate that the task is
claimed or otherwise ineligible. To write a dependency on a claimed task
with authorization, use `tix request POST /edges --json -` with `from_id`,
`to_id`, `kind: "depends_on"` and the current `revision`. The lease holder
supplies the current `token` in the JSON. An authorized delegation-chain
writer omits it. For title or document changes, use `tix revise --help`.
The lease holder uses the originating signer and current lease. A
delegation-chain writer omits the lease token and runs outside a bound lease.

A CLI and server with atomic append support can create the task and up to
100 distinct dependency edges in the same request. A failed edge rolls back
the append. Each prerequisite must be readable and each edge requires the
usual write authority. The task still needs acceptance.

```sh
tix phase append PHASE TASK "Task title" --depends-on PREREQ --depends-on OTHER
```

For an older server, a signer authorized to write the dependency edge can
record it after append and verify it before acceptance.

```sh
printf '%s' '{"from_id":"TASK","to_id":"PREREQ","kind":"depends_on"}' | tix request POST /edges --json -
tix graph dependencies --task TASK --depth 1 --include-completed
tix accept TASK
```

Use the pinned workflow acceptance command when the task requires one.

Use `--dry-run` to check whether the service can create a tix or submit a
follow-up proposal. [Finding capture reference](../../docs/workflow/add-finding.md).

## Draft and lint tickets

Use `tix template TYPE` to print a draft document. Use `tix lint` to
check unfinished tix or add a ticket ID or `--phase` to limit the
check. See [ticket lint and project rules](../../docs/ticket-fields.md#create-a-draft-and-check-tickets).

## Resolve a ticket

Use `tix resolve` to record an outcome with reason and evidence. Use
`tix resolution ID` to inspect visible history and replacement links.
[Ticket resolution reference](../../docs/workflow/task-resolution.md).

## Install from source

Run these commands in a Tixology checkout.

```sh
cargo install --locked --path crates/cli
tix --version
```

## Connect to a local server

1. Run `tix init` from any directory. This command creates a signing profile or uses your existing profile.
2. Start the [SQLite server](../native/README.md). Use the value of `TIXOLOGY_OPERATOR` from the output of `tix init`.
3. Run `tix bootstrap` to create the project on the server.

The default server address is `http://127.0.0.1:8787`. The default project ID uses the hostname and the last two directory names. For example, the directory `/repos/tixology` on host `atlas` gives the ID `atlas-repos-tixology`.

Use `--origin`, `--project`, or `--profile` to change these settings. The CLI saves the server address and project in `$XDG_CONFIG_HOME/tixology/client.env`. If `XDG_CONFIG_HOME` is not set, the CLI uses `$HOME/.config/tixology/client.env`.

Credentials in the environment take precedence over the saved profile. If you use `TIXOLOGY_SECRET_KEY` during setup, keep it available in the shell that signs later commands.

For a new worker project, follow [supervisor setup](../../docs/supervisor-setup.md)
to preview task templates, set reference defaults, check matching workers
and verify the supervised provider before dispatch.

## Connect to Cloudflare

1. Install the [deployment prerequisites](../../docs/operations.md#cloudflare-worker).
2. Run `tix init deploy dev` from the Tixology checkout. From another directory, run `tix init deploy dev --repo /path/to/tixology`.
3. Run subsequent `tix --site dev` commands from the same checkout. The CLI reads the saved site configuration from that checkout.

Deployment uses the checkout's build and infrastructure files. It follows the same procedure as `tixology setup dev`.

## Read the effective context and assignment

Use the selected CLI identity for these read-only commands.

```sh
tix context
tix current
tix current demo-17 --full
tix context demo-17 --brief
```

`tix context` prints JSON with the effective origin, project and public
signing principal. Its `assignment` field is null when the session has
no turn binding and you supply no ID. `tix current` prints the assignment
itself. Select the assignment with a turn binding or an explicit tix ID.

When a turn binding is present, use the bound ID or omit the ID. The CLI
matches the binding to the selected signing scope. It checks the
execution brief digest, the claim fingerprint and revision in the intake,
and the active claim generation in server status. An unreadable,
malformed or stale binding stops the read, including when you supplied an
explicit ID.

In an unbound session, supply an ID to read that tix. An active ordinary
or managed lease can supply a verified execution brief to its holder.
When the brief is unavailable to the identity, an explicit-ID read can
show the record and status if the identity can read them. In this view,
the role and progress fields are null. The record version describes the
node and the revision describes the effective workflow revision when
the server supplies one.

The default brief view includes the assignment ID, title, state,
revision, pending revision, assigned role, and progress from available
evidence. Phase uses the owning phase in the signed workflow read.
An unavailable phase appears as null. Unknown work appears as null,
while an empty work list means the evidence contains no entries.
Use `--full` for the selected description, criteria and first action.
Output excludes lease tokens, session capabilities, binding paths and
raw server documents.

## Git worktrees

Configure the project from the primary Git checkout in an operator-controlled
shell. First configure the deployment origin and a working operator profile.
For a named Cloudflare site, run `tix --site dev init --global` from the
configured Tixology source checkout. For another endpoint, supply its origin
and working profile as in the example below.

```sh
tix --origin https://tix.example.org --profile operator-epoch init --global
tix --project my-project init --repo
```

Once the project contains the tix `review`, enroll the worktree.

```sh
git worktree add -b review-work ../review-work
cd ../review-work
tix init --worktree --task review
tix credentials workspace
tix pubkey
```

Repository initialization bootstraps the project and saves settings locally
for the Git clone. Worktree enrollment binds a dedicated signer to one
linked worktree. Use `--task ID` for nondelegable read, write, claim and suggest
permissions on an existing tix and its descendants, with project
specification and history reads. Use `--phase ID` when the work also requires
approval and onward delegation within a tix branch. Choose `--full`
explicitly for project maintainer authority. Run enrollment before handing
the worktree to an agent. The agent can run normal `tix` commands in the
worktree with the bound signer. A process running under the same OS account
can select the primary checkout to use its maintainer signer, or enroll another
worktree using any accessible maintainer key. Use a separate OS
account or keystore for workers that need credential isolation.

An explicit signer (`--profile` or `--identity-file`) with both `--origin` and
`--project` skips Git discovery, including when checkout metadata is unavailable.
An explicit signer with `--site` also skips discovery and uses that site’s deployment configuration.

On filesystems without directory creation times, the OS can reuse a
deleted worktree’s inode. During explicit enrollment Tix stores a random
registration marker in the linked worktree’s Git administrative directory.
Removing and recreating the worktree removes that marker. Reading the
workspace or looking up a signer never creates one. This fallback
requires hard links and, on Unix, private owner-only file permissions.

Older worktrees enrolled on these filesystems need fresh enrollment.
First stop the worker and reconcile its claims and pending deliveries.
Use the original enrollment record to revoke the previous worker from
the primary checkout. Revoke first because fresh enrollment makes the
old local record eligible for cleanup. Local cleanup does not revoke
the server grant. If the original identity or pending work is
uncertain, keep the worker stopped and preserve its records for recovery.
Run `tix init --worktree --task ID` with the intended scope and verify
`tix credentials workspace` before handing it back. Never copy a
registration marker between worktrees. Existing registrations based on
directory creation time continue to work.

From the primary checkout, inspect the linked checkout before removing it.

```sh
tix credentials workspace --workspace /path/to/linked-checkout \
  --origin "$origin" --project "$project"
```

Use the linked checkout root. A signing session supplies its project and
origin, so you can omit both flags there. This reports public registration
data without opening the worker key. Compare the project, origin and
public key with the original enrollment.
Check that no worker, pending delivery, lease or retained slot depends on
the identity. If ownership is uncertain, preserve the checkout for review.
Otherwise run `tix subagent revoke WORKTREE_PUBKEY` from the primary
checkout with the issuer's signer and verify the result before removal.
This revocation affects the worker's grants and can release leases.
Use `authority revoke` only for site administration. Inspect public site
authority outside a signing session with `tix authority status --origin "$origin"`.

Run `tix credentials cleanup-status` from an operator shell outside
`tix session run` to inspect local cleanup failures. Resolve the reported
cause before using `tix credentials gc`. Use `tix credentials gc --dry-run`
to count cleanup candidates from the public inventory. Each entry includes
its kind, reason, disposition and an opaque reference. To match a reference
locally, calculate SHA-256 over the UTF-8 bytes of
`tixology/credentials/gc/v1`, a zero byte, the kind (`lease` or `worker`),
a zero byte, and the entry name from the inventory map. Compare the
lowercase hexadecimal digest with `reference`.
Cleanup keeps the key and records for an incomplete worktree enrollment,
even if the checkout has disappeared. These records have no automatic
expiry. Cleanup also keeps the key when the registration directory is
unavailable. Restore access to the directory before you retry cleanup.
Review the pending binding and provisioning record before you
reconcile the enrollment.

On macOS, use a foreground terminal in the logged-in desktop session.
For a locked login Keychain, open the system unlock dialog using
`security unlock-keychain -u "$HOME/Library/Keychains/login.keychain-db"`.
If you selected a separate Keychain, supply its path instead.
Run `tix credentials gc --interactive` from that terminal for pending
`locked_or_denied` worker removals. The command attempts one eligible worker
by default. Use `--limit N` with a positive count to request a larger batch.
The terminal shows the pending count and batch limit before any dialog, then
prints a short reference as each attempt starts. Keychain can prompt for
access to each selected item. This command rechecks retirement and the pinned public key for
each worker before deletion. A one-time **Allow** can be exhausted by the
first read, in which case the noninteractive recheck leaves the credential
in place. A canceled or denied prompt stops the pass. Other per-worker
errors leave the worker in place and allow later workers to be checked.
The JSON response includes the number of initially eligible workers left
unattempted and the number of worker removals still marked `locked_or_denied`.
It also reports removed, skipped and failed counts, grouped failure reasons,
and whether a denial stopped the batch. A null `remaining` means the final
inventory read failed. Failures return a nonzero exit status. Lease credentials stay in the regular sweep. Run
`tix credentials cleanup-status` again to check what remains.
Background cleanup runs without Keychain prompts.

Inside a signing session, GC
returns success for compatibility with existing hooks. Check `.skipped`
and follow `.next_action` before counting a cleanup as performed.
Do not delete a replacement
identity or a retained worker's key by hand.

`tix credentials workspace` reports the origin, project, profile and public
key of the explicit checkout binding. Run `tix context` for the effective
origin, project and signer. Select a profile explicitly with
`tix --profile NAME COMMAND`. Administrator access is a property of the
selected signer. Use the ordinary command for the operation.

When an enrolled profile is missing, recover the original signer matching
the enrollment public key or contact the enrollment operator. With the
original secret available through a protected input file, run
`tix --profile NAME signup --public-key KEY --import-stdin < ORIGINAL_KEY_FILE`
in an operator shell without environment credentials. Where the command
allows environment credentials, the original signer may be supplied through
that environment instead. A fresh identity requires a new enrollment. On a stale lease, compare
`tix context`’s `.environment.principal` with `.claimant` from `tix status ID`,
check the current lease generation and expiry, and return to the originating
enrolled checkout.

To inspect a local daemon, run `tix agent list --root /absolute/private/root`
with `tix-agentd` adjacent to the CLI binary. Managed pools have separate
status and enrollment.

Use `tix pubkey` to check that the
local signer is available. The
[agent-turn plugin](../../integrations/agent-turn/README.md#configure-a-worktree)
exposes the same setup through a skill and uses the bound identity to
deliver turn updates after the agent claims a tix.

## Nostr signing identities

The CLI stores named Nostr signing keys in macOS Keychain or Linux Secret Service.
Create or reuse a human signing profile and inspect its public identity locally.

```sh
tix --profile operator signup
tix --profile operator whoami
```

Both commands return JSON with the selected profile, the canonical hexadecimal
`public_key`, and its `npub`. Signup requires an explicit `--profile` and runs
outside managed signing sessions. Profile names use 1 to 32 lowercase letters,
digits, hyphens or underscores and start with a letter or digit. Whoami follows
the ordinary profile selection rules, including pinned checkout bindings and
the active signing session. An explicit profile takes precedence over the
checkout, subject to any restrictions of the active session. Outside a checkout
or session, the CLI uses its configured profile or `default` when it has no other
credential selection. For a legacy Nostr environment key, whoami reports a null
profile.

Migrate an existing identity from a private file using redirected standard input.
Provide its public identity as an npub or canonical lowercase hex to check the
secret before storing it.

```sh
tix --profile operator signup --public-key "$OPERATOR_NPUB" --import-stdin < /secure/path/operator.nsec
```

The redirected input accepts one nsec or a 32-byte hexadecimal secret with an
optional newline. Keep the file private and pass the secret through standard
input, never as a command argument. An expected public key alone can only check
an existing local signer. A mismatch, unreadable store, or locked store that
cannot be opened causes the command to fail. Signup never replaces a key.
Both commands run locally. They send no key to a server, grant no project access,
and create no server backup. Keep any required recovery copy under your control.

The low-level `tix key generate`, `tix key import`, and `tix pubkey` commands
continue to print the hexadecimal public key. The key creation commands refuse
to replace an existing profile. `tix key import` also reads the secret from
redirected standard input.

To rotate a signing key, create or import a new profile and configure the
server operator public key or project grants for that new identity. Switch
your CLI invocations to the new profile after confirming it can perform the
required operations. Once the old identity is retired and any required backup
is secured, use Keychain Access on macOS or your Secret Service provider's
credential manager on Linux to remove its entry. The macOS service is
`org.tixology.cli.nostr.v1` with the profile as its account. The Linux item is
labeled `Tixology Nostr signing key (NAME)`.

On macOS the CLI uses the default Keychain unless you select a specific one.
Ordinary credential operations run without prompts, even in an interactive
terminal. If the key is locked or access is denied, the command fails. To
authorize a key before unattended work, start `tix session run` while you can
respond to Keychain. Explicit interactive administration can also authorize
access. Keychain may request approval again after you rebuild an ad-hoc-signed
binary. The session's descendant commands use the preflighted signer.

On Linux use a session bus and an unlocked Secret Service provider with a
persistent default collection. A standalone headless process can also use
`TIXOLOGY_SECRET_KEY` with a 32-byte hex Nostr secret. Keep its value out of
shell history and omit `--profile`. Explicit profiles are incompatible with
Nostr or JWT credentials in the environment. The standalone `tixology-sign`
utility reads its secrets from the environment.

For the deployed Worker, set the origin to its canonical public HTTPS origin, with no project path, query, or default port. Plaintext HTTP is limited to loopback hosts. Loopback requests bypass proxies. For other HTTPS requests, the HTTP client uses supported proxy URLs from `ALL_PROXY`, `HTTPS_PROXY`, or `HTTP_PROXY` (including lowercase variants) and honors `NO_PROXY` or `no_proxy`. It verifies the server certificate. `--origin` and `--project` override the environment. In cold-root mode, bootstrap a project with an authorized working key, for example `tixology --site dev --project demo bootstrap`. In project-only operator mode, bootstrap uses the configured operator’s Nostr key and can assign the initial grants to a specified recipient.

```sh
tixology read requirements
tixology request GET /nodes/requirements
tixology request POST /nodes --json node.json
tixology delegate grant.json
tixology handoff handoff.json
tixology ready
tixology ready --after /task/review/
tixology claim-next --lease-seconds 90
tixology claim review --lease-seconds 90
tixology heartbeat review --token-file lease-token.txt --lease-seconds 90
tixology complete review --token-file lease-token.txt
tixology reassign review "$ASSIGNEE_PUBKEY"
```

`delegate` takes the JSON for `POST /grants`. `handoff` submits one atomic request with the idempotency key, parent ID, child tix (`id`, `path`, `title`), assignee principal, and grants. Reuse the unchanged handoff JSON when retrying the same operation. `request` takes a route within the project, including any percent-encoded query parameters. A filename of `-` reads JSON or a plain-text token from standard input. Request bodies are limited to 64 KiB.

Claim and heartbeat requests accept leases of 1 to 3,600 seconds and default to 60 seconds. Supply the token returned by the claim to subsequent heartbeat and completion calls. You can also set `TIXOLOGY_LEASE_TOKEN` instead of using a token file. Treat claim output, token files, and the token environment variable as credentials.

On workflow preview hosts, `claim-next --stage review --phase release` polls a
single stage. To allow the server to choose among currently authorized build,
review and integration assignments in the same phase, use a comma-separated
selector.

```sh
tixology claim-next --phase release --stages integration,review,build --wait --operation-key worker-42
```

The CLI consumes phase notifications and rechecks the signed queue every 30
seconds while waiting. Reuse the same operation key and selector to replay a
claim. A named integration task that requires provider evidence uses `--stage
integration --task ID --provider-observation FILE`. Release and deployment
roles are outside this dispatcher and are rejected as stage values.

With NIP-98, the CLI signs the HTTP method, full URL, and exact request body. It reports redirects as HTTP errors. Successful response bodies go to stdout, and errors go to stderr.

| Exit | Meaning |
| --- | --- |
| `0` | The server returned success and the CLI wrote the response. |
| `1` | The server returned an HTTP error or local request preparation failed. |
| `2` | Input or configuration was invalid. |
| `3` | The CLI could not confirm the outcome or deliver the complete success response. |
| `4` | Lint reported findings or the graph check returned an unknown result. |
| `5` | The graph check found an infeasible milestone. |

The CLI recovers transient interruptions quietly for up to 15 seconds. Reads can be repeated. For a mutation, recovery depends on whether the request was sent, whether the endpoint guarantees idempotency, and whether a signed read can confirm the outcome. Authorization, invalid input and conflicting independent edits surface immediately. A supervisor that owns a shorter deadline can pass the remaining milliseconds in `TIXOLOGY_RECOVERY_BUDGET_MS`. Zero permits the initial operation and disables retries.

An approval blocked by a claimed tix can wait for the claim to finish. Before retrying it checks the proposal, reviewer and unchanged target version. If recovery requires an operator decision, the CLI reports it.

After exit `3`, a mutation may already have committed. Retry an atomic handoff with the same idempotency key and unchanged JSON. A claim whose response was lost may hold a lease until it expires. Wait for that lease to expire and check tix availability before retrying the claim. For other mutations, verify the resulting state before repeating them.

## Unattended Nostr signing sessions

Before sending an HTTP request, the CLI can reconnect once to the same local
signing socket if the transport drops before a reply starts. This applies to
public key lookup, session checks and signing. The second exchange shares
the original deadline. A zero recovery budget disables this reconnect.
A partial frame, malformed reply, timeout, denial or changed socket stops
the exchange. This recovery never repeats a lease operation or HTTP request.

Start an agent or a shell through `tix session run` while you can approve access
to its Nostr key in the OS credential store. Run it from the enrolled worktree
to use its configured identity, origin and project. Outside an enrolled checkout,
supply the origin and project along with the worker profile.

```sh
tix codex
tix --origin https://tix.example.org --project example --profile my-agent session run -- sh
```

Use `tix codex` for interactive coding in an enrolled checkout. Place Tix
selectors before `codex`. All following arguments go to Codex, including
`--help`. For example, use `tix codex resume` to resume a conversation
in a fresh signing session. An existing verified session is reused.
Incomplete or expired sessions stop startup. For a ticket with a managed
turn binding, use the [bound launcher](../../integrations/agent-turn/README.md#claim-and-launch)
so the claim, hooks and heartbeat stay together.

To use one signing session for multiple Codex launches, start a shell in the
enrolled checkout.

```sh
tix session run -- "$SHELL"
tix session check
tix codex
```

After Codex exits, run `tix codex` again in the same shell. The broker
keeps the same profile and project until you exit the shell. Use a separate
session for each enrolled worktree. Apple code signing identifies the CLI
to Keychain. The Tix broker signs requests to the selected project.

On older CLIs, launch `tix session run -- codex`. Starting plain `codex`
outside Tix leaves it unmanaged. An already-running host cannot inherit a
signer started later. Restart through the launcher when needed.

For a scheduled job on macOS, use `tix session run --no-prompt -- COMMAND`
to fail immediately if startup would require an authorization dialog.

The session loads the key before launching the command. If access is denied
or key loading fails, the host does not start. Descendants use the session
signer through inherited environment variables. If your host filters shell
variables, pass through `PATH`, `TIXOLOGY_SESSION_SOCKET`,
`TIXOLOGY_SESSION_CAPABILITY`, `TIXOLOGY_SESSION_INVENTORY`,
`TIXOLOGY_TURN_BINARY`, and the Tixology selection variables your
invocation uses. The session puts its own executable first on the child's
`PATH` under both CLI names and supplies the same executable to the hooks.

The session pins the signer, origin and project. It ends when
the command exits. Treat the capability value as a credential because a
descendant that holds it can sign within the session's scope. The agent-turn
launcher handles session setup for both individual hosts and supervised
worker loops. Use `tix session check` to verify the inherited signer and,
when a turn binding is set, its live lease.

The signing session keeps bound lease tokens in the OS credential store when
the worker profile, signer, origin and project match the credential inventory.
Credential collection keeps the signing key while a recorded lease is live.
Completion removes the lease token. Credential collection also removes expired
lease tokens.

To recover a live managed lease after the signing session ends:

1. Set `TIXOLOGY_TURN_BINDING` to the previous binding file.
2. Start `tix session run -- COMMAND` with the same signer, origin and project.
   On macOS, use `tix session run --no-prompt -- COMMAND`.
3. Run `tix session check` in the new session.
4. Run `tix status TASK_ID`.
5. Make sure that the claimant and claim generation match the binding.

Other signing sessions store new lease tokens in memory. If the token is
unavailable but the signer still has the live claim, unset `TIXOLOGY_TURN_BINDING`.
Start a new session with the same signer. Run `tix claim-next --turn-binding PATH`
with a new binding path. If the lease ends before this command, the command can
claim a different task. If the signing key is unavailable, contact the task
coordinator.

Run local setup, key management and the scoped-secret runtime separately
from signing sessions.

### Bind an exact claim

Use `tix claim-exact` with an operation file from the coordinator. The caller
must check the coordinator authorization for the exact operation. The CLI
checks the signer and project against the managed signing session.

The operation file contains `origin`, `project`, `ticket`, and `request`.
The request contains `lease_seconds` and `exact`. The `exact` object contains
`operation_id`, `path`, `signer`, `grant`, `version`, and
`previous_generation`. Use JSON `null` only if the task has no previous
generation.

1. Select a new private directory for the isolated destination.
2. Start an unbound session with the enrolled signer.
3. Run the command with the coordinator's operation file.

```sh
tix claim-exact --operation authorized.json --state-dir /absolute/private/destination
```

The CLI saves `operation.json` before it requests the lease. The broker saves
the token in the OS credential store. The CLI then creates `binding.json`.

If the result is uncertain, run the same command with the saved
`operation.json`. Use the same directory and signer. If evidence differs,
stop and contact the coordinator. Use `claim-exact` for recovery of this
operation.

To start one host, set `TIXOLOGY_TURN_BINDING` to the absolute path of
`binding.json`. Use the agent-turn launcher with `--expected-signer` and the
enrolled signer. The one-shot launcher reads the bound task and records the
host receipt in `binding.json.exit.json`. Check the signed task status when
the launch result is uncertain. Compare the host receipt with the turn
binding before a second launch. The managed `--loop` uses queue selection.
Reserved Slot 2 launch automation requires a separate change to perform these
checks before a launch or a restart.

## JWT authentication

Set `TIXOLOGY_ACCESS_TOKEN` to an access token from the server’s configured
issuer. Keep the token in your environment and unset `TIXOLOGY_SECRET_KEY`
when using JWT authentication. Omit `--profile` for JWT commands. Unbound access tokens use Bearer authentication
for reads, including watches.

For mutations, use an access token bound to your P-256 key and set
`TIXOLOGY_DPOP_SECRET_KEY` to that key’s 32-byte hex private scalar. The CLI
sends a fresh proof covering the HTTP method, full URL including its query,
and exact request body. Watches sign the HTTP upgrade target. Keep the proof
key in your environment with the token.

Derive a project-local grant recipient with the token’s exact `iss` and
`sub` claims. The command runs locally without credentials.

```sh
tixology jwt-principal https://issuer.example/ agent-subject my-project
```

Use the resulting `jwt:…` principal as a recipient or assignee in delegation,
handoff, and reassignment. A project’s Nostr operator can pass it as the
recipient to `tixology bootstrap`.

## Preflight a Turtle publication

```sh
tix import turtle /spec/docs/ handbook handbook.ttl --preflight
cat handbook.ttl | tix import turtle /spec/docs/ handbook - --preflight
```

Both commands validate the whole document locally and print JSON with the
hex-encoded v1 `manifest` and a separate `raw_sha256`. Use the same
`--base` value and source bytes to reproduce both values in a new process.
Supply an absolute `--base` for relative IRIs when the document has no
applicable base directive. Turtle syntax errors report the parser's line and
column. A statement that exceeds the part size reports its emission number.

Preflight accepts up to 64 MiB of raw Turtle. Profile 1 uses an anonymous spool
for up to 1,280 packed parts of at most 48 KiB and 256 statements each, for
ceilings of 60 MiB and 327,680 statements. Greedy boundaries can reach the part
limit sooner. The base is limited to 4,096 UTF-8 bytes and the document to 256
distinct blank nodes. Preflight checks the bytes read from the spool against
the manifest before printing the result. The spool is released when the
process exits.

Use `tix import turtle /spec/docs/ handbook handbook.ttl --check` for a
signed capacity check. Use a signer with permission to publish to the
destination. The command reads the service limits without publishing.
A successful check can report `fits: false`. In CI, pipe the report to
`jq -e .fits` to stop on overflow.
Check `.fits` and `.remaining`. Negative values show the excess.
The `.current` field is null if the CLI cannot verify the current sizes.
For modular graphs, use the [repository check](../../docs/ontology/README.md#check-the-capacity-of-a-candidate-commit).
It includes imported modules.

Staged validation reports progress to standard error every 64 advances.
The CLI continues with the same stage for up to 2,048 advances, including
schema checks. If the result is uncertain, check the signed version and
checksum before you retry the original operation.

The inline import route uses its existing 64 KiB JSON envelope and
2,048-statement limit. A preflight result can be reproduced from the source
after an exit. Server-side staging and upload lookup by manifest require
multipart publication support.

<a name="watch-task-status"></a>

## Check task graph solvability

Run `tix graph check --brief` to read the current task and phase graph
assessment. Use `--proposed FILE` to compare a hypothetical change and
`--json` for automation. The report includes wait assumptions and witnesses
for milestones with no completion route. [Graph check reference](../../docs/workflow/graph-check.md).

## Watch tix status

```sh
tixology watch --task review
tixology watch --branch /task/review/ --status completed
tixology status review
```

A watch streams committed status changes as one JSON object per line, with `id`, `path`, and `status`. Choose one task scope with `--task` or `--branch`. The `--status` filter accepts `open`, `claimed`, `deferred`, `completed`, `resolved`, `awaiting_review`, `reviewing`, `held` and `accepted`. Use `tix watch --queue tasks` or `tix approvals list --wait` separately for [queue notifications](../../docs/watches.md). A branch watch requires read permission covering the whole branch. Watches connect directly to the configured origin without using HTTP proxy settings. HTTPS origins use certificate-verified WebSockets.

The status response includes `claimant`, `generation`, and `expires_at` for a current claim with valid authority.
These fields are absent when the status read cannot confirm an active claim.
The status response does not contain the lease token.

Watches start with future changes and do not replay missed events. TCP keepalive probes an idle connection after 30 seconds without sending WebSocket messages. Transient disconnects, including close code 1001, start bounded reconnection. A healthy idle watch can wait longer than 15 seconds. After an interruption, use `tixology status ID` to refresh a tix snapshot. The claim and approval queue waiters automatically recheck the queue after subscribing.

## Open the local dashboard

A branch reader can read observations on the tasks below that branch.
Keep restricted reports outside the viewer’s subtree.
Make a separate viewer identity with a read grant for the task subtree.
Use a signing identity with permission to delegate a read grant for that subtree.
For example, run this command for the `/task/review/` subtree.

```sh
tix subagent new --nogrants --grant read:/task/review/ --identity-out viewer.json
```

Start the dashboard outside an agent signing session.

```sh
tix dashboard review --viewer-identity viewer.json
```

You can also use a separate [OIDC bearer profile](../../docs/federated-auth.md#sign-in-through-an-openid-provider).
Set `dpop` to `false`.
Give the profile's principal a `read` grant for the task subtree.
Select the profile with `--viewer-profile`.

Replace `review` with the ID of a readable phase or task.
The CLI opens the dashboard in the system browser on `127.0.0.1`.
Stop the CLI to close the dashboard session.
The running dashboard keeps its reader key available. After the dashboard
stops, routine credential cleanup can remove an unused reader key.
Provision a new reader identity if cleanup removed the previous key.

The phase view shows up to 128 readable tix and their visible prerequisites.
The phase view shows the latest completed command that the service supplies for each tix.
Open a tix to see its status, accepted comments, timeline and command history.
Select **Older commands** to read an older page of command history.
If a page is no longer available, select **Newest commands**.
When the dashboard is visible and current, it starts a periodic read about five seconds after the last read is complete.
A status change can cause an earlier read.
Allow more time for the service to respond and for the browser to show the result.
Select **Agent runs** to see the accepted run history.
The viewer shows the current claimant, claim generation and lease expiry when the status response supplies these values.
The service supplies these values only for an active claim with valid authority.

For local report counts, use `--activity-reader` with the absolute path to `activity.py` from a trusted agent-turn plugin.
Start the dashboard in the same Git repository.
With a verified current claim, the reader can show a pending report count for a matching run in an enrolled worktree.
The dashboard shows accepted run history while the service permits reads of the task.
The dashboard clears the view when it cannot confirm access.

## Review transient recovery after a run

`tix trace recovery-report` prints a versioned JSON report without contacting
the server or loading a signer. Recovery recording is on by default and
continues after `tix trace disable`. Recovered transients stay out of ordinary
command output. Use `--debug` to see live diagnostics on stderr.

For an isolated report, generate a run ID before launching the commands and
pass the environment variable to every participating process:

```sh
export TIXOLOGY_RECOVERY_RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
# Run the workflow and let its workers finish.
tix trace recovery-report --run-id "$TIXOLOGY_RECOVERY_RUN_ID"
```

Run the report with the same checkout, origin, and project as the commands.
Linked worktrees share the checkout's journal. Commands outside Git use a
separate journal for the origin and project. Failures before project resolution,
including argument parsing failures, go to the local journal for the checkout
or the current directory outside Git. Use `tix trace recovery-report --local`
to inspect those events even when a default project is configured. With no
target, the report chooses that local journal automatically. Without a run ID, use
`--since-ms` with the workflow start time in Unix milliseconds to limit the
report to recent entries in that scope.

Each event records a random invocation ID, an episode and attempt-observation
number, a normalized command path, classified operation, reason and outcome,
finish time, and elapsed microseconds. Nonzero command exits also record a
separate terminal event with the exit status. A quiet successful invocation
without recovery events does not create a journal. `issues` groups episodes by operation and reason. A group has
`repeated_recovered: true` after two or more recovered episodes. An episode
with a terminal failure or without observed recovery counts as unresolved in
the selected evidence. Review the retained events and any known dropped or
evicted counts before drawing conclusions from the summary.

Each private local journal retains at most 512 records, 512 KiB of event data,
and seven days of history, pruned on append and report. It lives outside Git
under `$XDG_STATE_HOME/tixology/recovery` or
`$HOME/.local/state/tixology/recovery`. It stores fixed categories and hashed
scope and workflow identifiers. Request inputs, bodies, tokens, prompts,
paths, and raw error text are excluded. The separate opt-in trace
export and purge commands apply to profiling data.

## Release footprint

On arm64 macOS with Rust 1.96.1, the stripped release binary occupied 3,734,184 bytes (3.56 MiB). Across 100 fresh processes using `TIXOLOGY_SECRET_KEY`, `pubkey` took 3.11 ms at the median and 3.66 ms at the 95th percentile. This includes process startup and local public-key derivation with warm filesystem caches.

Repeat on macOS from the repository root with the release build above.

```sh
cp crates/cli/target/release/tixology crates/cli/target/tixology-stripped
strip -x crates/cli/target/tixology-stripped
python3 - <<'PY'
import os
from pathlib import Path
from statistics import median
from subprocess import DEVNULL, run
from time import perf_counter

binary = Path("crates/cli/target/tixology-stripped")
env = dict(os.environ, TIXOLOGY_SECRET_KEY=f"{3:064x}")  # Public benchmark key
env.pop("TIXOLOGY_ACCESS_TOKEN", None)
env.pop("TIXOLOGY_DPOP_SECRET_KEY", None)
run([binary, "pubkey"], env=env, stdout=DEVNULL, check=True)
times = []
for _ in range(100):
    start = perf_counter()
    run([binary, "pubkey"], env=env, stdout=DEVNULL, check=True)
    times.append((perf_counter() - start) * 1000)
print(f"{binary.stat().st_size} bytes, median {median(times):.2f} ms, p95 {sorted(times)[94]:.2f} ms")
PY
```

## Cloudflare sites

Run `tixology setup` for dev, `tixology setup prod` for production, or
`tixology setup SITE` for a custom site. Setup creates a cold signing profile
and a working epoch profile, prompts for deployment confirmation, and authorizes
the epoch live. Use `--site NAME` or `TIXOLOGY_SITE` from the checkout to
select the site's origin and working profile. `authority epoch` uses the
site's cold profile. `authority epoch ID --working-profile NAME` creates
or reuses the named working profile, authorizes its key, and selects it for
future commands to that site. [Cloudflare setup and operations](../../docs/operations.md)

The [agent workflow guide](../../docs/task-loop.md#predetermined-workflow) covers worker provisioning, resumable claims, scoped proposals, approval queues and credential collection. The [turn hook guide](../../integrations/agent-turn/README.md) covers Codex, Claude Code and Antigravity.

| Command | Project API |
| --- | --- |
| `claim-next`, `next-task` | `POST /tasks/claim-next` |
| `subagent new`, `subagent revoke KEY` | `POST /tasks/provision`, `POST /tasks/provision/KEY/revoke` |
| `suggest FILE` | `POST /proposals` |
| `approvals list`, `approvals show ID` | `GET /proposals`, `GET /proposals/ID` |
| `approvals advance ID` | `POST /proposals/ID/advance` |
| `approve ID`, `reject ID` | `POST /proposals/ID/approve`, `POST /proposals/ID/reject` |
| `turn-update --stdin` | `POST /tasks/ID/turn` |

A proposal may edit a tix's title or description, create a direct child, or replace scoped RDF bindings using Turtle. Provide an expected version for every target. An RDF edit uses `{"kind":"ontology_edit","edits":[{"destination":"/spec/project/","source":"rules","expected_version":0,"content":"<urn:a> <urn:b> <urn:c> ."}]}`; version zero proposes a new binding. Review the result's outcome (`approved`, `rejected`, `stale` or `ineligible`). The proposal audit retains both signer identities.

When approval returns HTTP 428 asking for a schema recheck, run
`tix approvals advance ID` to scan one page or verify one part. Repeat while
`validated` is false. A true value means the scan finished, including when it
found a violation. Review the proposal again before deciding. A separate
`tix approve ID` can still return HTTP 422. You can decline without advancing.

During a staged upload, if the server identifies a schema change at commit
for that source, the CLI revalidates once and tries one more commit. The two
passes share a budget of 1,024 validation steps. Transport retries have their
own recovery deadline. If the pin changes again or the budget runs out, resume
with the same destination, source, input bytes and options once the pin is stable.

When assembling claim context or resuming a bound claim, the CLI appends
`external_references` and `schema` arrays in page order when the server supplies
them. Either group can first appear on a continuation page. Older hosts can
omit them entirely. Null and non-array groups fail the read.

Each automatically assembled context or intake allows up to 4,096 pages,
including the first. This client limit applies even when every cursor is
different. It is separate from the server’s per-page item and byte limits.
Repeated cursors and requests for further pages beyond the limit fail
without printing partial context.

Managed subagent profiles remember the issuing origin and project. From a fresh directory, `tix --profile NAME claim-next` uses those defaults. `tix approvals list --after ID` fetches the next queue page. A proposal ID from the last response's `next` field is a valid cursor. Use `tix request GET /history/proposals/outcomes` for settled outcomes.

## Secret custody

See the [scoped secrets guide](../../docs/scoped-secrets.md) for manager
recipes and local worker sessions.

For environment bundles, pass `--env NAME` once for each variable the
consumer expects. Scalar bundles are delivered on standard input.

## Request deployment access

Use `join` to create or reuse a named local Nostr profile and request enrollment
on a deployment. Use `access request` to submit with a profile you already have.
Add `--elevation` to `access request` when you need additional rights.

```sh
tix --origin https://tix.example.org --project demo --profile operator join \
  --state ./demo-access.json --scope /task/demo/ --permission read \
  --reason "Review work in the demo project"
tix access status --state ./demo-access.json
tix access wait --state ./demo-access.json --timeout-seconds 60
tix access cancel --state ./demo-access.json
```

Each submission requires an explicit origin, project, and profile. The private
state file pins the signer and request, including its operation ID, before the
first network request. Keep that file to resume after a lost response or a new
terminal. Repeat the original command with that same file and unchanged inputs
to recover a pending handoff. Give each recovered handoff a fresh
`--handoff-file` path. Use a new state file for a new request. The
pending request defaults to 900 seconds and the requested grant defaults to
3,600 seconds. Both can be changed at submission.

The CLI writes the approval URL, human code, and locally rendered QR to a
direct foreground terminal. To save them, use `--handoff-file FILE` with a
new filename. That private JSON file contains the URL, code, QR, expiry, and
request fingerprint. Treat the URL, code, and QR as private and share them
only with the intended reviewer. They are omitted from redirected stdout
and from the restart state file. Without a foreground terminal or handoff
file, stderr tells you how to recover the handoff. Repeat the request with
the same inputs and state file. Add `--handoff-file` with a new filename.

Stdout JSON includes `request_id`, `request_sha256`, `expires_at`, `state`,
and `access_verified`. Pending, expired, denied, and cancelled receipts
never assert effective access. After approval, the CLI checks that a live
grant covers the requested scope and permissions for the pinned signer.
If coverage cannot be established, it reports `approved_unverified` or an
endpoint error. The wait command returns success only when access is verified.

## Administer deployment access

Select the deployment with explicit `--origin` and `--project` options.
Use a local Nostr profile or an identity pointer file outside a project
signing session.
List the active grants visible to your signer with `access list`. List the
pending requests that your signer can review with `access pending`. Pass
`--after` with a returned `next_after` value to read the next page.

Read a link, human code, or request ID from a private text file with
`--proof-file`. Put one value on one line. Give the file permissions
`0600`. Use `--proof-stdin` to redirect the value from a private source.
An approval link must match the selected origin.

Use `access inspect` to see the requester, current access, requested rights,
reason, ticket, and agent identity. Add the proposal options to review the
exact grant. Set `EXPIRY` to the intended expiration in Unix seconds.

```sh
tix --origin https://tix.example.org --project demo --profile admin access pending
tix --origin https://tix.example.org --project demo --profile admin access inspect \
  --proof-file ./demo-proof --parent admin-grant --scope /task/demo/ \
  --permission read --expires-at "$EXPIRY"
tix --origin https://tix.example.org --project demo --profile admin access approve \
  --proof-file ./demo-proof --parent admin-grant --scope /task/demo/ \
  --permission read --expires-at "$EXPIRY" --operation-id demo-review-1 \
  --confirm-digest "$REVIEW_DIGEST"
```

Check the proposal and its expiration before you approve it. Set
`REVIEW_DIGEST` to the `review_digest` from the inspection. Use `access deny`
with the same proposal options to deny a request. To confirm interactively,
omit `--confirm-digest` and type the word shown after the review. The CLI
shows the operation ID and digest before it submits the decision. Keep
these values. If the response is lost, repeat the same decision with those
values and the same proof and proposal to read its receipt. A changed
review requires a new inspection.

Use `access grant --preview` to review a direct grant. Use `access revoke
GRANT_ID --preview` to review removal of an active grant. Repeat the same
command with `--confirm-digest` and the new review digest in place of
`--preview` to apply it.

```sh
tix --origin https://tix.example.org --project demo --profile admin access grant \
  --id demo-reader --parent admin-grant --recipient "$NOSTR_PUBKEY" \
  --scope /task/demo/ --permission read --expires-at "$EXPIRY" --preview
tix --origin https://tix.example.org --project demo --profile admin access revoke \
  demo-reader --preview
```

Use `--delegable` to give a scoped grant permission to delegate. To delegate
the permanent deployment superuser role, use `--deployment-superuser` in
place of the scope, permission, and expiration options. Select a named
deployment superuser grant as the parent. For bootstrap with the cold root
identity, omit the parent. The role applies to all projects.

## Browser passkeys

Open `/passkeys` at your Tix site and enter the hexadecimal `public_key` from
`tix --profile NAME whoami`. Choose **Add a passkey** and download the public
registration handoff. Before confirming, check that the origin, account, and
credential fingerprint in the terminal match the site, your account, and the
fingerprint shown by the browser.

```sh
tix --profile NAME --origin https://tix.example.org passkey register-finish tix-passkey-registration.json
```

Type `yes` in the terminal to authorize the registration. Keep the handoff
file as downloaded and use it before the browser challenge expires. The CLI
signs the file's exact bytes for the site's registration endpoint. It reads the
Nostr key through the selected local profile. The browser receives no signing
key. Repeat the process to add a second passkey. Use **Sign in with a passkey**
and **Sign out** on the page to start and end the site's identity session.
That session does not authorize signed Tix operations.
Registration and sign-in have separate challenge quotas. A native listener groups
requests by the socket IPv4 address or IPv6 /64, and the Worker groups them by Cloudflare's network
and edge location metadata. Clients behind the same proxy or network can share
a quota. The server accepts up to 16 passkeys per account and 16,384 across
the installation, and up to 32 active sessions per account.

Passkeys can sign in only while their account holds current deployment
authority. On a standalone server, only the configured operator can register
and sign in. Revoking a passkey ends sessions started with that credential
and any sessions for the same account and origin that predate credential
attribution. Use the base64url credential ID from the registration handoff's
`credential.id` field. If the handoff is unavailable, sign
`POST /v1/passkeys/inventory` with `{"account":"<account-public-key>"}` to find
the ID. See [device enrollment and recovery](../../docs/iam-devices.md) for
inventory fields and device-wide revocation. Use a Nostr authorization over
the exact JSON body and URL. For
example, with the local `tixology-sign` helper configured for the account:

```sh
printf '%s' '{"account":"<account-public-key>","credential_id":"<credential-id>"}' > revoke.json
url=https://tix.example.org/v1/passkeys/revoke
authorization=$(tixology-sign sign POST "$url" < revoke.json)
curl --fail-with-body -H "Authorization: $authorization" \
  -H 'Content-Type: application/json' --data-binary @revoke.json "$url"
```

Revocation deletes the credential's verification material and retains its ID
to prevent rebinding. Retired IDs count toward the lifetime limits of 32 per
account and 16,384 per installation. An account can have at most 16 active
passkeys at one origin.

## Keep a local worker signer available

Use this optional procedure for one trusted command and one managed worker.
Provision the worker first. Use a separate operator shell outside a signing
session. Set `TIXOLOGY_ORIGIN` and `TIXOLOGY_PROJECT`. Use the same values
for each command. Use the worker's lowercase hexadecimal Nostr public key.
These examples use Bash and jq.

```sh
set -euo pipefail
record=$(tix session identity create nostr "$public_key")
agent=$(jq -er '.id' <<<"$record")
generation=$(jq -er '.generation' <<<"$record")
tix session identity list
```

Save the random agent `id` and the current `generation` from the JSON output.
Use these values for `agent` and `generation`. Each change increments the
generation. Get the new value before the next change or launch.

```sh
tix --profile "$worker_profile" session daemon "$agent" "$generation" \
  --interval-ms 1000 -- /absolute/path/to/trusted-worker
```

The daemon reads the managed Nostr profile at startup. On macOS, permit
Keychain access when requested. The daemon keeps the signer in memory.
Each successful exit starts a new worker after the specified delay
(0 to 86400000 milliseconds). Each worker gets a new signing socket and
capability. The daemon keeps the same signer across these launches.
Use `--count 10` to limit the run to ten launches. Use
`--restart-on-tempfail` to allow another launch after exit code 75.
Other failures stop the daemon. Send SIGTERM to stop the daemon and its
current worker. The daemon closes the signing socket before it stops the
worker process group. It sends SIGTERM first. After one second, it sends
SIGKILL to remaining group members. Keep descendants in this group.

After a reboot, sign in and start the daemon again. A user LaunchAgent
can run the same command at login. Use absolute paths and explicit
arguments for the origin, project and profile. Use the same state directory.
Each new daemon requires access to the credential store. On macOS, add
`--no-prompt` for unattended startup. Startup then fails if Keychain needs
user interaction. Keep the daemon running when you restart a worker.
The worker receives a limited environment.
Use a trusted executable and a trusted working directory. The worker
can sign requests for the selected project. Processes with the same
operating system account can change the local registry.

An active Nostr binding protects the matching managed worker key from
credential cleanup for that origin and project. This protection continues
after shutdown and reboot. Earlier CLI versions do not check the registry.
Use the updated CLI for all cleanup operations.

### Change the local attribution record

Use the exact OIDC issuer and subject. The CLI stores these values without
verification. It does not match email addresses. To change a key, remove
the old binding. Add the new public key to the same agent. Use the latest
generation for each command.

```sh
set -euo pipefail
generation=$(tix session identity bind "$agent" "$generation" oidc "$issuer" "$subject" | jq -er '.generation')
generation=$(tix session identity unbind "$agent" "$generation" nostr "$public_key" | jq -er '.generation')
generation=$(tix session identity bind "$agent" "$generation" nostr "$new_public_key" | jq -er '.generation')
```

To retire the entire agent, run the following command separately.

```sh
tix session identity retire "$agent" "$generation"
```

A change to the agent stops its daemon. The daemon rejects stale generations.
Use the new generation to start it again after a binding change.
Retirement preserves the local
history, including generation numbers and Unix timestamps in seconds.
Create a new agent with a new credential after retirement. The registry
reserves each earlier credential for its original agent in this project
at this origin. The registry stays in the local credential inventory
directory in a separate `agents-*.json` file. Protect that directory.
These commands do not change server permissions, leases or grants.
Revoke server access separately when necessary.
