# Tixology

Tixology is a continuous software delivery system for teams of agents. Its ontology records what the software should do, why the team made a decision, and which features depend on it. Each time an agent claims work, Tixology gives it a fresh view of the project knowledge it can read. Work records are called **tix**, singular and plural.

The service is written in Rust and runs locally on SQLite or on Cloudflare in a SQLite-backed Durable Object. The [delivery plan](docs/plan.md) tracks the implemented milestones.

The [CLI reference](crates/cli/README.md) explains how to store named Nostr identities in the OS keystore and lists agent commands, and the [tix loop](docs/task-loop.md) walks through a parent-to-child handoff. The [native server guide](crates/native/README.md) covers local startup. The [authority guide](docs/authority.md) covers deployment-wide cold roots, working epochs, branch delegation, and key revocation.

## Why Tixology exists

Suppose a worker starts in the morning. At noon, another agent records an accepted change to a shared interface. When the worker claims an integration tix that afternoon, it should see the new contract, the decision behind it, and any work already underway on that interface. **The time to refresh context is when the agent takes the tix.** Today intake retrieves readable specifications and linked decisions while preserving the assignment and its pinned rules. Automatically surfacing other agents’ intersecting tix is the next gap. See [what agents receive at intake](docs/intent-at-intake.md).

Agents can propose changes as they work. A lead can delegate a subset of its own authority under a separate identity, and the project keeps a record of who proposed, approved and completed work. A task-scoped secrets catalog tells an agent what it may request. A designated provider resolves authorized requests and encrypts delivery to the recipient. See the [secrets guide](docs/scoped-secrets.md).

A **predetermined workflow** starts with a tix tree and known dependencies. A **dynamic worker pool** can start with one tix: workers suggest follow-ups, reviewers approve them, and waiting workers claim newly eligible work. Both use the same tix and authority model. See the [workflow examples](docs/task-loop.md#predetermined-workflow) and the [Codex, Claude Code and Antigravity plugin](integrations/agent-turn/README.md). A [phased coordinator](docs/task-loop.md#phased-coordinator-approach) owns one phase and dispatches each eligible tix to a fresh agent session.

## Install and initialize the CLI

Download the installer from `main`. It selects the release binary for your operating system and architecture and verifies that Epiphytic’s self-hosted release workflow signed it at the commit identified by the release tag. It installs `tix` and its `tixology` alias in `~/.local/bin`. The verification step requires an authenticated GitHub CLI with `gh attestation verify --source-digest` support.

```sh
curl -fsSLo setup.sh https://raw.githubusercontent.com/Epiphytic/tixology/main/setup.sh && bash setup.sh
export PATH="$HOME/.local/bin:$PATH"
tix init
```

Release binaries target GNU/Linux (Ubuntu 22.04, glibc 2.35) and macOS on x86-64 and ARM64. Installing from a checkout also provides both commands with `cargo install --locked --path crates/cli`. Deploy dev and prod locally from an operator checkout. For a first Cloudflare deployment, [sign in with the Cloudflare CLI and discover the account and zones](deploy/cloudflare/credentials.md), then use `tix init deploy dev` or `tix init deploy prod`. See the [CLI reference](crates/cli/README.md) for local configuration and the [operations guide](docs/operations.md) for deployment.

For repository defaults and dedicated tix or phase identities, see [Git worktree setup](crates/cli/README.md#git-worktrees). The [agent-turn plugin](integrations/agent-turn/README.md#configure-a-worktree) includes the worktree setup skill for Codex and Claude Code.

## Context exports

Run `tixology export yaml selection.json` to export context for an agent. Use `jsonld` or `turtle` for linked-data tools. For example, this selection includes one hop from a project specification and two from an agent role:

```json
{"mode":"neighborhood","roots":[{"id":"project","depth":1,"layer":"project"},{"id":"reviewer","depth":2,"layer":"role"}]}
```

Use `{"mode":"forest"}` for all readable nodes or `{"mode":"subtree","id":"parser"}` for one canonical branch. Boundary markers identify readable neighbors that fell outside the neighborhood. Retrieve one with `tixology read ID`. The [ontology vocabulary](crates/ontology/README.md) describes the fields and relation types.

The [project memory guide](docs/history.md) covers scoped search, history limits, and recording decisions against a commit.

The [watch protocol](docs/watches.md) describes tix and branch subscriptions, status filters, and reconnecting clients.

The [operations guide](docs/operations.md) covers native startup, snapshots, restore, and deploying separate Cloudflare Workers from a private `.env` with Terraform. The [JWT guide](docs/jwt.md) covers issuer configuration and proof-bound writes. For browser login, SPIFFE workloads, or pool-wide reads with per-agent tix grants, see the [federated authentication guide](docs/federated-auth.md).

## Verification

Run `make check` to execute Rust tests, lint the native and Wasm targets, exercise restart and rollback, and run the same signed HTTP fixture against the native server and local workerd. Install Rust and Clippy, the wasm32-unknown-unknown target, SQLite with FTS5, Python 3, Node.js with npx, curl, and worker-build 0.9.0. The [conformance guide](qa/README.md) includes individual commands and the footprint baseline.

Run `make profile` to measure signed HTTP reads and writes for both local runtimes.

## Repository ontologies

The [as-built specification](docs/ontology/specification.ttl) maps capabilities to implementation and verification. The [repository history](docs/ontology/history.ttl) connects pull requests and design decisions to those same capabilities. Load both Turtle files with the [shared vocabulary](docs/ontology/vocabulary.ttl) to query across them. The [repository instructions](AGENTS.md) describe how to maintain them.

For example, this SPARQL query lists decisions affecting delegated authority and the PR that recorded each one.

```sparql
PREFIX tx: <urn:tixology:repo:>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT DISTINCT ?decision ?pr WHERE {
  ?entry a tx:Decision ; rdfs:label ?decision ; tx:affects ?area ; tx:recordedIn ?change .
  ?area tx:partOf* tx:authority .
  ?change tx:url ?pr .
}
ORDER BY ?pr ?decision
```

### Import Turtle and Beads files

Configure the CLI origin, project and signing credentials as above. Choose a stable source name for each collection and reuse it when uploading revisions to the same destination.

```sh
tixology import turtle /spec/repository/ specification docs/ontology/specification.ttl
tixology import beads /task/release/ tracker .beads/issues.jsonl
tixology import beads /task/release/ tracker .beads/issues.jsonl --sync
tixology import turtle /spec/repository/ specification new.ttl --policy trust_import
tixology import turtle /spec/repository/ guide guide.ttl --base https://example.org/guide/
echo '{"mode":"import","destination":"/spec/repository/","source":"specification"}' | tixology export turtle -
```

Beads accepts an issue, an array of issues, or one issue per line. Use `-` as the filename for standard input. Omitted issues stay in place. For included issues, omitting `dependencies` preserves source-managed dependencies and `[]` clears them. A committed batch returns counts named `created`, `updated`, and `skipped`.

| CLI policy | Behavior when content differs |
| --- | --- |
| `conflict_on_change` | Reject the batch. This is the ordinary import default. |
| `trust_import` | Apply the incoming record. |
| `trust_tixology` | Keep the existing record. Create missing records. |
| `last_updated` | Keep the later record. Reject differing content if a clock is missing or tied. This is the Beads `--sync` default. |

An explicit `--policy` overrides the sync default. Beads supplies its own `updated_at`. For Turtle, supply the graph revision with `--updated-at 2026-12-03T12:00:00Z` to participate in clock comparisons. Each request signs a JSON envelope containing the destination, source name, format and UTF-8 content. Relative Turtle IRIs require an in-document base or an absolute `--base` IRI. With `--base`, the CLI sends resolved statements. The 64 KiB request limit includes JSON escaping and any expansion from resolving IRIs. Give each Turtle file its own source name to replace and export its assertions independently.

Imported owner and path fields remain source data. Tixology derives native tix IDs and paths from the project, destination, source and issue ID. Only Beads `blocks` relationships affect scheduling. A `closed` issue requires `closed_at`. Other source statuses remain in the document and map to an open native tix. An active lease prevents content changes. Under `/history/`, append a new revision as a new Turtle source. An existing history source accepts identical replays and policy skips.

When Tixology has already completed an imported tix, a later closed Beads record can update its fields and preserve its own `closed_at` in the source document. The native completion time remains the time recorded by Tixology. An import that would reopen that native completion returns a conflict.
