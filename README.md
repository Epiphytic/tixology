# Tixology

Tixology is a Rust task and specification graph for agents. It stores each project in a local SQLite database or a SQLite-backed Durable Object on Cloudflare. The [delivery plan](docs/plan.md) tracks the implemented milestones.

The [CLI reference](crates/cli/README.md) lists agent commands, and the [task loop](docs/task-loop.md) walks through a parent-to-child handoff. The [native server guide](crates/native/README.md) covers local startup. The [authority guide](docs/authority.md) shows how to sign requests, bootstrap a project, and delegate a branch to a subagent.

## Context exports

Run `tixology export yaml selection.json` to export context for an agent. Use `jsonld` or `turtle` for linked-data tools. For example, this selection includes one hop from a project specification and two from an agent role:

```json
{"mode":"neighborhood","roots":[{"id":"project","depth":1,"layer":"project"},{"id":"reviewer","depth":2,"layer":"role"}]}
```

Use `{"mode":"forest"}` for all readable nodes or `{"mode":"subtree","id":"parser"}` for one canonical branch. Boundary markers identify readable neighbors that fell outside the neighborhood. Retrieve one with `tixology read ID`. The [ontology vocabulary](crates/ontology/README.md) describes the fields and relation types.

The [project memory guide](docs/history.md) covers scoped search, history limits, and recording decisions against a commit.

The [watch protocol](docs/watches.md) describes task and branch subscriptions, status filters, and reconnecting clients.

The [operations guide](docs/operations.md) covers native startup, snapshots, restore, and Worker deployment. The [JWT guide](docs/jwt.md) covers issuer configuration and proof-bound writes.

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
