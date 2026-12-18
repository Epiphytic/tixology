# Managed resources

Start with the [operator quickstart](operator.md) to manage a local listener or reconnect to signed work.

Use the [managed vocabulary](vocabulary.ttl) for a project snapshot. The
[Rust model](../../crates/ontology/src/managed_resources.rs) checks each
statement. This graph is separate from the repository specification and
the ticket graph. The library does not provision hosts or grant access.

## Identify a resource

Use `ResourceId::new` with a project, a permanent kind and an opaque ID.
For example, the agent with ID `build/2` in project `demo` has this IRI.

```text
urn:tixology:managed:resource/demo/agent/build%2F2
```

The encoder uses the same UTF-8 percent encoding as the ticket graph.
Each kind has a fixed path, such as `agent-template` or `workflow-execution`.
Keep the ID when a display name changes. Never assign it to another resource.
A host identifies one project enrollment. The same physical host can have
a different enrollment in another project. Links cannot cross projects.

Use public identifiers only. Keep credentials, command arguments and
transcript contents out of the graph. Encoding an ID does not hide its value.
The provider that owns an agent or service can differ from the provider
of the host. Ownership and supervision describe relationships. Neither
relationship gives the subject permission to run a command.

## Track placement and output

An installation places one agent or service on one host. Give a new
placement a new ID. To retire a placement, set its desired state to
`retired`. Keep the observed state at `running` until the host reports
`stopped`. Keep the installation and its assignment for history.

Give each replacement session a new ID. Link it to the previous session
with `previousSession`. Use a separate run for each execution of a command.
Keep an artifact ID per output occurrence. Two runs can produce the same
bytes. Use this query to find the outputs of one session.

```sparql
PREFIX m: <urn:tixology:managed:>
SELECT DISTINCT ?artifact WHERE {
  ?artifact m:artifactRun/m:runCommand/m:commandSession
            <urn:tixology:managed:resource/demo/session/s1> .
}
```

Check artifact lineage before export. On restart, pass the parsed triples
to `from_triples` before you remove duplicates. It checks the declarations,
types, links, state values and lineage. It rejects duplicate assertions.
Use `artifacts_for_session` on the validated graph. The query does not
combine the outputs of previous sessions.

## Limit heartbeat storage

Set the capacity when you create the heartbeat projection. Only activation
can allocate a slot. Each slot holds a generation and the latest sequence.
A new activation replaces the generation. Retirement frees the slot.
An old generation or a repeated sequence cannot update the slot.

The projection lasts for one supervisor process. Do not replay messages
from an earlier supervisor into a new projection. A transport must check
the supervisor identity and epoch before it delivers observations.
The durable graph does not contain heartbeat samples.

Run the contract tests and the capacity measurement from the repository root.

```sh
cargo test --release --locked --manifest-path qa/Cargo.toml --test managed_resources -- --include-ignored --nocapture
```
