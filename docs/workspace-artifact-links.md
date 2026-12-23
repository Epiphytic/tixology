# Reuse artifacts across projects and ontologies

Open `/v1/artifact-links` on the deployment origin and sign with a Nostr browser extension, or use `tix artifact` with a local Nostr profile. Artifact records remain in their source project. Multiple nodes and graph revisions can link to the same record, independently of who registered the artifact or attached each link.

```sh
tix --project source artifact create "$ARTIFACT" https://example.invalid/report "Review evidence"
tix --project source artifact list
tix --project source artifact inspect "$ARTIFACT"
tix --project destination artifact attach ticket review source "$ARTIFACT" --relation cites
tix --project destination artifact resolve ticket review
tix --project source artifact reverse "$ARTIFACT" destination
tix --project destination artifact detach ticket review
```

Create uses the existing artifact catalog. Supply a 32-character lowercase hexadecimal ID. The CLI and browser create external HTTPS records. The catalog's existing archive upload API also supports bytes. Listing requires read access to the artifact catalog and returns up to 100 records. Use **Next catalog page** in the browser or pass the returned `after` value to `tix artifact list --after`.

## Ontology revisions

To write structured data without creating a ticket, submit an `ontology_patch` proposal with a destination branch, source, expected version, and RDF additions or retractions. Use `tix suggest change.json` and have a second authorized account review it with `tix approve PROPOSAL`. Schema validation and review apply as usual. Larger ontology publications can use the signed RDF stage API.

```sh
tix --project destination artifact attach-graph evidence source "$ARTIFACT" /spec/research/ notes 1
tix --project destination artifact resolve-graph evidence
tix --project destination artifact detach-graph evidence
```

Graph links bind an exact graph revision. They appear in reverse results while the revision remains readable under the project's RDF retention and access rules. A staged publication can retain old revisions. An inline graph head can supersede its previous content. The link is stored separately from RDF assertions, so attaching or detaching does not edit the published graph. Generic RDF and external-reference writes reject catalog artifact IRIs. The signed artifact link API performs the required source check.

## API

| Method and path under `/projects/{project}` | Purpose |
| --- | --- |
| `GET /artifacts` | Discover source catalog records |
| `PUT /artifacts/{id}` | Register an artifact in the selected catalog |
| `GET /artifacts/{id}` | Inspect an artifact |
| `PUT /nodes/{node}/artifact-links/{link}` | Attach to a ticket or specification node |
| `GET /nodes/{node}/artifact-links/{link}` | Resolve a node attachment |
| `DELETE /nodes/{node}/artifact-links/{link}` | Detach from a node |
| `PUT /ontology-artifact-links/{link}` | Attach to an ontology graph revision |
| `GET /ontology-artifact-links/{link}` | Resolve a graph attachment |
| `DELETE /ontology-artifact-links/{link}` | Detach from a graph |
| `GET /artifacts/{id}/reverse-links/{destination-project}` | List accessible reverse links in one destination |

A node attachment body is `{"source_project":"source","artifact":"…","relation":"cites"}`. A graph attachment wraps the same body as `artifact_link` and adds `graph`, such as `{"destination":"/spec/research/","graph_source":"notes","graph_version":1}`. Supported relations are `references`, `cites`, `tracked-as`, and `related-to`.

The signed mutation must pass source catalog read and link authorization and destination read and write authorization. Resolution checks both projects each time. Reverse lookup takes a specific destination project and returns up to 100 visible node and graph links per page. Use **Next links page** in the browser, `tix artifact reverse --after CURSOR`, or `?after=CURSOR` on the signed API. Each cursor advances past the last returned link and each page checks current access. Graph authorization also checks graph references to protected nodes. Resolution returns no result after detachment or retirement of a graph revision. After an inline revision is retired, signers with current source permission and stored destination branch read and write grants can retry an identical attach or detach the old link. Repeating detachment returns the recorded outcome.

Each attachment ID is idempotent for its original intent and remains reserved after detachment. Use a new ID to reattach. Each node and exact graph revision supports 64 attachment records over its lifetime, including detached records. Node links survive reopening. Attachment writes observe existing node lifecycle fences. The deployment validates source permission and applies destination authorization inside the destination transaction. Only the destination stores a link, so a failure can be retried without synchronizing independently written reverse records.

## Local verification

Run from the repository root:

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/artifact_links.py --profile
PYTHONPATH=crates/native/scripts python3 -B qa/artifact_links.py --host workerd --profile
PYTHONPATH=crates/native/scripts uv run --no-project --with playwright==1.66.1 \
  python -B qa/artifact_links.py --browser --cli /path/to/tix
```

The fixture uses synthetic identities and disposable storage. The profile fills one node's lifetime 64-link inventory, checks overflow, then measures 32 resolutions and eight reverse lookups. Use `--regression reverse` to exercise pages with 320 inaccessible links ahead of 101 visible links, and `--regression stale` to check retry and detachment after a graph advances.

On the local macOS development host, native SQLite took 10.113 s to attach 64 links and verify overflow, and 1.946 s for the 40 signed reads. Local workerd took 0.663 s and 0.342 s respectively. Both timings include fixture signing and HTTP.
