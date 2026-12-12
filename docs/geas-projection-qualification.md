# Phase 0 Geas projection qualification

The pinned Geas export fits one signed RDF import on native SQLite and local workerd. Use bounded multipart publication for larger repository graphs and for a full-IRI Geas export that exceeds the single-request limit. The normal CLI can publish over the staged protocol from [PR #92](https://github.com/Epiphytic/tixology/pull/92).

The [linked RDF publication plan](superpowers/plans/2026-12-05-linked-rdf-publication.md) records 2,357 parsed triples and 353,859 expanded bytes for repository history at `58aee62`. Both measurements exceed the single-import limits of 2,048 triples and 262,144 expanded bytes. Its 111,867-byte Turtle source takes 113,911 bytes in the compact JSON request for destination `/history/repository/` and source `history-58aee62`. The request limit is 65,536 bytes. The `repository-ontology-import-budget` tix tracks this regression. The staged qualification in `qa/rdf_stage.py` publishes the repository graphs through signed CLI requests and checks replay and restart. The repository ontology export test compares the exported graphs with the canonical sources.

The qualification uses prefix compaction to measure the effect of serialization. The compact graph also replays against the raw import under the default conflict policy. Both hosts return a skipped receipt and keep version 1. Any change to the Geas projection that adds evidence fields must repeat the signed import and evidence checks with the new input. Use the normal CLI for inputs that need staged publication.

## Source and evidence

The [Apache-2.0 Geas revision](https://github.com/Epiphytic/geas/tree/9490a901db509fc30ed88967391826c2a1d2f877) supplies `tests/fixtures/fluoridation_knowledge.yaml` and five Markdown files in `tests/fixtures/fluoridation_corpus/`. Their SHA-256 values, the canonical truth snapshot and record digest, and the claim and evidence IRIs are in the [fixture pin](../qa/fixtures/geas-fluoridation.json). The upstream corpus describes its research excerpts as fixture paraphrases. The verified source versions here are the immutable Git-backed fixture files. Original research publications and their passages remain unverified.

The fixture builds in a disposable checkout and source store. Geas's canonical ingest APIs accept a fixed clock for source versions and accepted knowledge records. The Geas CLI then runs `truth-snapshot`, `projection-build` and `topic-export concept:community-water-fluoridation <output> --database <database> --as-of 2026-08-02T12:00:00+00:00 --format turtle`. The Turtle SHA-256 is `3913dd9ba2dec040d92b6c8ffca1fab1e2e7b03cca2544bdb55106582e424cd5`.

The export contains seven claims, two controversies, three knowledge gaps, three threat observations, five source versions and eight evidence nodes. The caries controversy links the CDC assertion and the Cochrane position questioning the benefit. The verifier follows `geas:supportedBy` and `prov:wasDerivedFrom`, checks the revision-pinned locator and source SHA-256, resolves each `text_quote` exactly once in the identified source, and checks the exact UTF-8 text digest against the immutable Geas evidence record. Both host exports preserve these links and values.

| Position | Pinned source | Verified character ranges, half-open |
| --- | --- | --- |
| CDC assertion | `01_cdc.md`, SHA-256 `e779ad7566105a7cdc25b104871cce0927a469cf53add1f852757d1b913e868b` | `[342, 421)` |
| Cochrane question | `02_cochrane.md`, SHA-256 `89091affcd36b4dcd67da90d7eaa5be9347ad173cbf4ef6325284192e6f97c31` | `[301, 355)`, `[507, 579)` |

**Evidence fields.** The selected anchors carry an exact quote and selector type. They have no precomputed ranges, and the RDF export omits the exact-text SHA-256 present on the immutable Geas evidence record. The QA verifier derives the ranges locally. A Phase R adapter can preserve the quote selector as supplied and obtain the digest from the verified evidence record, or compute it after resolving the quote against the verified source version. Source blobs stay in Geas and the QA path uses only the local public corpus. Citation locators and corpus text are data throughout.

## Measured sizes and limits

The Geas export contains 549 triples, zero blank nodes and zero Tixology-local node references. The five source blobs total 3,155 bytes, measured separately. The native and Worker exports both serialize to 82,696 bytes with SHA-256 `a5e3c108c4c95716cfd2affb089c51b896d92f75c4cd70c2e0f4f934d9821da1`.

| Encoding | RDF bytes | JSON import body bytes | Result on both hosts |
| --- | ---: | ---: | --- |
| Geas CLI Turtle | 62,234 | 63,889 | Imported and replayed. 1,647 bytes of request headroom. |
| Compact Turtle describing the same graph | 32,604 | 34,366 | Imported and round-tripped. 31,170 bytes of headroom. |
| Expanded N-Triples | 82,696 | 84,348 | 413 at the request boundary. |

The same 341 signed requests ran on each host. The request-byte counts include the JSON envelope. Both hosts returned the expected error bodies for the request limit and the RDF processing limits.

| Boundary case | Request bytes | HTTP on both | SQLite / workerd ms |
| --- | ---: | ---: | ---: |
| 64 KiB minus one byte | 65,535 | 200 | 5.251 / 3 |
| 64 KiB exactly | 65,536 | 200 | 5.235 / 3 |
| 64 KiB plus one byte | 65,537 | 413 | 0.005 / <1 |
| 1,000 parsed triples | 15,003 | 200 | 7.540 / 2 |
| 2,048 parsed triples | 31,771 | 200 | 19.203 / 5 |
| 2,049 parsed triples | 31,787 | 413 | 5.975 / 4 |
| 10,000 generated triples | 159,004 | 413, request | 0.005 / <1 |
| 100,000 generated triples | 1,689,005 | 413, request | 0.002 / <1 |
| 256 blank nodes | 4,097 | 200 | 6.671 / 2 |
| 257 blank nodes | 4,113 | 413 | 9.986 / 2 |
| 262,144 expanded RDF bytes | 20,821 | 200 | 11.252 / 3 |
| 262,145 expanded RDF bytes | 20,846 | 413 | 5.556 / 2 |
| 256 distinct local references | 12,704 | 200 | 6.928 / 6 |
| 257 distinct local references | 12,753 | 413 | 6.307 / 7 |

The expanded-byte and local-reference rejections were attempted replacements. The original graph remained readable at version 1 after both failures. The 256-reference success used 257 pre-created, readable local nodes, with 256 referenced by the accepted graph. The large generated workloads measure rejection at the request boundary. Assertion-index rebuild and query scalability are later-phase work.

## Reproduce

Run from the Tixology repository root. Set `GEAS_CHECKOUT` to a public checkout containing the pinned commit. Use Python 3.12 or later and the Geas lockfile's `dev` extra. The compact size uses the locked rdflib 7.6.0 serializer. Use Rust with `wasm32-unknown-unknown`, `worker-build`, and workerd `1.20261129.1`. With the dependencies and tools installed, the qualification runs offline.

```sh
export GEAS_CHECKOUT="$HOME/.local/state/tixology/phase-0/geas-upstream"
qa_env=$(mktemp -d)
geas_revision=9490a901db509fc30ed88967391826c2a1d2f877
git -C "$GEAS_CHECKOUT" show "$geas_revision:pyproject.toml" > "$qa_env/pyproject.toml"
git -C "$GEAS_CHECKOUT" show "$geas_revision:uv.lock" > "$qa_env/uv.lock"
UV_PROJECT_ENVIRONMENT="$qa_env/venv" uv sync --locked --python 3.12 \
  --extra dev --no-install-project --project "$qa_env"
"$qa_env/venv/bin/python" -B -m unittest discover -s qa -p test_geas_qualification.py
(cd crates/worker && worker-build --release --locked)
"$qa_env/venv/bin/python" -B qa/geas_qualification.py "$GEAS_CHECKOUT" \
  --workerd "$(command -v workerd)" --samples 20
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
```

The seven fixture tests cover the pin, exact evidence for both claims, a missing source-version link, an absent quote, an overlapping match, a different unique quote from the same source, and compact replay. The cross-host QA sends the same disposable NIP-98 requests through the production Axum router with on-disk SQLite and the production Wasm Worker with a SQLite-backed Durable Object. The socketless transports keep the test usable where loopback listeners are unavailable. Timings start after request construction and end after reading the handler response. They exclude client signing, network transport and Python verification. The workerd clock reports whole milliseconds.

The release builds use main revision `bef1f11020967043ff4ae580d9d90767356de04c` with this qualification patch. The host was macOS 26.6 arm64 with Rust 1.96.1, Python 3.12.13 and workerd `1.20261129.1`. The measurements use 20 requests per operation after the initial create, replay and export. Times are p50 / p95 in milliseconds.

| Operation | Native SQLite | Local workerd |
| --- | ---: | ---: |
| Import into a fresh source binding | 5.890 / 6.186 | 5 / 6 |
| Replay the identical source | 5.922 / 6.349 | 5 / 7 |
| Export the stored source | 5.086 / 15.504 | 1.5 / 2 |

The first export took 4.956 ms on native and 2 ms on workerd. The production Worker Wasm and shim totaled 3,566,501 bytes, or 1,169,209 bytes when gzip-compressed together. These are local handler measurements. Hosted Worker CPU, peak memory, network latency, and large accepted snapshot capacity remain unmeasured.

## Verification status

The fixture tests, signed host qualification, repository ontology test, native formatting and Clippy passed. The existing staged RDF tests passed on SQLite (12 tests) and in the CLI integration suite (six tests). The initial `make check` stopped in the agent-turn suite. A standalone rerun passed all 70 agent-turn tests. In the first standalone `qa/run.py` run, the native staged RDF fixture claimed a tix on the server and then stopped during local lease bookkeeping. A later run of the five CLI conformance tests passed on each host. It verified the direct-import limit of 2,048 statements, CLI staged publication and export of 2,049 distinct triples, and the 256-node blank-node limit on both paths.

Phase 0 run `f8d773a2b35c0665d007961c0b4e83f1` recorded signed CLI activity against the live claim in a private local trace store. The default trace store denied access before the local capture started. The local capture begins after launch and has no initial prompt, assembled instructions, or accepted completion event. It does not establish the Phase P host-delivery gate. See the [signed tix comments](https://tix.dev.epiphytic.org/projects/tixology/tasks/import-6d156a679c2a7bbfa0be0082494258c1ea2eeed40c0ac789e395cdd02a320249/turns?after=0) for the review handoff and capture results.

## Replay repository and Geas graphs

Use the pinned Geas environment and `GEAS_CHECKOUT` from the setup above. Run
each command at the Tixology root. The tests read the ontology modules from
the current Git commit. They use a new local project for each host.

```sh
cargo build --locked --release --manifest-path crates/cli/Cargo.toml --bin tix
cli=crates/cli/target/release/tix
"$qa_env/venv/bin/python" -B qa/repository_graph_roundtrip.py native --cli "$cli"
"$qa_env/venv/bin/python" -B qa/repository_graph_roundtrip.py workerd --cli "$cli"
```

The test verifies the pinned Geas export and its evidence. It publishes the
specification, vocabulary, history and Geas graphs and compares each full
export with its input by RDF graph isomorphism. It replays each binding with
the default conflict policy, first with the original graph and then with a
different statement order. Distinct operation IDs force independent imports.
The signed checksum response must stay equal, including source version 1.
A separate source tests blank node renaming even when the checked-in graphs
contain no blank nodes.

For a sharded history snapshot, the test checks each shard and the manifest.
It reconstructs the full graph before and after replay and verifies that
the repository publisher recognizes the existing snapshot.

At `0ae0bdbc`, the vocabulary had 94 triples, the specification had 6,792
and the history had 15,354. None used blank nodes. The test uses the
publisher's Turtle parser to preserve literal spelling during comparison
and replay. A negative check requires distinct RDF terms for timestamps
that use `Z` and `+00:00` for the same instant.
