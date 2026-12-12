# Repository code ontology and search implementation plan

## Implementation status at 12 December 2026

**Semble is the default.** The local index and ranked search shipped in
smaller changes than the three PRs proposed below. The historical checkboxes
and quoted search rule describe that proposal. For current instructions,
follow [AGENTS.md](../../../AGENTS.md#qualified-local-code-search) and the
[code-search skill](../../../integrations/agent-turn/skills/code-search/SKILL.md).
This review covers [main at d78b67f1](https://github.com/Epiphytic/tixology/commit/d78b67f12cdfeaca0e18e75a415d1de855dd7b1e).
The original text comes from [the draft of #247](https://github.com/Epiphytic/tixology/commit/f74accb559b023e0a239d7c5ffcbba4ad815313f).

### Local graph and verification

- **Extraction shipped.** UTF-8 ranges, Markdown sections, Python records
  and Rust SCIP evidence feed [shared symbol identities](../../../crates/cli/src/symbols.rs)
  ([#286](https://github.com/Epiphytic/tixology/pull/286), [#287](https://github.com/Epiphytic/tixology/pull/287), [#289](https://github.com/Epiphytic/tixology/pull/289), [#291](https://github.com/Epiphytic/tixology/pull/291), [#292](https://github.com/Epiphytic/tixology/pull/292), [#293](https://github.com/Epiphytic/tixology/pull/293)).
  Coverage depends on the analysis profile. The [Rust extractor](../../../crates/cli/src/rust_source.rs)
  documents unresolved tokens and macro expansion gaps.
- **Generation shipped locally.** Git supplies tracked source and
  [reviewed links](../../ontology/code-links.json). The
  [generator](../../../crates/cli/src/code_graph.rs) writes Turtle under
  `docs/ontology/code/` with [limits](../../../crates/cli/src/code_graph/bounds.rs)
  of 256 KiB and 2,048 triples per module ([#294](https://github.com/Epiphytic/tixology/pull/294), [#295](https://github.com/Epiphytic/tixology/pull/295), [#297](https://github.com/Epiphytic/tixology/pull/297), [#298](https://github.com/Epiphytic/tixology/pull/298)).
  The reviewed checkout tracks no generated corpus. Run `tix code index refresh`
  to generate it, then `tix code index check` to compare against the checkout.
  Hosted code graph publication remains outside this implementation.
- **Verification shipped.** The [SHA-256 manifest](../../../crates/cli/src/code_graph/manifest.rs)
  starts at `docs/ontology/code/manifest/root.json`. Use
  `tix code index verify --root-sha256 DIGEST PATH` for a selected Turtle
  file relative to the output directory. Supply a trusted root digest.
  [Semantic checks](../../../qa/support/code_ontology.rs) exercise graph links
  and bounds ([#299](https://github.com/Epiphytic/tixology/pull/299), [#300](https://github.com/Epiphytic/tixology/pull/300), [#301](https://github.com/Epiphytic/tixology/pull/301)).

### Freshness and review

- **Local checks shipped.** [Reproducibility QA](../../../qa/code_reproducibility.py)
  compares two disposable checkouts ([#302](https://github.com/Epiphytic/tixology/pull/302)). The
  [staged check](../../../crates/cli/src/code_graph/staged.rs) reads the
  effective Git index, including staged output ([#303](https://github.com/Epiphytic/tixology/pull/303)). Stage the generated
  files before running `tix code index check --staged`. The
  [Beads hook](../../../.beads/hooks/pre-commit) opts in with
  `TIX_CODE_INDEX_STAGED=1`. The [PR procedure](../../../qa/README.md#staged-code-index)
  is a local macOS ARM64 gate ([#304](https://github.com/Epiphytic/tixology/pull/304)). A required hosted PR check remains
  unverified.
- **Edit tracking is opt-in.** The [edit recorder](../../../integrations/agent-turn/scripts/code_index_dirty.py)
  marks worktree changes ([#305](https://github.com/Epiphytic/tixology/pull/305)). [Atomic publication](../../../crates/cli/src/code_graph/atomic.rs)
  protects refreshes ([#306](https://github.com/Epiphytic/tixology/pull/306)). A recorded edit alone cannot establish freshness.

### Search and qualification

[Exact search](../../../crates/cli/src/code_graph/search.rs), bounded metadata
and ranking shipped in [#307](https://github.com/Epiphytic/tixology/pull/307), [#308](https://github.com/Epiphytic/tixology/pull/308) and [#309](https://github.com/Epiphytic/tixology/pull/309). The CLI accepts
`tix code search QUERY` with `--lang`, `--path`, `--limit` and `--json`.

The [performance baseline](../../../qa/code_performance_baseline.json) from
`d2b02e60` ([#310](https://github.com/Epiphytic/tixology/pull/310)) recorded 40 samples on an Apple M5 Max running macOS.
Both measured p95 values met the original goals.

| Operation | Nearest-rank p95 | Goal |
| --- | ---: | ---: |
| Warm search | 224.820166 ms | 250 ms |
| Installed post-edit hook | 95.01775 ms | 100 ms |

The generated graph occupied 14,850,470 bytes. Git tracked 0 bytes of that
output. Timings include child startup. The hook used offline stubbed comments.
These results describe this workload and machine. The separate
[regression ceilings](../../../qa/code_performance_budgets.py) allow more
variation than the qualification goals.

The [Semble comparison](../../../qa/code_search_benchmark.py) at `91357966`
([#311](https://github.com/Epiphytic/tixology/pull/311)) recorded [eligible identifier, heading and typo cases](../../../qa/code_search_results.json).
Concept and capability cases missed eligibility. The
[guidance gate](../../../qa/code_search_guidance.py) ([#312](https://github.com/Epiphytic/tixology/pull/312)) is narrower.
An explicit request, a verified index, a bound edit from this turn and passing
local quality and performance reports are required. Only known identifiers and
exact Markdown headings qualify. The CLI cannot distinguish typo matches, so
suspected typos still go to Semble. Published summaries alone cannot qualify a
checkout.

## Original proposal

**Goal** — Find Rust, Python, and Markdown definitions in the current checkout.
Return exact source locations and links to the repository specification and
history. Provide a deterministic check that the graph matches the source.

**Architecture** — Use a Rust indexer with one extractor per language. Generate
linked Turtle modules and a SHA-256 manifest in Git. Derive a disposable local
search index from the generated graph. Use the same extractors for a staged
snapshot, a clean checkout, and live worktree refresh.

## Scope and interfaces

- Support Rust, Python, and Markdown in the first release. Keep parser
  dependencies pinned. Use Rust libraries where possible.
- Provide `tix code index refresh` to generate files and `tix code index check`
  to verify them. The check uses the checkout by default. `check --staged`
  selects the Git index as its source.
- Provide `tix code search QUERY` with `--lang rust|python|markdown`,
  `--path PREFIX`, `--limit N`, and `--json`. Search all three languages by
  default.
- Use Git as the source for the first release. If a later release publishes the
  code graph to Tix, use the repository ontology sync and checksum contracts.

## PR 1 — Generate and validate the linked graph

### Extract definitions and source locations

- [ ] Write failing fixtures that identify symbols and source ranges in all
  three languages. Include non-ASCII text and CRLF line endings. Use UTF-8 byte
  offsets internally. Convert to documented one-based line and column
  coordinates at the CLI boundary.
- [ ] Use a pinned rust-analyzer SCIP exporter for Rust. Enumerate the Cargo
  packages, targets, and feature profiles that the repository ships or tests.
  Index functions, methods, module membership, signatures where available,
  doc comments, and resolved references. Record the extraction profile for
  conditional definitions. Record a call edge only when the extractor supplies
  enough evidence to distinguish it from a reference. Test private and
  associated functions, conditional definitions, and supported macro expansion.
- [ ] Use Tree-sitter and `tree-sitter-python` through the Rust API. Index modules,
  classes, functions, methods, signatures, decorators, imports, and docstrings.
  Parse source without importing modules or running Python code. Record static
  references when they resolve. Mark dynamic or ambiguous cases with their
  resolution status. Test async and decorated functions, nested definitions,
  import aliases, and incomplete edits. Surface incomplete coverage during
  editing. Fail reproducible checks on new parse errors in indexed source.
- [ ] Use `pulldown-cmark` offsets for Markdown. Index headings, section prose,
  links, and fenced examples. Retain the heading hierarchy and exact source
  ranges. Test duplicate headings, nested sections, relative links, fenced
  blocks, and heading moves.
- [ ] Normalize all three extractors to the same model. Each entry has a stable
  identity, a kind, a repository-relative path, a source range, and applicable
  documentation and edges. Line shifts preserve identity. A rename or move
  that changes identity must expose affected links for review. Record the
  provenance of extracted docs and reviewed contracts.

### Generate linked modules and checksums

- [ ] Add a small root under `docs/ontology/code/`. Organize Rust by crate and
  module, Python by package or directory and module, and Markdown by directory
  and document, with heading hierarchy in the graph. Use stable symbol identities
  across every module. File membership describes storage location.
- [ ] Split modules and manifest nodes deterministically when they reach a
  configured size limit. Start with proposed ceilings of 256 KiB and 2,048
  triples per Turtle file. Test oversized individual documents and symbols,
  plus a fan-out that requires another level of manifest nodes. Use source
  references and bounded text chunks for large descriptions. Fail with the
  offending input when a single record cannot fit. Report graph size and file
  count before adopting the limits.
- [ ] Write a versioned SHA-256 manifest. Include the sorted relative paths,
  roles, and child digests. Cover source bytes, package metadata, lockfiles,
  tool versions, extraction profiles, and reviewed link mappings. Exclude
  generated output from the input digest. Hash generated bytes separately.
  Verify a selected leaf using that file and the manifest chain to a trusted
  root digest. Changing a leaf, parent, or membership must fail verification.
- [ ] Link the code root to the repository specification and vocabulary. Add
  reviewed symbol-level links from Rust- and Python-backed capabilities to their
  entry points and test evidence. Add documentation links where the Markdown
  provides evidence. Use the history graph’s existing capability links to reach
  related decisions and PRs. Lower-level helpers remain reachable from code
  relationships. Report coverage by capability and language.
- [ ] Extend `qa/tests/repository_ontology.rs` with checks for unresolved links,
  incorrect target types, invalid locations, missing entry points for included
  capabilities, duplicate symbols, manifest limits, and checksum failures.
  Prove capability-to-implementation, capability-to-test, and
  capability-to-history traversal. Query by relationship depth. Splitting or
  recombining files must preserve the authorized graph results and their
  logical checksum. The file manifest changes when layout changes.
- [ ] Regenerate in two clean checkouts at different absolute paths. Require
  byte-identical output for each pinned profile. Test insertions, deletions,
  line shifts, renames, and generation with shuffled discovery order.

## PR 2 — Keep the graph and search index current

- [ ] Compose a repository pre-commit check with the existing Beads hook. Compare
  canonical output with the staged generated files. Read staged source and
  configuration from Git, including partially staged files. Preserve the
  worktree and index. Print the refresh, review, and stage steps on failure.
  Skip extraction only when the input fingerprint and staged generated bytes
  match a previously verified snapshot. Test that a stale graph blocks a
  commit and that a valid staged commit passes with unrelated unstaged edits.
- [ ] Add a required PR check. Regenerate in a clean checkout with pinned tools,
  compare exact bytes and hashes, and run ontology validation. Test the same
  check against a stale graph committed with the local hook bypassed.
- [ ] Add a narrow post-edit integration to each supported plugin host. Mark
  affected paths dirty for that worktree. Recheck Git inputs and file content at
  search time so terminal, editor, and Git operations outside the plugin also
  invalidate the cache. Use a worktree-local disposable cache. Refresh affected
  modules and invalidate dependent modules when references may change. Use a
  broader refresh when dependencies are unknown.
- [ ] Publish each new cache generation atomically. Discard a result if its
  source changed during extraction. A missing tool, failed refresh, or partial
  parse must produce a visible stale or partial status. Never present stale
  source lines as current. Test conflicting refreshes, two worktrees,
  interruption and retry, edits outside the plugin, install, and upgrade.

## PR 3 — Add fuzzy search and agent guidance

- [ ] Build a disposable local index from the graph for fast queries. Refresh it
  from changed records. Warm search reads the index and opens only the source
  files needed for excerpts. Keep the CLI and plugin on the same query API.
- [ ] Rank exact and partial symbol matches, token matches in paths and
  signatures, and matches in docstrings, prose, and capability labels.
  Split identifiers into words, tolerate typographical errors, and use stable
  ordering for ties. Return `path:line:column`, language, symbol or heading,
  signature where available, source excerpt, and linked capabilities and tests.
  Include index freshness and coverage status in the JSON output.
- [ ] Ship this rule in the agent search skill and align the repository search
  guidance after qualification:

  > When the repository search index and freshness hooks are active, always
  > use `tix code search` first for supported code and documentation searches.
  > Open the source at the returned file and line. If the index is stale, refresh
  > and retry. Use another search tool if the index is unavailable, the language
  > is outside its coverage, or the task requires an exhaustive literal match.

- [ ] Build a benchmark from real repository searches and expected locations.
  Include identifiers, typos, concept queries, and Markdown headings. Include
  at least one capability query with expected hits for a Rust implementation,
  a Python QA script, and a Markdown guide. Compare top-five recall, exact line
  accuracy, and latency with Semble on the same revision. Switch the guidance
  for covered query types after they meet the benchmark.
- [ ] Measure p95 warm search and post-edit hook time on representative
  Tixology checkouts. Initial targets are 250 ms and 100 ms respectively.
  Record cold indexing time, incremental refresh time, peak temporary disk use,
  and tracked graph size. Set regression budgets from the first baseline
  before enabling the hook by default. Record tool versions, checkout size,
  hardware, workload, elapsed time, and storage use.

## Completion checks

For each PR, write the failing tests first, observe their expected failures,
implement the smallest change, and rerun the affected tests. Use fresh
checkouts to test reproducibility. Preserve the evidence and remove temporary
checkouts and indexes when verification ends.

The final installed workflow must demonstrate three outcomes. Editing a Rust
function, a Python function, or a Markdown heading makes search return its
new exact location. A stale staged ontology is rejected locally and in PR
verification. Moving assertions between ontology files preserves the result
of the same graph query and allows verification of a selected file by SHA-256.

## References

- [Repository ontology and publication](../../ontology/README.md)
- [Repository ontology sync plan](2026-12-09-repository-ontology-sync.md)
- [Rust SCIP exporter](https://github.com/rust-lang/rust-analyzer/blob/master/crates/rust-analyzer/src/cli/scip.rs)
- [Tree-sitter Python](https://docs.rs/tree-sitter-python/latest/tree_sitter_python/)
- [pulldown-cmark source ranges](https://docs.rs/pulldown-cmark/latest/pulldown_cmark/struct.OffsetIter.html)
