---
name: code-search
description: Use by default in Tixology checkouts to find existing functions, symbols, files, and linked specification capabilities with compact, ranked output from the Rust code-search crate.
---

If a lookup exposes a learning, workaround, bug, issue, problem, or new work, use [record-findings](../record-findings/SKILL.md). Searching gives no Tix write authority.

Use [tix-knowledge](../tix-knowledge/SKILL.md) when a question needs server-side decisions, previous attempts, ticket history, or project memory.

## Search the local checkout

Run `tix code search` from any repository checkout. It uses the modular Rust `tixology-code-search` crate with a live incremental cache in the Git directory. It requires no `rust-analyzer` installation and indexes dirty working-tree edits immediately.

```sh
tix code search "role_standby" --limit 5
tix code search "Custody::acknowledge" --lang rust --limit 5
tix code search "ontology code search" --kind capability --limit 5
tix code search "standby" --path integrations/agent-turn/scripts --excerpt --limit 3
tix code search "supervisor" --json --limit 10
```

- Default text output prints one compact line per hit: `path:line [lang:kind] signature`.
- Add `--excerpt` to print up to 8 source lines for each hit.
- Filter results with `--lang` (`rust`, `python`, `javascript`, `shell`, `sql`, `markdown`, `ontology`), `--path PREFIX`, `--kind` (`all`, `symbol`, `file`, `capability`, `const`, `static`, `macro`), and `--limit` (`1..=100`).
- Use `--json` for structured output (version 3, including `elapsed_ms`, `indexed_files`, `total_matches`, and linked `capabilities`/`files`).
- Add `--explain` with `--json` to include per-hit `score_breakdown` fields.
- Add `--no-telemetry` to skip recording search debug telemetry for one invocation.
- Check the local cache with `tix code status --json`.
- Record advisory edited paths with `tix code dirty --path PATH`.
- Pass `--strict-manifest` only when you explicitly need the verified v2 `docs/ontology/code/manifest/root.json` index.

## Search debug telemetry

Repository settings live in `.tixology/code-search.json`. This repository enables bounded, privacy-safe search debug telemetry by default.

- Logs are stored privately in `<git-dir>/tix-code-search-telemetry.jsonl` (mode `0600`) and capped by `max_events` and `max_bytes`.
- Each record includes the sanitized query, mode, filters, ranked top hits with score breakdowns, byte and estimated token counts, latency, zero-hit state, soft-AND fallback state, and refinement detection.
- Secrets, Bearer tokens, JWTs, API keys, Nostr `nsec1` keys, PEM headers, 32+ character hex secrets, secret key-value pairs, and private paths are redacted or excluded.
- Inspect or control telemetry with `tix code telemetry status --json`, `tix code telemetry tail --limit 20`, `tix code telemetry enable`, `tix code telemetry disable`, and `tix code telemetry clear`.
- Override the repository default temporarily with `TIX_CODE_SEARCH_DEBUG=0|1`. `TIX_CODE_SEARCH_DEBUG=0` (and `TIX_CODE_SEARCH_IMPROVER=0`) act as an immediate kill switch even if a runtime override was enabled. An active convergence shutoff always overrides defaults and environment variables.
- Runtime state (`tix-code-search-state.json`) and telemetry logs are stored per-worktree in `<git-dir>`. To disable telemetry or the improver repo-wide across all worktrees, set `"enabled": false` in `.tixology/code-search.json` (or set `TIX_CODE_SEARCH_DEBUG=0` / `TIX_CODE_SEARCH_IMPROVER=0` in the environment). If the state file becomes corrupt, both features fail closed (disabled) until you explicitly run `tix code improver reset`.

## Code Search Improver and convergence shutoff

The optional Code Search Improver agent analyzes accumulated search telemetry and comparative benchmark results on an interval (`tix code improver watch` or `tix code improver run`). This repository activates it in `.tixology/code-search.json`.

- Inspect or control the agent with `tix code improver status --json`, `tix code improver run --dry-run --no-file --json`, `tix code improver enable`, `tix code improver disable`, and `tix code improver reset`.
- Anti-overfitting gate: file only generalizable improvements to ranking, tokenization, symbol extraction, ontology modeling, token budgeting, or skills. Do not file dataset-specific hacks, query memorization, single-query overrides, or Tixology-specific special cases.
- Mandatory proof gate: every search or ontology improvement ticket (and every ticket filed by the Code Search Improver) must carry reproducible before/after proof showing measurable improvement in accuracy, relevance, or token efficiency without regressing the held-out generalization query set.
- Automatic dual shutoff: the improver persists `consecutive_no_improvement` (default threshold `6`, configurable in `.tixology/code-search.json`). Any verified improvement resets the counter to `0`. When the counter reaches the threshold, Tix automatically disables both search debug telemetry and the Code Search Improver agent and records an auditable convergence state. Use `tix code improver reset` to resume explicitly.

## Published comparative benchmarks

Canonical comparative results (`tix` vs `Semble` vs `rg`, plus host-backed unified search across SQLite and local `workerd`) live in `docs/benchmarks/code-search.md` and `docs/benchmarks/code-search.json`.

- Every search or ontology improvement ticket and pull request must re-run `python3 -B qa/code_search_comparative_benchmark.py --update-published`.
- Commit the updated `docs/benchmarks/code-search.md` and `docs/benchmarks/code-search.json` files in the same pull request.
- Keep previous commit-tagged rows in the progression history table so gains and regressions remain auditable in Git.

## Pair with server search and fallbacks

- Run `tix search "<topic>" --path /spec/repository/ --limit 5` to query published server-side specification and history ontologies.
- Use `tix search "<topic>" --limit 5` to search specifications, repository ontologies, history, unfinished tix, substantive comments, and live memory together.
- Use Semble for semantic similarity outside indexed languages.
- Use Grep when you need every literal occurrence across the entire repository.
