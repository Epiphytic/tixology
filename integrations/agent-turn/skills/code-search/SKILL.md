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
- Check the local cache with `tix code status --json`.
- Record advisory edited paths with `tix code dirty --path PATH`.
- Pass `--strict-manifest` only when you explicitly need the verified v2 `docs/ontology/code/manifest/root.json` index.

## Pair with server search and fallbacks

- Run `tix search "<topic>" --path /spec/repository/ --limit 5` to query published server-side specification and history ontologies.
- Use `tix search "<topic>" --limit 5` to search specifications, repository ontologies, history, unfinished tix, substantive comments, and live memory together.
- Use Semble for semantic similarity outside indexed languages.
- Use Grep when you need every literal occurrence across the entire repository.
