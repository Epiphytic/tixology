---
name: code-search
description: Use only on explicit request in a bound Tixology checkout with opt-in edit hooks and passing local search receipts. Semble is the default.
disable-model-invocation: true
---

If an authorized Tixology lookup exposes a learning, workaround, bug, issue, problem, or new work, use [record-findings](../record-findings/SKILL.md). Search opt-in alone gives no Tix write authority.

Use [tix-knowledge](../tix-knowledge/SKILL.md) when a question needs project decisions, previous attempts, or file history.

Use this skill only in a trusted checkout. Respect host and repository search instructions. Do not enable hooks, install tools or start qualification from the skill.

## Select a query

- Use `identifier` only for one known source symbol matching `[A-Za-z_][A-Za-z_0-9]*`.
- Use `heading` only for the exact text of a known Markdown heading.
- Use Semble directly for concepts, capabilities, natural language, suspected typos and unsupported languages. The fixed typo cases passed, but the CLI does not identify typo matches. Use Grep for an exhaustive literal search.

## Check permission for this lookup

Require explicit opt-in and the active bound post-edit hook in the current worktree. Require a successful tracked edit from this turn. Check that the last dirty event was appended by this turn for that edit. A marker left by another turn is insufficient. Never manufacture an edit or a receipt.

From this worktree root, set the following shell variables to the operator's trusted local inputs. Use the full raw benchmark and performance reports for `QUALITY` and `PERFORMANCE`. Use absolute paths to the installed agent-turn directory and measured binary for `PLUGIN` and `CLI`. Use the repository-relative path of that latest edit for `EDIT`. Use the selected class and literal search text for `KIND` and `QUERY`.

```sh
python3 -B qa/code_search_guidance.py --quality "$QUALITY" --performance "$PERFORMANCE" \
  --plugin "$PLUGIN" --cli "$CLI" --edit "$EDIT" "$KIND" "$QUERY"
```

If any input is missing, the command fails, or the output differs from `qualified`, use Semble. If the worktree has no index, use Semble. Never create an index implicitly.

## Read and verify

When all checks pass, use `"$CLI" code search "$QUERY" --limit 5 --json` first. Use only CLI JSON v2. Do not parse cache files or graph modules.

1. For `current` with exit zero, require a matching exact name, a supported language, a valid repository path and a line and column. For headings require Markdown. For identifiers require Python or Rust. Open the returned source at that line and verify the symbol or heading. Only use positive matches that you confirm. The index can have partial coverage and truncated metadata. Never infer absence.
2. For `unavailable`, empty results, unexpected JSON, ambiguous or unverified hits, skipped malformed records, dangling links, `typo_budget_exhausted`, or a failed source check, use Semble. Use Semble on any command error except an explicit CLI `stale` response.
3. For `stale`, require explicit permission for a full foreground refresh. Run the qualification command above with `--reserve-refresh` added. Only on success, run `"$CLI" code index refresh --rust-analyzer "$ANALYZER"` with the measured analyzer and a host-enforced 300 second timeout. If there is no timeout control, use Semble. On successful refresh, run the identical lookup once and verify its source. On any failure, timeout or further stale response, use Semble for the rest of the session. Do not retry the refresh.

The reservation uses exclusive creation in the worktree's Git directory. The file is named `tix-search-refresh-` followed by the SHA-256 of the absolute resolved binding path. Keep it until the session ends. Remove only that session's marker when retiring its binding.
