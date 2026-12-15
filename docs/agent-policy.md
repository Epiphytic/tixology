# Apply signed rules to a ticket

Send a signed POST request to `/rules/{id}/promote`. You need write access
to `/spec/rules/`. Use zero for the first expected revision.

```json
{
  "expected_revision": 0,
  "selector": {"file": "src/out.rs"},
  "requirements": [{"kind": "paired_file_edit", "file": "docs/out.md"}]
}
```

Use a project, phase, ticket, capability IRI, component, file or path pattern
in the selector. All specified conditions must match. A single asterisk
matches within a path segment. Two asterisks can match zero or more segments.
Declare paths in `document.affected.files` or `document.affected.paths`.
Declare components and capability IRIs in the corresponding `components`
and `capabilities` arrays. Use repository-relative paths.

Set `effective_at` and `expires_at` in Unix seconds if necessary. To retire
a rule, send a signed POST request with the current `expected_revision` to
`/rules/{id}/revoke`. An expired rule does not activate an older revision.
A comment, memory or ticket document cannot promote a rule.

Send a signed GET request to `/tasks/{id}/policy` before planning. Check
the effective revision, matched rules and requirements. Check each effect.
The default is `require`. The other value is `forbid`. Stop if the request
fails or `ready` is false. Resolve conflicts and missing permissions first.
The response combines equal obligations and lists their sources.

## Check upgrades

Run `python3 -B qa/knowledge_policy_upgrade.py native PATH` with the schema
107 native binary. For workerd, use `workerd` and a local schema 107 Worker
configuration. The test times signed reads at 1, 32 and 256 matches.
It checks refusal at 257 matches and recovery after restart and revocation.
