# Capture a finding

Run `tix add "Finding title"` during a bound turn. The service verifies
the current claim and uses its tix as the parent. You can supply an
explicit parent with `--parent ID`. An unbound command requires an
explicit parent. The service checks access to both the parent and the
source tix.

`tix finding` and `tix report` are aliases for `tix add`. Run
`tix finding --help` to see all options without creating a ticket.

```sh
tix add "Invalid input reaches the parser" --kind bug --priority 20
tix add "Trace the duplicate event" --parent build-7 --description "Observed after reconnect"
tix add "Capture console output" --parent build-7 --stdin < evidence.txt
tix add - --dry-run < finding.json
```

With `--stdin`, standard input supplies the description. With a title of
`-`, it supplies a JSON object with `title` and optional `description`,
`kind`, `parent`, `expected_version`, and `priority`. Use the JSON fields
instead of the corresponding command flags in this form. The description
can contain up to 16 KiB. See [ticket fields](../ticket-fields.md) for
supported kinds.

The service uses the parent priority when the input omits priority.
It finds the phase from the new tix path and shows the phase ID when the
caller can read it. Normal phase acceptance rules apply. A direct
creation from a bound turn assigns the finding to the source holder
when that signer has claim authority on the new path. A suggestion
records an eligible owner for review. Approval does not assign that owner.

A bound capture records the verified source as `discovered_from`.
This field describes how the finding was found. It creates no dependency.
Use the dependency operation when the finding really needs a blocking
prerequisite.

## Check, capture, and retry

Use `--dry-run` to inspect the current decision before writing. A preview
returns the planned tix ID, parent version, priority, and mode. The
service creates a tix if the caller currently has write authority at
the parent and new path. Otherwise it submits a follow-up proposal if the
caller can suggest at the parent. The normal approval rules apply to the
proposal.

Use `--expected-version` to require the parent version from a preview or
previous read. Submit with the same `--key` in both commands to retain the
planned tix ID when adding that version check. A preview leaves the key
available for the subsequent write.

Retry a lost result with the identical input and key. If you omit the key,
the service derives it from the capture input. The signed actor and key
identify one durable result. A different input with the same key returns
a conflict. A new key makes a separate request. Receipt readback checks
current read authority. The input includes the source ticket, claim and
generation for a bound capture. After reassignment, reusing the key from
the new binding returns HTTP 409. Check the original finding or proposal
before starting a separate request.

The JSON response uses `version: 1`. Its `mode` is `create` or `suggest`.
A committed suggestion supplies `proposal_id`. The `id` field is always
the planned or created tix ID. Use `--ids-only` to print only the created
tix ID or submitted proposal ID. With a preview, it prints the planned
tix ID. Exit 0 means the result is on standard output.

## Verify

Run the CLI cases with their disposable transport fixture. Set
`TIXOLOGY_TEST_URL` to the disposable native SQLite or local workerd origin
for the signed API cases.

```sh
cargo test --locked --manifest-path crates/cli/Cargo.toml --test finding_capture
cargo test --locked --manifest-path qa/Cargo.toml --test finding_capture -- --test-threads=1
python3 -B qa/test_workflow_working_role_schema.py
```
