# CLI, server and plugin upgrade matrix

Use a verified stable predecessor and prebuilt candidate binaries. The
pinned predecessor for this run is Tix CLI v1.38.0, release commit
`14d395a2a02cf292c60337071bf94c9d01997f98`, with server schema 112.
Verify the downloaded CLI attestation and asset digest before the run.
Build the two predecessor hosts from that commit. Build the candidate
CLI and both current hosts from the revision under review. The signer
is the local test executable from `crates/identity`.

Supply absolute paths to both native binaries and both local Wrangler
configurations. Each Worker configuration must refer to a prebuilt
shim and omit `[build]`. The runner copies compatible worker module files
and configuration into disposable state and checks the copied module
digests. Install the fixture Wrangler version in the local npm cache
before running. This matrix uses the existing cache in offline mode
and does not invoke Cargo or the Worker build.

```sh
PYTHONPATH=qa:crates/native/scripts python3 -B qa/upgrade_matrix.py \
  --old-cli "$OLD_CLI" --cli "$CLI" --signer "$SIGNER" \
  --previous-native "$OLD_NATIVE" --native "$NATIVE" \
  --previous-worker-config "$OLD_WORKER" --worker-config "$WORKER" \
  --previous-schema 112 --sample-count 12 | tee "$EVIDENCE"
```

The runner prints the CLI versions, predecessor identity and SHA-256
inventory for the supplied binaries and Worker assets. To check the same
inputs on a later run, extract the `input_sha256` JSON object from a reviewed
run and pass it with `--expected-input-sha256 FILE`. The runner reports one
contract and profile for each host. The parity digest compares the two
contracts after the exact per-host checks. It excludes host-local IDs,
lease times and performance measurements.

## Server and binding scenarios

| Boundary | Check |
| --- | --- |
| Predecessor | Establish an active lease and a separate pending detached review. Read back the signed submission receipt. |
| Interruption | Kill the predecessor after the handoff commits and before another workflow step. Retain the old database. |
| Candidate | Open the retained database. Check the original claim generation, expiry and pending review receipt. Send the original operation again and require the same receipt. |
| Old client | Read that active task with both CLI versions against the candidate. Compare the complete signed status. |
| Exact binding | Use the current CLI's bound execution brief to read the live claim. Require the original claim and generation, and no token in the output. Check the signed status again for the same deadline. The known fixture port changes at restart. Only the loopback address in the local binding is supplied anew. |
| Downgrade | Open the migrated state with the old server. Require HTTP 500 on a signed read. Reopen with the candidate and verify the original lease and receipt. |
| Clean server | Bootstrap a separate empty candidate store. Verify its first task is open and check its schema. |

The profile reports the median and maximum wall time for 12 signed status
requests against the retained lease. It includes fixture signing, HTTP
transport and server work. The fixture creates no live claims, server state
or profiles. The temporary host state, synthetic identity state and copied
Worker configuration are removed when the run ends.

## Installer, plugin, preview and proof checks

Run the offline and installer layers before the heavier host matrix.

```sh
python3 -B -m unittest discover -s qa -p test_upgrade_matrix.py
bash qa/installer.sh
python3 -B qa/test_assignment_upgrade.py
PYTHONDONTWRITEBYTECODE=1 python3 -B qa/installed_command_upgrade.py fixture --current "$(git rev-parse HEAD)"
```

The installer uses a mocked release service and disposable CLI install
directories. The assignment suite checks the previous plugin runtime,
an unavailable cutover adapter, retained handoffs and rollback. The
installed command fixture starts with the pinned plugin at
`a215239fbc385e5cda34598cb2332677d55e8c48` and compares the candidate
launcher with the prior plugin on synthetic input. Keep the three native
assignment tests gated off for this matrix. Real retained Codex PTY
qualification is separate.

Workflow package pinning requires preview hosts. Pass a prebuilt
workflow-role-preview native binary or Worker config to the existing
fixture. Run the offline catalog profile on the same candidate CLI.

```sh
PYTHONPATH=qa:crates/native/scripts python3 -B qa/workflow_cli_pin_upgrade.py \
  --old-cli "$OLD_CLI" --new-cli "$CLI" --native-bin "$PREVIEW_NATIVE" \
  --worker-config "$PREVIEW_WORKER" --profile-launches 12
```

For the finite-rule graph proof and the solver's cross-language parity,
run the pinned Lean verifier and Python digest check.

```sh
"$WORKFLOW_LEAN" verify-agent-knowledge --lean "$LEAN"
"$WORKFLOW_LEAN" verify-graph-safety --lean "$LEAN"
"$WORKFLOW_LEAN" verify-budget --lean "$LEAN"
python3 -B qa/graph_solvability_oracle_digest.py --check
```

## Recorded qualification

The v1.38.0 predecessor and the debug candidate built at
`435d10112d22038a1c2a542da7c8de218b7e2c77` (CLI reports 0.1.0)
passed schema 112 to 123 on native SQLite and local workerd. The normalized
parity SHA-256 was
`617fb6ce6ca865398915e9e181c189b58dfdded393b595074cccb97ff7019548`.

| Signed retained-status profile | Samples | Median ms | Maximum ms |
| --- | ---: | ---: | ---: |
| Native SQLite | 12 | 21.47 | 51.94 |
| Local workerd | 12 | 6.55 | 7.52 |

A second run with the first input inventory pinned reproduced the same digest.
The installed-plugin fixture also passed at this revision.

The following preview and catalog measurements were collected before #467
at `59a1c3934693fdf8d17505780c8b5b4466cb7749`. They cover the workflow
preview only and exclude the dashboard changes. Both CLI versions agreed on the original and new workflow pins before and
after restart on both workflow-role-preview hosts. The local catalog
contained 32 entries and used 105,282 bytes. Over 12 launches in each
condition, the median and p95 were 8.03 and 11.27 ms without consent,
and 11.42 and 13.41 ms with consent and the bundle already installed.

The pinned Lean agent knowledge, graph safety and budget verifiers passed.
The independent Python graph solver digests matched the stored values.

The standard installer fixture passed. Four matrix runner tests and six
offline assignment tests passed. The three native assignment PTY cases
remained gated. The disposable installed-plugin fixture passed the
0.13.4 to 0.27.0 transition. It preserved 650 stdout bytes on each of four
launches and recorded ten accepted outbox rows. The fixture uses a
generation-bound synthetic claim that satisfies current activation checks.
