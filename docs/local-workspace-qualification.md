# Qualify a local agent workspace

Use a disposable deployment, two enrolled accounts and a trusted local
coding adapter. Keep private signing keys in their browser or listener.
The local checks use virtual passkeys, generated audio, a fake camera and
a local placement simulator. Leave cloud credentials and transcription
providers unconfigured.

## Pair a listener

Build the CLI from the same checkout as the host. The installed release
may predate these commands. Use a new absolute path for `listener`, the
absolute executable path for `adapter`, and the local deployment origin
for `deployment`. Keep the terminal open throughout the session.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix
cli="$PWD/crates/cli/target/debug/tix"
"$cli" --origin "$deployment" human-listener --root "$listener" init --engine "$adapter"
"$cli" --origin "$deployment" human-listener --root "$listener" pair
```

Enter the terminal code in the browser within one minute. Use a passkey and
connect the same account's browser signer. Open **Agent chat**, review the
worker, project and branch, then confirm. Start read-only. To qualify another
scope, stop the chat and pair again. Use a separate listener root and browser
profile for the second user.

| Check | Expected result |
| --- | --- |
| Personal | Only the signed-in user's private home is available. |
| Specific project | The conversation uses the branch displayed at review. |
| All discovered projects | The reviewed list bounds the session. Each conversation selects one project and branch. |
| Administrative | Explicit listener permission and a separate browser acknowledgement are required. |
| Revoke access | New work is refused. Inspect existing requests before retrying. |
| Reload the browser | Reconnect the same account's signer and recover the ordered conversation. |
| Restart a killed listener | Pair and review a new worker. Keep uncertain requests on hold until reconciled. |

See [listener configuration](human-listener.md#pair-with-the-browser-workspace)
for writable and administrative modes. To exercise the offline simulator,
initialize with `--simulator-project PROJECT`. Request cold placement first.
Warm placement requires a retained instance for the same project.

## Check the archive

1. In a writable test conversation, [record a clip](workspace-attachments.md#record-a-clip).
   Discard one preview before attaching a second. Verify that only the
   submitted clip appears and that another reader cannot retrieve its bytes.
2. Upload a nonsensitive file and add an HTTPS reference. Reuse the file ID
   in chat, a ticket and a specific ontology revision. Verify its digest from
   a second authorized signing key. Removing one link must leave the others
   intact. Follow the [headless exchange guide](headless-chat-attachments.md)
   for the signed worker path.
3. Fetch [build evidence](workspace/build-evidence.md) as an authorized
   reader. Check access again after revocation. Inspect the
   [retention report](workspace-artifact-retention.md) before and after
   releasing references. Treat incomplete inventory as a reason to keep data.

## Stop and roll back

Choose **Stop chat** before signing out of both accounts. Check the listener
terminal for outstanding work. Do not reuse a root with an unresolved run or
copy it to another machine. Stop the disposable hosts after verifying worker
shutdown. Keep private state out of reports, including pairing links, codes,
signatures and claim tokens.

If qualification fails, stop new pairings. Restore the previous matching
browser assets, host and CLI together on a fresh disposable deployment.
Preserve the failed instance until any held work is reconciled. Revalidate
both an allowed and a revoked account before resuming. A software rollback
does not revoke a grant or recover deleted archive bytes.

## Run the automated checks

From the repository root, use a machine with Chrome, the local Worker
toolchain, Rust and the QA dependencies already cached. Run in the
foreground so the harness can interrupt and clean up a timed-out fixture.

```sh
uv run --offline --no-project --with playwright==1.66.1 \
  --with coincurve==21.0.0 --with bech32==1.2.0 --with jsonschema==4.25.1 \
  python -B qa/hac17_qualification.py
```

The harness builds the host and CLI, selects the broker test executable and
prepares a temporary Worker configuration. Check the per-host measurements
and require the final suite result. Running an individual browser fixture
without a paired worker can exercise only the sign-in page.

The runner requires a signed grace audit, collection receipt and quota
release on each host. It advances timestamps only in stopped, disposable
stores. The [collection checks](workspace-artifact-retention.md#collection)
cover an unfinished remote ticket, a pin that invalidates a notice, recovery
after an interrupted attempt and a two-chunk upload. An HTTP success alone
does not qualify a scenario. The runner checks for the expected evidence
and exits on the first failed stage.

Read each JSON result as a separate sample. Elapsed time includes fixture
setup and shutdown. Peak RSS sums resident memory across observed processes
and can count shared pages more than once. Sampled scratch bytes cover the
temporary fixture directory and exclude the shared build target and external
caches. Brief peaks can fall between samples.

Run trusted fixtures only. The supervisor checks process ancestry, group
membership and an inherited run identifier. A child that detaches before
the first sample can escape detection if it clears the identifier or the OS
hides it. If a run is interrupted, check for remaining fixture processes
before removing storage. Preserve any unresolved worker state for review.
