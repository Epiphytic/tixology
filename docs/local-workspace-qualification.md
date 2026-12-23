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

## Local measurements

The December 23 qualification used Chrome on macOS with virtual passkeys,
synthetic audio and a test camera. These are individual observations from
the command above. Timing starts at the operation named in each row.

| Operation | SQLite | Local workerd |
| --- | ---: | ---: |
| Personal pairing through first reply | 18.616 s | 17.610 s |
| Simulated cold coding turn | 485.4 ms | 523.1 ms |
| Simulated warm coding turn | 382.2 ms | 446.4 ms |
| Chat upload of 1,048,620 bytes | 1.030 s | 0.216 s |
| Chat download of the same file | 0.369 s | 0.143 s |
| Verified project download of 1,048,613 bytes | 0.252 s | 0.084 s |
| Audio and video capture | 40,786 bytes in 2.382 s | 40,735 bytes in 1.661 s |
| Signed grace audit | 155.6 ms | 57.0 ms |
| URL collection | 284.9 ms | 83.6 ms |
| Collection through quota release for 1,048,580 bytes | 0.645 s | 0.995 s |

Recording stops at 60 seconds. Clips over 8 MiB fail. File exchanges use streamed
chunks. [Attachment guidance](workspace-attachments.md) covers consent and
the separate limits for including text in a message. The placement simulator
measures local behavior only. Live cloud dispatch still requires separate
qualification.

All eight stages passed on each host. Total fixture time excludes the
initial builds. The final stage used the storage-probe Worker variant.
Signed evidence remained protected through a deadline and restart in
26.47 seconds on SQLite and 26.39 seconds on local workerd.

| Host | Fixture time | Highest sampled RSS | Largest sampled scratch directory |
| --- | ---: | ---: | ---: |
| SQLite | 366.133 s | 1,572,528 KiB | 34,951,631 bytes |
| Local workerd | 372.369 s | 2,832,576 KiB | 82,718,505 bytes |

The combined run used the supervisor at `5df08f6b`. Separate fault-injection
tests covered subsequent changes to cleanup when process inspection fails.
Reproduce them from the repository root with
`(cd qa && python3 -B -m unittest test_hac17_qualification)`.
