# Local terminal screen capture

The operator CLI reads one pre-signed screen request from standard input. It
prints a JSON object containing the approved lines, the number of hidden
rows, and whether the byte limit truncated the capture.

```sh
tix-agent-screen --policy /private/screen/client.json screen --lines 20 < screen-proof.json
```

The client policy is a mode 0600 file in a user-owned mode 0700 directory. It
pins the exact local socket and the host-assigned capture ID.

```json
{"socket":"/private/screen/worker.sock","assignment":42}
```

The command accepts 1 to 128 rows. A fresh proof is required for each capture.
Its `ScreenRequest` JSON contains `query`, `envelope`, `authorization`, and
`grants`. The authorized reader signs a managed command for the enrollment's
capture pin with `Permission::Screen`. Use `AccessQuery::payload` for the
envelope payload, sequence and cursor sequence 1, `ReadKind::Screen`,
`after: 0`, the requested line count, and the journal's next access sequence.
The CLI uses the finished proof without accessing a signing key. Native pipe
sessions return exit code 3 for an otherwise authorized request.

## Supervisor integration

1. Open the private capture journal with the enrolled pin. Retain ownership of
   the same terminal `Session` used by the interactive worker. The supervisor
   may authenticate and resume a pinned tmux checkpoint. Direct PTY capture
   uses the original in-process `Session`.
2. Construct `ScreenHost::new(journal, Some(session), screen_policy)` with the
   supervisor's local exact-line allowlist. Pass `None` for a native pipe
   worker. The supervisor can use `terminal_mut` and `journal_mut` for its
   existing lifecycle and observation work.
3. Use `ScreenHost::bind` to create a fresh mode 0600 Unix socket under the
   supervisor's private mode 0700 directory. Publish that socket and the
   assignment in the private client policy. Keep one endpoint per captured
   assignment.
4. For each accepted connection, call
   `host.serve_one(stream, || current_authority_and_revocations())` on a
   dedicated serving thread, separate from supervisor lifecycle and heartbeat
   work. The host gives the whole request frame 500 ms, including time
   between bytes. The callback obtains authoritative policy and
   revocations after the complete request has arrived. Return `None` when
   current authority cannot be established. The host supplies the clock,
   commits the access audit, then captures and redacts before replying.
5. Close and remove the socket when the enrollment ends. Keep capture journal
   retention independent of the socket lifetime.

The terminal read caps each snapshot at 64 KiB. It withholds uncertain
leading fragments and direct PTY wrapped lines. tmux joins soft wraps
before selecting recent lines. The client gives the entire stdin proof
500 ms and rejects replies containing bidirectional or zero-width controls. The screen host applies the journal's tighter 16 KiB input cap before
redaction. A page is a fresh screen observation. It has no historical offset
or transcript cursor.
