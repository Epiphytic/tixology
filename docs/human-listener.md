# Local human coding listener

The listener runs a trusted coding adapter for a short-lived human agent session. Its CLI uses a private Unix socket in an owner-only directory. The listener starts only on an explicit `serve` command or on a `run` command after the owner has enabled autostart. Checking status does not start a listener or coding process.

```sh
tix --origin "$deployment" human-listener --root "$listener" init --engine "$adapter"
tix --origin "$deployment" human-listener --root "$listener" prepare \
  --human "$human_public_key" --agent "$agent" --scope "$project" "$branch"
```

Use absolute paths for the listener and adapter. Keep each listener root on one host, on a local filesystem. Do not copy or share a root across hosts. Reboot recovery relies on its saved process identities having come from the same host. Pass `--enable-autostart` to `init` to let `run` start the listener. Repeat `--scope PROJECT BRANCH` to prepare multiple exact scopes and add `--write` only when the coding adapter needs a writable workspace. Supply `--device` if the reviewed session must bind a specific enrolled device.

Send the prepared draft through the signed human session review. The listener can produce the worker proof with `human-listener --root "$listener" proof reviewed.json` after the human reviews the effective project scopes and mode. Preserve the exact manifest bytes returned by review in `reviewed.json`. Complete the human confirmation and open the session using that proof. The worker private key stays local, and the listener does not accept a human private key.

```sh
tix human-listener --root "$listener" serve
tix human-listener --root "$listener" status
tix human-listener --root "$listener" run --worker "$worker" --session "$session" \
  --project "$project" --request "$request" --input input.txt
tix human-listener --root "$listener" cancel --worker "$worker" \
  --project "$project" --request "$request"
tix human-listener --root "$listener" drain
```

The adapter takes at most 16 KiB of UTF-8 on standard input and returns at most 16 KiB of UTF-8 on standard output. It has a fresh workspace and home directory and a 25-second execution deadline. The workspace supports edits only for a writable lease. Keep the listener root outside the system runtime trees exposed by the sandbox. The macOS adapter must work as a single process. Linux requires bubblewrap with namespace support. Both sandbox definitions deny network access and restrict filesystem access to the adapter, limited runtime dependencies, and its own workspace and home. Test an adapter locally before selecting it in the listener configuration.

Reuse the same request identifier when retrying the same input. Once dispatched, a request with an uncertain outcome is held for reconciliation and is never dispatched a second time. The listener checks live authority at reservation, dispatch, during execution, and before publishing a result. An interrupted reply can be recovered after fresh authorization confirms the exact durable result receipt. An expired or revoked worker can retire its own run after verified local process exit, which releases the scope without restoring execution authority.

A live run holds an exclusive scope for its human, agent, project, and deployment generation. An active guard renews its idle deadline by up to 90 seconds within the session lifetime. A passive status read never renews it. Cancellation fences the running epoch. The listener preserves the workspace and holds the run when it cannot establish that an adapter has stopped. Closing the listener control pipe signals a surviving local supervisor to stop the adapter. If the macOS supervisor itself is force-killed, a surviving adapter can hold the run until it exits and its recorded process identity can be verified absent. After the adapter exits, restart the listener if necessary and retry `cancel` with the original worker, project, and request. Leave the private workspace and key in place while exit cannot be verified so a later cleanup attempt can use the recorded identity. The listener records the boot scope before launching a supervisor, so a reboot can release a run interrupted before its process identity was saved. On the same boot, or if older or damaged state lacks both records, recovery remains held until process exit can be independently verified. Preserve the state and reconcile the held run with a deployment operator if the listener cannot establish exit.

The deployment run ledger contains request IDs, identities, scope and mode, fencing state, and outcomes. It does not store input or adapter output. The local listener keeps result bytes private and removes local expired artifacts after it verifies process shutdown and retires the recorded remote requests. The coding listener has no browser transport in this phase. Signed conversation messages and typed effects use the later conversation integration.

## Local verification

Build the native host and CLI from the checkout and pass those binaries explicitly to the signed fixture.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --manifest-path crates/native/Cargo.toml --bin tixology-native
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix
export PYTHONPATH=crates/native/scripts:qa
for host in sqlite workerd; do
  uv run --no-project --with playwright==1.66.1 python -B qa/iam_human_runs.py \
    --host "$host" --native target/debug/tixology-native --cli target/debug/tix --profile
done
```

The fixture uses Chrome with a virtual passkey and signs requests to local SQLite or workerd. It races sixteen exact reservations and reports elapsed time for thirty signed rechecks. Its local listener tests use a deterministic adapter with real sandbox enforcement.

On the macOS development host, thirty signed guard calls took 0.221 s with SQLite
and 0.304 s with local workerd. The same run covered a 16,000-byte escaped
payload through the Unix socket, dropped dispatch and result acknowledgments,
competing inputs under one request ID, and delayed retirement after killing
the supervisor while its adapter was still active.

## Pair with the browser workspace

After configuring a local adapter, run:

```sh
tix --origin "$deployment" human-listener --root "$listener" pair
```

The command opens the deployment workspace and prints a comparison code to the
terminal. Compare the code when prompted within one minute. The launch link
carries a signed public ticket in the URL fragment. The authenticated browser
sends the code, ticket, and its enrolled-device signature to claim the pairing.
For scripted local fixtures, `--print-url` writes the link to standard output and the comparison code separately to standard error.

The foreground command owns the listener root for this pairing. A browser tab
can refresh and recover the confirmed session from the deployment. A pairing
lasts at most ten minutes, is tied to the original login and enrolled device,
and admits a single worker session. Each human can hold four active pairings
and up to sixteen unexpired pairings including stopped ones. A deployment
supports up to 1,024 unexpired pairings. Stop a pairing before starting another for
a different scope. If the foreground listener is killed, start a new pairing
and review the new worker. Requests with an uncertain disposition are left
held by the run ledger. The listener reconciles verified abandoned workspaces on
startup and preserves state until it can verify process shutdown.

The default pairing policy is read-only. Use `--allow-write` when the listener
may offer a writable workspace and add `--allow-admin` when it may offer
administrative mode. The browser still displays the canonical server review
and asks for explicit approval, with a separate acknowledgement in admin mode.
The selected project branches are fixed at confirmation. **All projects**
means the accessible projects and branches displayed at review time. Discovery
reports excluded counts and catalogue limits without naming inaccessible
projects. Review an additional project explicitly if lifetime authority
extends outside the enumerable catalogue.

The listener makes outbound HTTPS requests to the deployment. The local harness
may use HTTP on localhost. The browser does not connect to a socket or HTTP port
on the listener. An offline simulator initialized with `--simulator-project PROJECT`
offers cold and warm selection only for that exact project. The browser signs
the chosen simulator mode with its intent. Local execution remains the default. The pairing queue carries only message identifiers and the
listener reads the prompt through the existing signed, scoped conversation
delivery. Messages and replies use the retained conversation stream. Closing
the browser tab keeps the login active until logout or expiry. Stopping a
pairing cancels its worker session. Logout, expiry, and revocation prevent
further authorized work.

Run the signed integration fixture with the same locally built binaries as the
run-control fixture above:

```sh
for host in sqlite workerd; do
  uv run --no-project --with playwright==1.66.1 python -B qa/iam_listener_pairing.py \
    --host "$host" --native target/debug/tixology-native --cli target/debug/tix --profile
done
```

## Model access to an attachment

Attaching a file to a conversation leaves model access disabled. After the
message exists, the enrolled device can authorize the current session to use
a specific attachment on that message. Send a signed POST with the authenticated
passkey session to
`/v1/passkeys/conversations/{thread}/attachment-model/grant`.

```json
{
  "attachment": "report",
  "session": "approved-session-id",
  "message": "question",
  "digest": "sha256-from-finalized-artifact"
}
```

The `revoke` endpoint uses the same request. Permission is pinned to the
conversation, attachment ID, message, session, digest, and attachment revision.
Detaching, changing the reference, ending the session, or losing source
access blocks delivery. A different worker session requires fresh approval.

The listener uses the signed worker routes `attachment-model/list` and
`attachment-model/read` under the same conversation. Listing uses the existing
run delivery object. Reading uses that object and the approved attachment ID.

```json
{
  "attachment": "report",
  "delivery": {
    "binding": {
      "run": "dispatched-run-id",
      "epoch": 1,
      "session": "approved-session-id",
      "project": "source-project"
    },
    "request": "dispatched-request-id",
    "message": "question"
  }
}
```

Each byte read requires a fresh signed worker event. The deployment checks
the exact dispatched message and live session before and after source I/O.
The source must belong to the run project, and the session needs the
`/task/` scope used by the artifact catalogue. The listener checks the digest of
the returned bytes again before execution. Read authorization does not modify
the source project. At most four attachments can be approved for a turn.
Each must be finalized UTF-8 `text/plain` of at most 4 KiB. The versioned
JSON adapter envelope has its own bounded input size to account for escaping. URLs remain inert references.
Image, audio, video, and opaque binary objects are excluded from model delivery.

With approved attachments, the adapter receives a JSON envelope containing
`version: 1`, `prompt`, and `untrusted_attachments` records of `attachment`, `digest`, and
`text`. Attachment text is data and carries no execution authority. A turn
without approved attachments retains the existing plain-text input format.
