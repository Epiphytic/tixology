# Agent chat in the workspace

Start your trusted [local coding listener](human-listener.md) and open its pairing
link in the browser. Tix removes the one-time pairing material from the address
bar. Reopen the link if you reload before claiming the pairing.
Enter the one-time code printed in your listener terminal before confirming it. Sign in
with a passkey and connect a browser Nostr signer for the same account.

Open **Agent chat** and select an eligible agent, permission level and scope.
The personal option uses your private home. Choose **Specific project** to
limit the session to one project, or **All discovered projects** to review all
eligible projects that fit in one session. An all-project session still asks for
one project and branch per conversation. Local listener placement is the
default. A listener configured with `--simulator-project PROJECT` also exposes
cold and warm cloud simulation for that one project. Warm placement requires
a simulator instance retained after a successful cold turn. The requested
placement appears alongside the exact project branches in the review.

The browser shows the exact project branches and mode before starting the
session. Administrative access requires a separate acknowledgement. Approval
lets the browser finish signing the reviewed session with the paired listener.
Use **Stop chat** to decline an outstanding review or end an active session.

Messages go to the conversation in the selected scope. The workspace polls for
ordered events and shows replies as they are published. Reloading the tab
requires reconnecting the same account’s browser signer. A stop, expiry or sign
out closes access. For a new scope, stop the current chat and pair a new worker.
The existing project access form is available when permission is denied.

## Local browser fixture

```sh
export PYTHONPATH="$PWD/crates/native/scripts"
uv run --no-project --with playwright==1.66.1 python -B qa/iam_chat_browser.py --host sqlite
uv run --no-project --with playwright==1.66.1 python -B qa/iam_chat_browser.py --host workerd
```

The fixture exercises the small-screen workspace and keyboard activation in
Chrome. Build the CLI with
`cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix` and pass
`--cli /absolute/path/to/tix --profile` for end-to-end signed pairing and an
actual sandboxed reply. This runs the personal, specific and all-project
workflows, denied review, reload recovery and sign-out.
