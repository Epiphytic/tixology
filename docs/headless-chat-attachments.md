# Exchange chat attachments with a project signer

A signed-in human issues an attachment delegation for an exact conversation,
project, and recipient Nostr public key. Only explicitly shared existing
references and references added through that delegation appear in the
recipient's list. The grant expires after the selected lifetime, up to
five minutes, and the human can revoke it at any time.

The recipient uses their own project credentials directly or through the
project-bound Tix signing session. A grant ID identifies an authorization
record. It does not carry signing authority. The CLI sends no browser cookie.
An agent uses its own key. Keep the issuer's credentials on the human's
device.

The issuer needs permission to write to the thread's branch, including
append permission for a history branch. The recipient needs independent
catalog read access to list and write access to attach or detach.
See [grant setup](workspace-attachments.md#grant-cli-access-to-a-conversation)
for supported files and the explicit sharing controls.

Check `tix artifact chat-list --help` before using these commands. Tix v1.49.2
predates the `artifact` command. Follow the [checkout CLI instructions](headless-artifacts.md)
to use a checkout build alongside your stable installation.

```sh
tix --origin "$origin" --project "$project" artifact chat-list "$grant"
tix --origin "$origin" --project "$project" artifact chat-attach \
  "$grant" notes "$artifact"
tix --origin "$origin" --project "$project" artifact chat-detach "$grant" notes
```

Use the original project artifact ID to attach it. Retrying an attach with
the same reference ID and artifact recovers the original result. Choosing a
new reference ID requests a new effect. Detach only affects a reference
added through that delegation. It leaves the stored artifact and its other
links available to authorized signers.

After checking the signed list, use the ordinary `artifact inspect` or
`artifact download` command with the referenced artifact ID. The project
independently checks the signer's access before returning metadata or bytes.
URL artifacts remain inert references. Chat delegation does not grant model
access to an attachment. Model access requires separate approval for the
exact message and coding session.

## Signed API

Send a NIP-98 signed POST to
`/projects/{project}/conversation-attachments/{grant}/{operation}` using the
recipient's admitted project key. All responses are JSON.

| Operation | Request body | Success |
| --- | --- | --- |
| `list` | `{}` | `{"attachments":[...]}` |
| `attach` | `{"id":"notes","artifact":"…"}` | Attachment reference |
| `detach` | `{"id":"notes"}` | `{"id":"notes","detached":1}` |

For local qualification, run `qa/iam_chat_attachment_cli.py` against SQLite
and local workerd with a delegation-enabled server, the built `tix` CLI, and
its Cargo test binary passed as `--broker`. The fixture uses disposable
signing keys and passkeys. It checks sharing between two signers, stable
attach retries, direct and broker requests, wrong project/key, own-only
detach, and revocation.

```sh
PYTHONPATH=crates/native/scripts:qa uv run --no-project --with playwright==1.66.1 \
  python -B qa/iam_chat_attachment_cli.py --host sqlite \
  --native "$delegation_native_bin" --cli "$cli_bin" --broker "$broker_test_bin" --profile
```

For the local Worker, pass `--host workerd --worker-config "$delegation_config"`
with the equivalent delegation-enabled build. On the macOS development host,
three signed broker calls (attach, exact retry, list) took 0.583 s on SQLite
and 0.245 s on local workerd.
