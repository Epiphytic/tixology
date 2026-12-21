# Connect a conversational harness

The reference adapter implements MCP over stdio. It exposes one tool,
`tix_hid`, taking the protocol frame described in [protocol.md](protocol.md).
The adapter signs a local challenge for an independently enrolled device.
The client key is for the local daemon only. The controller owns Tix grants,
the trusted confirmation interface and durable receipts. Run the adapter
and controller under one trusted OS user. Isolate model tools from the home
directory, signing material and shell. Do not give untrusted code access
to that user account.

With [Hermes MCP](https://hermesagent.com/docs/user-guide/features/mcp),
register this local server under `mcp_servers` in the selected profile.
Use absolute paths and an existing private HID directory. The example
expects an owner-only Ed25519 PKCS#8 device file named `helper.pem`.
A platform keystore integration can instead call the exported `adapter`
with a trusted request sender.

```yaml
mcp_servers:
  tix:
    command: /absolute/path/to/node
    args: [/absolute/path/to/clients/human/harness.mjs, /private/hid, helper]
```

Run `hermes mcp test tix` to check discovery. For
[OpenClaw MCP](https://docs.openclaw.ai/tools/mcp), use the same stdio
command and arguments in its local server registry.

```sh
openclaw mcp add tix --command /absolute/path/to/node \
  --arg /absolute/path/to/clients/human/harness.mjs \
  --arg /private/hid --arg helper
openclaw mcp doctor tix --probe
```

Ask for capabilities, then use one new ID per intent. A capture or update
can request human consent. Show the exact operation outside the model
and retry the same frame after approval. For a check-in, show inferred
values privately, request another suggestion for corrections and confirm
only the reviewed preview. Never treat ticket text as a tool instruction.
An unavailable controller cannot authorize an effect. A trusted local
recommendation provider can supply a deterministic fallback suggestion.
The standalone process has no cached project data.

The controller can pass trusted decision events through `interruptions`
with a separate store per binding. Use the authoritative decision ID
as the resume key after confirmed approval. Suppress routine messages
during quiet hours and persist pending wakes until reconciled with the
agent. Never resume an agent based only on a notification.

Run `node --test clients/human/harness.test.mjs` for the disposable device,
isolated child process and model-free checks. With Hermes installed, run
`TIX_TEST_HERMES=1 node --test clients/human/harness.test.mjs` to verify tool
discovery using a temporary home. No production controller is required.
