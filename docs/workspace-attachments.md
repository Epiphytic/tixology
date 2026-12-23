# Workspace attachments

Use **Attachments** in an active conversation or on the artifact links page.
Choose a file, an HTTPS URL reference, or an existing archive object. Use
**Find archive objects** to browse the current source project. The browser
stores an external URL as text and does not request it.

Choose each destination explicitly. Conversation-only attachments leave the
ticket and ontology stores untouched. A ticket attachment needs an existing
ticket ID. If the ticket is claimed, supply its current revision and claim
token. An ontology attachment needs the exact branch, source and version.
Each destination receives an independent link to the same finalized object.
Removing a link leaves the archive object and its other links intact.

Browser uploads accept 1 byte through 16 MiB and transfer signed 1 MiB chunks.
Progress is shown after each verified chunk. **Cancel transfer** stops the
current work and asks the server to retire an unfinished upload. To resume,
reselect the same file and destinations. The current browser tab retains
opaque retry IDs and can reconcile a destination if its reply was lost.
Claim tokens and file bytes stay out of retry storage. Signing out of chat
clears the retry checkpoints.

A read-only project chat can reference existing archive objects. Project
destinations require a writable session, and the server still verifies the
human's rights at every destination. Personal chat can upload into the
session's verified private home. Conversations show source-authorized text
previews on request. External URL references and other objects appear as
metadata.

## Model access

Attachments are excluded from worker input by default. For eligible plain
text up to 4 KiB, check **Share with the model on my next message** for each
item intended for that message. The conversation creates an exact reference
to the archived object for that message. The grant binds its digest and
revision to the current signed worker session. The sandbox receives it
separately from the prompt as untrusted text. URL references and sensitive
media stay available for authorized human viewing.

## Local browser verification

```sh
export PYTHONPATH="$PWD/crates/native/scripts"
uv run --no-project --with playwright==1.66.1 --with coincurve --with bech32 --with jsonschema \\
  python -B qa/iam_chat_attachments.py --host sqlite --profile
uv run --no-project --with playwright==1.66.1 --with coincurve --with bech32 --with jsonschema \\
  python -B qa/iam_chat_attachments.py --host workerd --profile
```

Pass `--cli /absolute/path/to/tix` to include a signed browser conversation
with a real local sandbox. The fixture checks owner privacy, explicit model
inclusion, read-only denial, attachment removal, and retention of shared
objects. The archive view fixture uploads a 1,048,593-byte object across two
chunks, links it to a ticket and graph revision, and reconciles a lost reply.

The archive-view transfer and destination reconciliation took 3.353 seconds
on local SQLite and 0.297 seconds on a warm local workerd build. The browser
reused the archive ID after reload and verified that removing destination
links left the finalized bytes available.
