# Workspace attachments

Use **Attachments** in an active conversation or on the artifact links page.
Choose a file, a browser recording, an HTTPS URL reference, or an existing
archive object. Use **Find archive objects** to browse the current source project. The browser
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

## Record a clip

In **Source type**, choose **Record in browser**. Select **Microphone only**
or **Camera and microphone**, then choose **Start recording**. Allow access
when the browser prompts. If access is blocked or your browser cannot record
MP4, choose **File** and select a recording from your device.

Watch the recording indicator and choose **Stop recording** to preview the
clip. Capture stops automatically at 60 seconds. If the clip exceeds 8 MiB
or a device becomes unavailable during capture, record a shorter clip or
check the device permissions and try again.

Choose **Discard recording** to clear a preview locally. Closing chat,
leaving the page or signing out also ends capture. To keep a clip, select
the destinations and submit the attachment before leaving the page. Once
transfer starts, cancellation cannot undo an already finalized upload or
a link that succeeded. If a transfer fails, retry while the preview is
still available.

The archive treats every MP4 as potentially sensitive, including audio-only
clips. Before attaching, confirm that you want to keep the original with any
embedded metadata, such as location. Only the uploading signing key with
current project read access can retrieve the recording. Other authorized
project readers can see limited catalog details. Linking the clip to a
ticket, conversation or ontology does not grant playback access.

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
uv run --no-project --with playwright==1.66.1 --with coincurve --with bech32 --with jsonschema \
  python -B qa/iam_chat_attachments.py --host sqlite --profile
uv run --no-project --with playwright==1.66.1 --with coincurve --with bech32 --with jsonschema \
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

### Grant CLI access to a conversation

In an open chat, use **CLI attachment access** to choose your own account
key or a project signer. Verify the recipient's public key before sharing.
A project signer must own the selected agent or have a direct, active
converse grant for that agent. A project role alone is insufficient.
The recipient can be an agent or a teammate. Personal
chats permit your account key. For a project conversation, the issuer
needs write access to the conversation branch, or append access if the
conversation is on a history branch. Set a duration of up to five minutes.
Select individual attachments above the grant controls if the recipient
should also see those existing attachments. Eligible attachments include inert
URL references and validated, non-sensitive PNG, JPEG, WAV, and MP4 files.
The grant allows the recipient
to add, list, and remove its own attachments for this conversation.
The recipient still needs the underlying project permissions.

Select **Grant CLI attachment access** and use the displayed grant ID
with the recipient's signed project CLI. Use **Refresh conversation
attachments** to see changes made by the CLI. To revoke access early,
enter the grant ID in the same conversation and select **Revoke CLI
attachment access**. Revocation leaves existing attachments in place.

See [the signed CLI commands](headless-chat-attachments.md) for attaching,
listing, and detaching with the grant.

For the local browser and broker exchange fixture, build the native
server and CLI with Cargo. Build the broker test binary with
`cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tix --no-run`.
Run the fixture once for each of `sqlite` and `workerd`:

```sh
PYTHONPATH=crates/native/scripts uv run --no-project --with playwright \
  --with coincurve --with bech32 --with jsonschema \
  python -B qa/iam_chat_attachments.py --host "$host" --profile \
  --native crates/native/target/debug/tixology-native \
  --cli crates/cli/target/debug/tix --broker "$broker_test_binary"
```

The fixture prints upload and verified download times for its generated
1,048,620-byte PCM WAV. A separate human-signed WAV exercises sharing in
the opposite direction.
