# Project artifacts

An artifact is a reusable project resource. It can be registered before it is
referenced by a ticket, chat, or other application record. The caller generates
a random 128-bit identifier and sends it as 32 lowercase hexadecimal digits.
Keep the returned `iri` as the reference in application records. The IRI uses
`urn:tixology:artifact:<hex-encoded UTF-8 canonical project URL>:<id>`. The server records the configured project URL on first registration. Resolve the
reference in its issuing catalog.

The API uses the existing project request authentication. The catalog is scoped
by the root task grant branch `/task/`. Catalog authorization requires direct
project grants. Requests that rely on ticket subtree grants or pool-derived
grants are denied. A write grant allows registration and link issuance. A read grant allows metadata and byte resolution. A caller
holding only write can get a reference but cannot resolve it. A caller holding
only read cannot issue a link. Including an artifact IRI in another record does
not grant catalog access.

| Method and project-relative route | Purpose |
| --- | --- |
| `PUT /artifacts/<id>` | Register or replay the same registration by its original owner. A conflicting registration returns 409. |
| `GET /artifacts/<id>` | Get authorized metadata. |
| `GET /artifacts/<id>/bytes` | Get an archive upload as JSON containing standard Base64 `data`. |
| `POST /artifacts/<id>/link` | Issue a reference containing only `iri`. |

An external reference takes `url` and `provenance`. Both the supplied URL
and its canonical HTTPS form must fit within 2,048 bytes. The full stored URL
is visible to catalog readers. Keep credentials and secret tokens out of URL
paths. The service rejects user information, query strings, fragments, IP
literals, and common local-only hostname forms. It performs no DNS resolution,
fetch, redirect, or preview. An accepted DNS name may resolve to a private
address. The resource behind the URL can change independently of the
registration. Byte digest, size, and media type are absent.

An upload takes standard Base64 `data`, `media_type`, `provenance`, and
`retention_policy`. The decoded payload limit is 1 MiB. The catalog records
owner, registration time in UTC Unix seconds, origin, provenance, supplied media
type and retention policy, byte length, and SHA-256 digest. The retention policy
is a caller-supplied metadata label. The bytes use the existing authenticated
archive format. Registration authorizes the requester, conditionally writes and
authenticates the archived object, and rechecks permissions before committing
its object pointer. Reads recheck permission and the pointer before returning
authenticated bytes. A rejected or interrupted upload can leave an
unreferenced encrypted object with no catalog entry.

The native qualification host uses its private archive directory. The worker
uses the existing archive binding and versioned keys. External references and
catalog reads remain available independently of the byte store.

## Local qualification

Run `uv run qa/workspace_artifacts.py` for the SQLite host and
`uv run qa/workspace_artifacts.py --workerd` for workerd with local R2. Both
exercise authorization, restart, concurrent publication, deployment scoping,
and the configured payload limit. The SQLite run also scans the stored
files for the test plaintext and exercises authenticated read failure after
changing an archive envelope.

One local run on macOS arm64 measured the following signed request times.
Measurements include JSON and Base64 encoding, authorization, and storage.
They exclude startup and compilation. The SQLite run used a debug build
while the worker build was running. The workerd run used a release build.

| Host | Bytes | Upload | Read |
| --- | ---: | ---: | ---: |
| SQLite | 4,096 | 66.3 ms | 30.8 ms |
| SQLite | 1,048,576 | 637.4 ms | 291.1 ms |
| workerd and local R2 | 4,096 | 31.6 ms | 11.5 ms |
| workerd and local R2 | 1,048,576 | 145.6 ms | 24.8 ms |

Both hosts rejected an upload of 1,048,577 bytes with HTTP 413.

## Streaming uploads

Use streaming uploads for files whose content spans more than one archive
envelope. Each project-relative request uses the existing signed project
authentication. The uploader needs a root task write grant. The downloader
needs a root task read grant. A download reads one independently authenticated
chunk at a time.

| Method and project-relative route | Purpose |
| --- | --- |
| `POST /artifact-uploads/<id>` | Reserve the full file size. Send `size` in bytes, lowercase hex `sha256`, `media_type`, `provenance`, and `retention_policy`. |
| `GET /artifact-uploads/<id>` | Get the upload owner's status and `next_position` for resuming. |
| `PUT /artifact-uploads/<id>/chunks/<position>` | Send one raw byte chunk. A successful response has `next_position`. |
| `POST /artifact-uploads/<id>/finalize` | Authenticate the archived chunks in sequence, verify the full file size and digest, and publish catalog metadata. |
| `DELETE /artifact-uploads/<id>` | Retire an unpublished upload and enqueue cleanup. |
| `GET /artifact-uploads/quota` | Report the streaming archive's published and reserved bytes, active uploads, and configured limits. |
| `GET /artifacts/<id>/chunks/<position>` | Download one published chunk as `application/octet-stream`. |

Positions start at zero and advance in order. Each chunk is exactly 1 MiB
except the final chunk, which is the remaining length. A zero-length file has
no chunks. Resending the same bytes at a reserved position is safe. A different
payload at the same position returns HTTP 409. Retired identifiers stay reserved.
Use a new identifier to restart an expired or explicitly retired upload.

A finalized upload resolves through the normal artifact metadata and link
routes. To reconstruct the file, request each position from zero through
`ceil(size / chunk_size) - 1` and append the responses in order. Verify the
published SHA-256 digest over the reconstructed file. Each response is bounded
to one authenticated chunk. The legacy Base64 `/bytes` endpoint serves
single-envelope registrations.

The native host and worker read these settings from their existing deployment
configuration. Values are decimal integers. Invalid values disable streaming
upload operations.

| Setting | Default | Range |
| --- | ---: | ---: |
| `TIXOLOGY_ARTIFACT_MAX_UPLOAD_BYTES` | 67,108,864 | 1 to 268,435,456 |
| `TIXOLOGY_ARTIFACT_UPLOAD_QUOTA_BYTES` | 268,435,456 | 1 to 4,294,967,295 |
| `TIXOLOGY_ARTIFACT_UPLOAD_TTL_SECONDS` | 3,600 | 1 to 86,400 |

A project can hold up to 32 active upload reservations. The streaming quota counts
published files and all reservations until their payload is cleaned up,
including expired and aborted uploads. It is independent of legacy single-envelope
registrations. Declared lengths exceeding the chunk limit are
rejected before transfer when available. The hosts also count bytes as they
arrive. The worker forwards the bounded chunk as raw bytes to the project
object. Project storage records the reservation and opaque chunk pointer.
Application and audit records receive no file bytes or signing secrets.

An upload reserves a generation and chunk reference before writing archive
objects. Each chunk is conditionally written and verified against the
reservation. Finalization reads and authenticates one chunk at a time, then
rechecks authority before publishing. Each download rechecks authority after
authenticating its chunk and before returning bytes.

The native maintenance timer and worker alarms retire expired sessions and
replace their encrypted objects with zero-byte markers at the same opaque
keys. Conditional writes cannot replace these markers, including a provider put
that completes after a timeout. After the backend confirms all markers, the
catalog removes the chunk rows and releases the byte reservation. Cleanup
persists progress in batches of at most eight keys per upload. It retains
a retired identifier and one zero-byte storage marker per reserved chunk. The
markers consume storage object metadata and carry no payload. Completed
cleanup does not schedule further alarms.

Run `uv run qa/workspace_uploads.py` for SQLite or
`uv run qa/workspace_uploads.py --workerd` for workerd and local R2.

The local macOS arm64 fixture set the file limit to 1,048,580 bytes and
verified a full 1,048,576-byte chunk plus a four-byte final chunk. Both hosts
rejected a declaration one byte over the configured file limit and chunk
requests one byte over the chunk limit. One run measured the following
signed request times, including local archive operations.

| Host | First chunk upload | Finalize | First chunk download |
| --- | ---: | ---: | ---: |
| SQLite debug build | 385.9 ms | 232.4 ms | 144.3 ms |
| workerd release build and local R2 | 74.2 ms | 22.5 ms | 18.5 ms |

The SQLite domain tests drained a 2,500-session retirement backlog and
verified that partial fencing of a 16-key upload leaves its full reservation
charged until the last batch completes. Each backend's marker fixture
attempted a delayed conditional write and verified that the marker could
not be authenticated as an empty archive.

## Media inspection and location controls

Single-envelope registration and streaming finalization inspect uploaded media
before publication. Recognized PNG, JPEG, PCM WAV, and MP4 files require a
matching MIME type or `application/octet-stream`. Inspection verifies container
structure and reads scalar properties without invoking codecs, executing file
content, or fetching URLs. PNG inspection checks chunk CRCs and validates the
single exact zlib stream and checksum across archive chunk boundaries. A pure
Rust inflater discards scanline data through a 4 KiB scratch buffer. The decoder
cannot exceed the scanline count implied by the declared dimensions, depth,
and interlace passes. Both the compressed stream and its inflated scanlines
are capped at 64 MiB. No decoded pixels are exposed. JPEG, WAV, and MP4 structural inspection
buffers at most 8 MiB. Images and video dimensions are capped at 8,192 per side
and 33,554,432 pixels. MP4 nesting is capped at eight levels. PNG, JPEG, WAV,
and MP4 each limit structural operations to 4,096 chunks, segments, or boxes.

The artifact metadata includes detected format, width, height, aspect ratio,
orientation from supported JPEG EXIF records where present, and available
container duration for PCM WAV and MP4. Unknown generic payloads report
`unverified`. Unrecognized image, audio, and video MIME types, common
unsupported media signatures, malformed containers, and MIME mismatches are
rejected. Set `media_options.capture_time` with `retain_location` to record a
valid JPEG EXIF DateTimeOriginal or MP4 container creation timestamp.
`GET /artifacts/<id>/capture` returns that timestamp only to its owner with
current catalog read access. EXIF time is local with no assumed time zone;
MP4 creation time is UTC. Coordinates are never extracted for display.
The service does not decode pixels, samples, or video frames.

Media containing ancillary PNG metadata, optional JPEG metadata, extra WAV
chunks, or an MP4 container is treated as potentially sensitive. Set
`media_options.retain_location` to true to opt into storing a sensitive
original. Without this option a registration or finalization fails. An
unpublished streaming reservation remains encrypted until abort or expiry
cleans it up. Set both `retain_location` and `display_location` to true to
download the sensitive original as its owner with a current catalog read
grant. Other readers can see the scalar inspection results. Location values
remain inside opted-in originals and are never returned in catalog metadata
or link replies. An artifact registered before inspection was introduced is
inspected at single-envelope read time. For an unclassified streamed original,
its owner can call `POST /artifact-uploads/<id>/classify` with optional
`media_options` while holding current catalog read and write grants. The host
rereads the archived chunks, authenticates the original and its previously
published digest, applies the current retention policy, and saves the
classification. Downloads are blocked until classification succeeds.

For a PNG preview, remove all chunks except IHDR, PLTE, IDAT, and IEND and
submit the resulting valid PNG as a single-envelope upload. For a JPEG
preview, omit APP0 through APP15 and COM marker segments. Submit the preview
with
`media_options.source_id` and `media_options.source_sha256` set to the
source's ID and byte digest. The service accepts the preview only if its
digest matches the validated source's own metadata-free digest. Preview
bytes live in the archive. Reads require current catalog access and an exact
source binding. Preview registration also requires permission to read the
source catalog and uses a separate per-project 32 MiB quota. The preview omits
all ancillary PNG chunks or optional JPEG APP and COM metadata, including
EXIF/GPS, XMP, and comments. Omitted rendering hints, such as transparency or
color profiles, can change its appearance. WAV and MP4 previews are unsupported.

Run `uv run qa/workspace_media.py` for SQLite or
`uv run qa/workspace_media.py --workerd` for workerd with local R2.

On one macOS arm64 local run, the signed fixture finalized a 1,048,759-byte
PNG split across two archive chunks in 243.9 ms on SQLite with a debug build
and 18.9 ms on workerd with a release build and local R2. The fixture exercises
PNG and JPEG preview verification, retention and capture permissions,
QuickTime/AVI/RAF rejection, inflated output limits, authenticated legacy
reclassification, and idempotent replay.

Known unsupported signatures are rejected even when sent as
`application/octet-stream`, including RW2, ORF, CRW, MRW, BigTIFF, JPEG XL,
JPEG 2000, PSD, and ASF. Generic bytes without a recognized media signature
continue to qualify as unverified non-media.

For a legacy original whose media cannot be safely classified, its current
owner can send `{"retain_location":true,"display_location":true}` to
`POST /artifacts/<id>/recover` for a single object or
`POST /artifact-uploads/<id>/recover` for a streamed object. The current
owner must hold both catalog read and write grants. Recovery does not extract
or disclose any media properties. It records an owner-only, sensitive,
unverified original and applies only to pre-inspection artifacts. Streaming
recovery verifies each archived chunk and the original manifest size and
digest without decoding the media. Single-object downloads use the existing
authenticated archive pointer. All subsequent requests reauthorize current
catalog access. Other catalog holders cannot recover or download the original.

## Local transcription

Transcription is off until a project administrator enables a policy. The
server and Worker coordinate jobs and archive transcripts. A separately
invoked local CLI runs the chosen adapter. There is no automatic processing
on upload, playback, chat, ticket links, or capture metadata changes.

An administrator can set the policy with `tix request PUT /transcription/policy --json -`.
For an offline synthetic exercise, use the digest from
`tix transcription fixture-digest`. For a real local adapter, set the SHA-256
digest of its executable. The policy body is:

```json
{
  "enabled": true,
  "engine_digest": "<64 lowercase hexadecimal digits>",
  "max_seconds": 600,
  "max_bytes": 33554432,
  "lease_seconds": 120
}
```

An artifact owner with catalog read and write grants must opt in for the
specific source digest. This consent is independent of original media
retention, location disclosure, and capture timestamp controls. The source
must be an inspected PCM WAV or MP4 with a known positive duration and at
most 8 MiB. Sensitive source access still requires the source's separate
owner display permission.

```sh
tix transcription consent SOURCE_ID --allow
tix transcription start SOURCE_ID --language en-US
tix transcription status JOB_ID
tix transcription run JOB_ID --adapter /absolute/path/to/local-adapter
tix transcription read TRANSCRIPT_ARTIFACT_ID
```

Use `run --fixture` only with the synthetic policy digest. The fixture
publishes a fixed test sentence and does not attempt speech recognition.
The local adapter receives source bytes on stdin, and
`--media-type` and `--language` arguments. It returns JSON on stdout with only
a `segments` array. Each segment has integer `start_ms`, integer `end_ms`, and
nonempty `text`. The CLI checks the executable digest, source size, and source
digest. It runs the named executable with an empty environment in a private
temporary directory, with bounded stdout and the remaining job lease as its
deadline. The CLI hashes the executable while copying it into that directory, then
runs the verified copy. Its interpreter and linked libraries still need to
be trusted. The CLI does not enforce network or filesystem isolation for
the adapter. Use an externally network-isolated environment when the
data policy requires that boundary. The CLI performs recognition
only through that executable or the built-in fixture. The server checks
ordered, nonoverlapping timestamps against the inspected duration and limits
the serialized transcript to 128 KiB. Language tags support BCP 47 language,
script, region, and variant subtags and are stored in lowercase.

Starting with the same source ID and digest, language, consent revision,
and engine digest returns the same job across budget or lease edits.
Identical bytes under a different artifact ID create a separate job.
Jobs reserve source bytes and rounded-up seconds against the project-wide
budget. Published transcripts continue to count against that
budget. A job has up to three attempts. An abandoned lease can be reclaimed,
and an adapter failure may release the current attempt for retry. Exhausted
leases become failed and release their reservations. Cancellation fences
earlier generations. Ctrl-C during local adapter execution stops the adapter
and releases the attempt for retry. An interruption during download or
publication can leave the attempt leased until expiry. Use `tix transcription cancel JOB_ID` to cancel
unpublished work or `tix transcription restart JOB_ID` to reserve a new
attempt cycle for a cancelled, failed, or superseded job. Restart requires
current consent and policy capacity. Owners with source read access can
revoke consent via `tix transcription consent SOURCE_ID --revoke` even if they
lose write access. A policy edit fences earlier attempts. Budget and lease
changes preserve published transcripts and their deduplication. Disabling
transcription, changing to another engine digest, or revoking consent
prevents transcript delivery. These controls leave the source and its capture
metadata available under the existing rules.

The transcript is a separate archived artifact. Its versioned JSON records
the original artifact ID and digest, the configured engine digest, language,
and segments. The server controls its `transcript_of` catalog metadata and
inherits the source's owner, sensitivity, and retention label. Current
catalog access, source access, policy, and consent govern delivery, including
resolution of an attachment. An inaccessible source hides its transcript. Retention is a label in this implementation.
It does not expire or delete archive bytes. Those operations are planned for HAC-16. No transcript bytes or provider
credentials enter the job table.

Attach the transcript explicitly to a ticket or ontology graph revision.
Publication does not change either resource.

```sh
tix artifact attach TICKET_ID LINK_ID SOURCE_PROJECT TRANSCRIPT_ARTIFACT_ID
tix artifact attach-graph LINK_ID SOURCE_PROJECT TRANSCRIPT_ARTIFACT_ID DESTINATION_PATH GRAPH_SOURCE GRAPH_VERSION
```

### Local verification

Run the signed offline fixture with the built CLI against both storage hosts.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml
uv run qa/workspace_transcription.py --cli crates/cli/target/debug/tix
uv run qa/workspace_transcription.py --workerd --cli crates/cli/target/debug/tix
```

One local run used a two-second 16,044-byte WAV and a two-second lease.
SQLite publication took 66.4 ms and the full scenario took 3.01 s. Local
workerd publication took 12.4 ms and the full scenario took 1.84 s. The
fixture covers duplicate submissions, the two-second project budget,
lease expiry, cancellation, restart, consent revocation, transcript
validation, and shutdown of the local adapter on interruption.

### Attachment retention

Ticket and ontology attachments reserve source custody before the destination
publishes the link. The destination commits the link and its confirmation to
the same transaction. Detaching requires current destination write authority.
The destination commits the detach and records the release before attempting
source cleanup. A source outage or loss of source read access does not block
detach. Resolving an attachment still checks current access to both projects.

Repeat the original attach or detach after a lost response. For an abandoned
attach, send a signed `POST` to the attachment URL with `/reconcile` appended and
the original attach body. An authorized reconciliation preserves an existing
attachment or records a tombstone for a missing one. Once a missing link is
tombstoned, use a new link ID for a later attach. Reconciliation retries only
the exact source entry for that link. An unavailable source can leave a release
pending until the caller retries.

An active or unconfirmed source hold prevents retirement of an expired streamed
build file. The normal collector can retire the file after the last hold is
released. Reservations do not expire on age alone. The migration also protects
build files published before source holds existed, because a source project
cannot infer its complete legacy cross-project inventory.

The signed attachment fixture exercised 64 attachments and a rejected
overflow, then 40 signed reads. One SQLite run took 31.0 s for attachment
admission and 2.36 s for reads. The local workerd run took 1.87 s and 0.37 s.

```sh
PYTHONPATH=crates/native/scripts uv run --no-project python -B qa/artifact_links.py --host sqlite --profile
PYTHONPATH=crates/native/scripts uv run --no-project python -B qa/artifact_links.py --host workerd --profile
TIX_CI_BUILD_EVIDENCE=1 TIX_CI_SOURCE_HOLDS=1 uv run qa/ticket_ci_receipts.py --sqlite
TIX_CI_BUILD_EVIDENCE=1 TIX_CI_SOURCE_HOLDS=1 uv run qa/ticket_ci_receipts.py
```
