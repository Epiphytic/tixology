# Large workflow artifacts

The qualified merge-recovery package can accept a Git patch of 32,769 to
524,288 bytes. Use the existing inline artifact format for smaller patches.
The maximum size of an inline patch is 32,768 bytes. The maximum size of each
signed request body is 65,536 bytes.

The artifact ID is the lowercase SHA-256 of the complete raw patch. Use this
ID for dispatch, reviews, and integration. A task can retain at most 1,048,576
decoded bytes of large artifact parts, including an unfinished upload. The
existing inline artifact storage limit applies separately.

## Upload and submit a large patch

Use the current builder enrollment and lease. Start the build before uploading
the patch. Use a Git patch in UTF-8 with no NUL bytes.

1. Divide the raw patch into consecutive 16,384-byte parts. A character can
   span two parts. Only the last part can contain fewer than 16,384 bytes.
2. Calculate the SHA-256 of the entire patch and the SHA-256 of each raw part.
   Create a manifest with the keys `bytes`, `chunks`, `format`, and `sha256`.
   Set `bytes` to the raw patch byte count. Set `chunks` to the array of part
   digests in byte order. Set `format` to `tixologyWorkflowArtifactV1`. Set
   `sha256` to the complete raw patch digest.
3. Sign a POST to
   `/projects/{project}/tasks/{task}/workflow/attempts/1/artifact-parts` for each
   part. Include `workflow_digest`, `expected_revision`, `lease_generation`,
   `lease_event_id`, `start_event_id`, `enrollment_grant_id`, `base`, `head`,
   `sha256`, and `manifest` in every request. Use `index` for the zero-based
   part number. Use lowercase hexadecimal raw part bytes for `data`. The
   response contains `part` and that part's `sha256`.
4. Send the standard staged submit request to `/attempts/1/events`. Add
   `"artifact_attachment":true`. Include the manifest as the string in
   `artifact.patch`. Use the key order from step 2 and omit whitespace outside
   JSON strings. Use the same `base`, `head`, and raw patch `sha256` as in the
   part requests.

You can resend a part while its builder start is current. The same request
returns the same part receipt. A different upload for the same start returns
a conflict. When a new builder start uploads a part, the server removes
unfinished parts from earlier starts. Sealed parts remain available.

The signed submit seals the attachment with the artifact and handoff receipt
in one transaction. If a part is missing, the submit returns a conflict and
leaves the upload available for retry.

## Read and verify a large patch

Read `/attempts/1/artifact/{sha256}` under the task's read authority. For a
large patch, the response contains `attachment` with the manifest. The
top-level `bytes` is the raw patch size. Read
`/attempts/1/artifact/{sha256}/parts/{index}` under the same read authority.
Each response contains `part` and lowercase hexadecimal `data`.

Use the preview CLI's `tix workflow review` with the artifact ID and the
current review lease inputs. For this package, include `--lease-event` and
`--expected-sequence`. The CLI verifies each part and the complete patch
digest. It then verifies the patch against the exact local Git base and head
before it sends the signed review.

## Local verification

Build the native server, workerd worker, and CLI with the
`workflow-role-preview` feature. Set the qualification build variables
specified by the workflow merge recovery fixture. With the historical Git
objects available in the checkout, run:

```sh
PYTHONPATH=crates/native/scripts python3 qa/workflow_large_artifact.py \
  --native-bin /path/to/tixology-native --worker-config /path/to/wrangler.toml \
  --cli /path/to/tixology
```

The fixture uses the original Git objects for pulls #34, #35, and #40. A
local provider fixture uses the historical pull number and merge object with
a test timestamp. The fixture exercises new signed authorizations and
independent closeouts on disposable hosts.

The paired test measured elapsed time for upload, two host restarts, CLI
review, merge proof, and closeout.

| Pull | Patch bytes | Parts | Native SQLite | Local workerd |
| --- | ---: | ---: | ---: | ---: |
| #34 | 77,903 | 5 | 23.58 s | 18.02 s |
| #35 | 103,887 | 7 | 18.74 s | 13.22 s |
| #40 | 383,593 | 24 | 32.62 s | 12.82 s |

Both hosts replayed a part after the test discarded the HTTP response and
restarted the host. Both rejected invalid parts, uploads over the manifest
limit, a stale lease generation, and a submit with missing parts. The native
test also rejected an injected handoff notification failure and then submitted
the same artifact successfully.
