# Build evidence

A scoped CI listener can register a binary, manifest, provenance record, or archived CI log without a chat session or project-wide write access. Use the listener's assigned project and run.

## Publish a predicate

Send a signed `PUT /projects/{project}/ci/runs/{run}/evidence/{id}`. Choose a 32-character lowercase hexadecimal artifact ID. The request body contains `predicate` as a JSON string and `proof` as a Nostr authorization header. Sign the proof over the same absolute URL and method with the exact bytes in the predicate string as the payload. Sign the HTTP request normally over the complete request body. The server checks the proof and request signer against the listener key recorded in the assignment.

The predicate binds `kind`, `project`, `run_id`, `attempt`, `revision`, `head`, `tree`, `artifact_iri`, `sha256`, and `size`. Set `kind` to `upload`, `manifest`, `provenance`, or `ci_log`. Build the artifact IRI as `urn:tixology:artifact:<hex UTF-8 project URL>:<id>`. The project URL includes the public origin and `/projects/{project}`. Reuse the original signed predicate and proof for an exact retry. A different predicate or proof for the same ID conflicts.

For a file, register the predicate while the assignment remains active. Upload the file through the existing signed `/artifact-uploads/{id}` API. The upload manifest must match the predicate's SHA-256 and size. The listener can use its assignment for this upload. The service rechecks the assignment before accepting archive writes and only exposes the file after successful finalization. The evidence ID stays reserved against ordinary artifact registration, including uploads that began before the reservation.

For a log, register after the signed CI receipt is verified and before the original log deadline. Use the archive manifest SHA-256 and the total byte count of the authenticated redacted chunks. The log evidence stores a pointer to the run. It uses the original encrypted archive records and scope. The effective access deadline can extend beyond the original deadline without changing how those records are authenticated.

## Read and retain evidence

Use a signed `GET` on the evidence URL. File evidence supplies the authenticated numbered chunk URL prefix. A log alias can also be inspected at `/artifacts/{id}` and attached through the existing artifact link API. Resolving a log alias or its link requires current read permission on the source ticket. Creating a link additionally requires source-ticket write permission. Alias metadata supplies the existing paginated CI log URL, which rechecks ticket access when returning bytes. A ticket writer can grant run-scoped file evidence access with `PUT /projects/{project}/ci/runs/{run}/evidence-readers/{grant}` and a body containing the reader's Nostr public key as `principal` and Unix seconds as `expires_at`. Use `DELETE` on that path to withdraw the grant. File reads check the current grant even after the assignment ends.

The minimum retention is two days for uploads, seven days for CI logs, 30 days for manifests and 90 days for provenance. File retention starts at verified finalization. CI log evidence uses the later of its own deadline and the assigned log deadline. A producer with current read access to the evidence or a signer with the required ticket authority can extend an available object's retention with `PUT` on its evidence URL followed by `/pins/{pin}`. CI log producers also need current read permission on the source ticket. Without it, pinning returns HTTP 404. Send the exact `artifact_iri`, `sha256` and `expires_at` in Unix seconds. The pin owner can remove a pin with `DELETE` on that path. Removing a pin preserves the minimum and other active pins. Pin and reader IDs remain reserved after withdrawal.

The [retention preview](../workspace-artifact-retention.md) pauses physical cleanup of published build files pending verification of all references. Read access still expires when applicable deadlines pass and holds end. Abandoned uploads remain eligible for cleanup. Existing CI log archive reclamation is outside the evidence API.

## Verify locally

```sh
TIX_CI_BUILD_EVIDENCE=1 uv run --script qa/ticket_ci_receipts.py --sqlite
TIX_CI_BUILD_EVIDENCE=1 uv run --script qa/ticket_ci_receipts.py
cargo test --locked --manifest-path crates/domain/Cargo.toml --lib evidence_deadline_includes_live_pins_while_payload_cleanup_is_paused
```

The signed fixture checks scoped upload, content substitution, independent pin expiry, grant withdrawal, and retrieval after ticket completion, original retention expiry, and restart. Both hosts count archived log objects before and after alias publication. Set `TIX_CI_EVIDENCE_LONG=1` alongside the evidence fixture flag to check a 30-day original CI deadline against the seven-day evidence minimum.
