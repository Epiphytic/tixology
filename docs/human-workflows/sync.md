# Local HID ticket synchronization

The CLI library’s `human_sync` module maintains a separate ticket and
dependency projection for each exact `human_workspace::Binding`. The
binding pins origin, project, subtree, principal and grant. A checkpoint
from a different binding is rejected even when ticket IDs match. Private
checkpoints contain ticket titles and paths and must remain under the
human controller’s custody.

## Read and resume

Implement `Feed::fetch` in the trusted controller. Authenticate the origin
and revalidate the bound principal and grant before returning every page. Bind
the returned `FetchedPage` to the authority that was actually verified.
Use `Page::decode` to bound JSON decoding and cap the response body before
reading it into memory.

- On `Position::Empty`, start a snapshot. Every page must keep the snapshot
  epoch and its event watermark fixed. Resume at the saved offset after a
  connection interruption.
- On `Position::Changes`, supply ordered, contiguous events after the cursor
  with the server’s current watermark. Include explicit deletions and changes
  to dependency relationships. Filter changes to the binding without
  creating gaps in its own sequence. Return a gap when the snapshot or event
  retention is gone. Epochs must increase when the origin replaces the sequence. A new epoch
  requires a new snapshot.
- Treat an authorization failure as revocation once the origin confirms it.
  The cache clears content and records the revoked binding. Resume with a
  separately approved binding and checkpoint. Treat a transient outage as
  unavailable and preserve the existing position.

Each successful page updates the cursor and local graph together. Use
`refresh_checkpointed` for a durable refresh in an exclusively managed,
canonical private directory. It persists a cursor reset or empty revoked
checkpoint before returning the corresponding result. If saving fails,
stop and retry the checkpoint while the controller retains the result. A
crash before replacement can leave old bytes on disk, but reopening hides
them pending a new authorized refresh.
Checkpoints use a private temporary file, atomic rename and directory sync.
Reopening never marks the data current. A disconnect, an incomplete snapshot,
or a delta page short of the observed watermark yields `Unknown`. A
successful authorized check at the watermark yields `Current` as of that
check. A cursor gap clears the projection before the next snapshot and preserves
the epoch and watermark floor. Reads
are hidden while freshness is unknown or the binding is revoked. Dependency
views expose only edges whose two endpoints are visible.

The limits are 256 entries per page, 2 MiB per encoded page, 16,384 current
tickets, 32 dependencies per ticket and 32 MiB per checkpoint. Malformed
pages or pages over a bound are rejected without partially applying them.

## Replay pending edits

The controller retains the queued title edit and its exact origin binding,
ticket path, expected version and operation ID. Reconstruct the same
`Edit` on restart to recover the same operation ID. Use `replay` with a
trusted `ReplayTransport` whose origin verifies current authorization at
submission and atomically fences the operation ID with the effect.

First verify current write rights before looking up the operation by its ID. If a reliable origin receipt
confirms the operation, return success without resubmitting it. If the
origin cannot prove settlement or safely establish absence, keep the
outcome unknown. Before submission, recheck current rights on the exact
ticket under the same grant. A revoked grant blocks a new edit. An
uncertain submission triggers another lookup and never triggers a second
submission in the same call.

The existing live list and watch interfaces do not provide this combined
subtree snapshot, ordered tombstone feed and durable operation-ID receipt
contract. The managed stream is scoped to a managed task and publisher.
The standard node edit endpoint checks the expected version but does not
provide an operation-ID settlement lookup. This library ships with an
in-process transport fixture for qualification. Production synchronization
and replay remain dependent on adapters that can prove the stated contracts.

## Fixture profile

The profile loads 10,000 tickets with dependency links per fixture origin
across three distinct bindings, then updates 100 tickets in each origin.
Initial timing includes encoding, decoding, validation and checkpointing.
Incremental timing includes reopening, applying the delta and checkpointing.
Transport bytes are the serialized request position and response payload.
The fixture does not measure HTTP headers, TLS, socket I/O or server latency.

```sh
cargo test --locked --release --manifest-path crates/cli/Cargo.toml --lib \
  profile_fixture_30k_tickets -- --ignored --nocapture
```

| Fixture origin | Initial ms | Initial bytes | Initial disk bytes | Incremental ms | Incremental bytes | Incremental disk bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 26 | 1,211,613 | 1,345,909 | 20 | 16,150 | 1,346,714 |
| 2 | 22 | 1,211,613 | 1,345,900 | 16 | 16,150 | 1,346,705 |
| 3 | 24 | 1,211,613 | 1,345,912 | 20 | 16,150 | 1,346,717 |

Each origin used 40 snapshot pages and one incremental page. Each measured
phase includes one complete checkpoint write.
