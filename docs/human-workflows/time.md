# One private scheduling authority

Run `node --test clients/human/time.test.mjs` with Node 22.13 or newer
and the built-in SQLite module. Keep one database for each person in
a canonical, owner-only directory under a trusted root. The controller
owns this file, its clock and the mapping from authenticated devices to
people. Never accept a filesystem path or another person's identity
from an adapter. Route all devices to that controller over an authenticated
channel. Keep the database on its local disk.

Use the same local project key across aliases. Derive it from the
authorized origin and project ID. Map remote tasks to these keys in
the controller. Every interval is half-open in Unix milliseconds.
Resolve recurring calendar events in their own time zone before calling
`protect(seriesId, intervals)` with up to 1,000 occurrences. Replacing a
series is atomic. An empty series removes it. On overlap, the controller
receives a conflict error with local reservation IDs. Keep the previous
series and mark the calendar stale until the human resolves conflicts.
Suspend new commitments while calendar state is uncertain. Changing a device's display zone leaves reservations
unchanged. Refresh the series before extending the scheduling horizon.

Configure one active allocation window with start, end, contingency
minutes and a projects dictionary of minimum (`min`), target and maximum
(`max`) minutes. Minimum and target are planning goals exposed through
`balance`. Maximum, protected intervals, the window and contingency are
hard limits on new reservations. With no policy, overlap checks still
apply. Serialize edits to the policy through the controller.

Use `suggestion(slot)` while offline. It cannot reserve time. On explicit
acceptance or delegated authority, recheck project access and task state,
then call `hold(id, slot, ttl)` with a positive TTL of up to one hour in
milliseconds. Commit the identical slot and ID with `commit(id, slot)`
before the hold expires or the slot starts. A direct commit is also
available. Retry uncertain responses with the same controller-issued,
globally unique operation ID. A cancelled ID cannot be reused, even when
a delayed request arrives after cancellation. Failed conflicts do not
reserve an ID. A new attempt needs fresh consent and validation.

The controller must check ownership before cancelling or returning
details about a reservation. Leave tombstones and committed receipts
in place for reconciliation. The ledger retains history until its owner
retires the database. No part of it is shared with a project server.
