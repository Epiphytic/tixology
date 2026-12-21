# Private dependency overlay

Create an `Overlay` per unlocked private workspace. Rebuild local edges
from that controller's private records on unlock. Pass origin, project and
task ID as qualified identities. Add the consumer first, then the required
producer. A personal purchase can wait for a client payment without
modifying the client project or revealing the purchase there.

Refresh the visible projection for each observer. Use `links` for visible
shared prerequisite identities and `hiddenPrerequisites` for an incomplete
read. A missing, stale, revoked or disconnected row, or a cycle across
local and shared edges, returns unknown. Never remove a dependency merely
because a read omits the producer. Recompute on reconnect or scope change.
`schedule` reports the consumer's own latest start without disclosing a
hidden path or attributing hidden work to its score. Only authorized
controllers may display the result to an observer who can read the consumer.

No server enforces local edges. Explicit `share` requires fresh grants at
both endpoints and a provider that atomically rechecks authority on submit.
If that contract is unavailable, keep the link private. The module supplies
no cross-server write transport. Run `node --test clients/human/links.test.mjs`.
