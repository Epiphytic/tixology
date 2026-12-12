# Mirroring published schemas

A new RDF mirror includes readable vocabulary and shape versions in its baseline.
Each subsequent first publication adds one snapshot in the same transaction.
Replaying an equivalent schema preserves the first Turtle bytes. Activation and
rollback of a branch pin do not publish versions.

A schema snapshot uses its scope as destination and revision 1. Its source is
U+001F followed by `schema:` and the compact JSON array `[name,version]`.
Imports reject control characters. The mirror keeps the original Turtle and
hashes its bytes for delivery. The registry digest identifies the compiled schema.

The baseline shares source and storage limits with imports. Its schema scan uses
the ordered scope, name and version key. Replacing the final slash of the scope
with `0`, the next ASCII character, gives the exclusive upper bound. Both baseline
and subsequent capture skip versions with unreadable node references. Pending
inspection and delivery check the publishing actor's current visibility again.

Upgrading preserves earlier queues. Existing bindings capture new publications
going forward. To include older versions, drain pending work before unbinding,
then bind to a fresh target and check the new baseline. An older binary cannot
interpret these schema snapshots or capture new versions. Before downgrading,
drain and unbind. After returning to a compatible build, rebind for a new
baseline. Prior gaps remain gaps in history.

Run `python3 -B qa/schema_mirror.py native` or substitute `workerd` to verify
capture and restart on disposable projects.
