# Run a local HID controller

`clients/human/daemon.mjs` exports an optional Unix socket service for
an unlocked profile. Use Node 22.13 or later with SQLite. Create a
canonical 0700 directory under a trusted user-owned root. The controller
and other processes running as that OS user are trusted. Do not mount
the directory in an untrusted sandbox. The private SQLite journal stores
plaintext operation receipts. Never put credentials in receipts.

Call `await listen(home, devices)` from the trusted controller. Pass a Map
from a local device alias to the following trusted values and functions.

- `publicKey` is an enrolled Ed25519 public KeyObject. Keep the device
  signing key on its separate client. This local key does not grant
  authority at any Tix origin.
- `binding` is a unique stable string encoding the verified origin,
  project, subtree, principal and grant. Create a fresh binding on
  reenrollment. Restrict `methods` to implemented operations.
- `authorized(request)` verifies current rights for this request.
  `consent(request, intent, binding, key)` synchronously consumes the exact
  approved operation. Validate expiry, grant and payload with no callbacks
  into the controller. A failed reservation cannot consume consent.
- `observe(request)` returns authorized observations or suggestions.
  A sync page includes an items array of at most 256 entries. Enforce
  the projection and cursor rules in [sync](sync.md) in this adapter.
- `perform(request)` and `reconcile(request)` supply settled operation data
  or an unknown result. Follow [the protocol](protocol.md). Recheck rights
  at the effect boundary. Use bounded backend timeouts. No general Tix
  transport or personal profile is selected automatically.

Use `await request(home, device, privateKey, frame)` on the client. The
service checks a fresh signed challenge per connection. The socket is 0600.
There are at most 16 concurrent requests with a five-second connection
deadline. Delete a device from the Map to revoke access. Do not mutate
bindings in place. The controller must separately revoke remote grants.
Health reports only pending and active counts through `service.health()`.
Call `await service.close()` to stop accepting connections and wait for
outstanding effects. A backend must resolve or time out for shutdown to
finish. Restart with the same directory after a crash. The exclusive
SQLite lock fences stale socket recovery. Retry the original frame and ID.
A pending effect can only be reconciled. Retain receipts for the lifetime
of the binding. Up to 10,000 unresolved operations are allowed. Monitor
disk use and retire old ledgers only after retiring the corresponding keys.

Run `node --test clients/human/daemon.test.mjs` and
`node clients/human/profile-daemon.mjs`. In one local Node 22.22.2 run
the whole process used 49,004,544 resident bytes and 594 microseconds of
CPU in an idle second. Across three fixture mounts, 300 signed socket
updates including journaling took 0.39 ms median and 0.64 ms p95.
The local adapter simulated the project acknowledgement.
