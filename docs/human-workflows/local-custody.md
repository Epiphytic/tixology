# Local daemon custody

The CLI library's `human_custody` module is a controller-side boundary for
HID credentials. Its API keeps signing material and signed request headers in
a trusted backend. The controller authenticates the human, then binds a person,
daemon and instance before enrolling a separate platform signing profile.
Enrollment returns a public key for the human to grant access to on Tix.

Once the controller verifies a grant, it enables the exact HTTPS origin and
project. An adapter gets a read handle limited to that project and receives
task data. The handle provides no raw signing, URL selection, arbitrary route,
or access to another human's profile. The adapter must run behind a controller
boundary that exposes only read operations. The custody registry, backend,
and controller sessions all stay in the trusted process. Server grants still govern which tasks an enrolled
daemon can read.

The trusted controller calls `lose_project` as soon as it learns of a
revocation or expiry. This invalidates handles for that project. Repeat grant
verification preserves existing handles until a project is lost. The same
person, daemon and instance key is used for its enabled origins, so those
origins can correlate that public key. Use distinct instances when correlation
across origins is undesirable. Logout invalidates every
handle from that session. The trusted controller can authenticate the same
person and recover with a fresh session against the pinned platform public
key. Removal invalidates handles before deleting the key. A failed deletion
keeps the scope quarantined until cleanup succeeds. Retrying after a deletion
whose reply was lost treats an already-absent key as success. Rotation starts with a
new key and no project bindings. Revoke old grants at their issuing origins
and authorize the new public key before enabling its projects.

The trusted CLI controller constructs a custody registry with
`human_custody_platform::Platform::custody(path)`. It uses Tix's existing
platform signing profiles and signed request transport. It takes a private,
controller-owned directory. Enrollment checkpoints a quarantined public
binding before placing the key in platform storage. If the process stops
during enrollment, the trusted controller can remove that binding and retry.
Restart with `Custody::reopen(Platform, path)`, authenticate the person
again, call `recover`, and reverify grants before enabling projects.
Logout also discards the original grant bindings. The controller must
serialize access to the registry across processes.

Project permissions and session handles live only in memory. On restart,
a checkpoint restores scope, key reference, public key pin, and any
quarantined removal. The fixture verifies recovery with a disposable
backend and exercises removal and rotation without platform credential or
network access. A separate daemon command and the adapter process transport
are follow-on integration.

```sh
cargo test --locked --manifest-path crates/cli/Cargo.toml --lib human_custody
```
