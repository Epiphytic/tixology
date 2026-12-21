# Compose a private workspace

The CLI library's `human_workspace` module combines local aliases under
`personal`, `family`, `professional` and `community`. Start with
`Workspace::default()` and add a mount with `attach(branch, alias, binding)`.
A binding specifies a canonical Tix origin, project ID, slash-delimited
subtree, enrolled principal public key and grant ID. The manifest contains
grant references and public keys. Credentials stay with the custody controller.

On Unix, call `Workspace::reopen(path)` to restore a manifest. Start
empty only after `Error::NotFound`. A rejected manifest requires investigation.
Save edits with `checkpoint(path)` inside a canonical, owner-only directory
under trusted ancestors. Checkpoints lock the directory during publication
and compare the saved snapshot against the current file. On conflict, reopen
and reapply the intended edit. A storage error after publication can mean
the file was replaced but its directory sync failed. Reopen and verify before
retrying. Each installation maintains its own manifest, with up to 128 mounts.


Alias lookup, rename and detach are scoped by principal. The trusted
controller passes the authenticated principal, never a value chosen by an
adapter. Keep the workspace registry and manifest in the trusted controller and
provide adapters only the individual authorized results they need. Renaming and detaching alter only local aliases. A second principal
can reuse the same local label without accessing the first principal's mount.
Adding a mount does not enroll a device or grant access on any server.

Use `distinct_mounts(principal)` to schedule one read per exact binding across
aliases. Grants remain separate, even when they cover the same subtree.
After an authorized read, `Binding::qualify` verifies that the returned node
path is within that mount, then constructs identity from origin, project and
node ID. A combined view can deduplicate that identity without combining
grant authority. Use `Binding::read_cache_key` for cached bytes and retain
the authorization checks for the full binding.

The trusted controller can use `Binding::custody_project` to pin the H3
transport target. Loopback HTTP can be recorded for local use, while H3
transport pins require HTTPS. It must independently verify the principal and exact grant
for that subtree and let the origin verify the signed read. A manifest entry
alone conveys no access. Workspace persistence does not contact any origin.
