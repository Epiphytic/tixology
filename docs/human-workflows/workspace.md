# Compose a private workspace

The CLI library's `human_workspace` module combines local aliases under
`personal`, `family`, `professional` and `community`. Start with
`Workspace::default()` and add a mount with `attach(branch, alias, binding)`.
A binding specifies a canonical Tix origin, project ID, slash-delimited
subtree, enrolled principal public key and grant ID. The manifest contains
grant references and public keys. Credentials stay with the custody controller.

To restore a workspace, call `Workspace::reopen(path)` on its local manifest.
Save edits with `checkpoint(path)` inside a canonical directory owned by the
controller and accessible only to its OS user. The controller must serialize
manifest edits. The manifest is private to that controller and contains its
local project relationships. Each installation maintains its own manifest.

Alias lookup, rename and detach are scoped by principal. The trusted
controller passes the authenticated principal, never a value chosen by an
adapter. Renaming and detaching alter only local aliases. A second principal
can reuse the same local label without accessing the first principal's mount.
Adding a mount does not enroll a device or grant access on any server.

Use `distinct_mounts(principal)` to schedule one read per exact binding across
aliases. Grants remain separate, even when they cover the same subtree.
After an authorized read, `Binding::qualify` verifies that the returned node
path is within that mount, then constructs identity from origin, project and
node ID. A combined view can deduplicate that identity without combining
grant authority. Keep cached read authorization scoped to the binding that
produced it.

The trusted controller can use `Binding::custody_project` to pin the H3
transport target. It must independently verify the principal and exact grant
for that subtree and let the origin verify the signed read. A manifest entry
alone conveys no access. Workspace persistence does not contact any origin.
