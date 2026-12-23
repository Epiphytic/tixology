# Enroll and recover deployment devices

Keep the durable human Nostr signing identity separate from day-to-day device
keys. Create a new local signing profile on each device and keep a verified
offline backup of the durable identity under the owner's control. The server
receives public keys and signed requests. It stores no signing secret or
encrypted key backup.

1. Compare the public device key against the new device locally. From the
   durable human profile, sign `POST /v1/deployment/devices/prepare` with
   `{"device":"<new-device-pubkey>"}`. The intended owner must have live
   authority. The prepared proof expires after five minutes.
2. Sign `POST /v1/deployment/devices/prove` with the new device key and send
   `{"owner":"<durable-human-pubkey>"}`.
3. Sign `POST /v1/deployment/devices/{device}/enroll` with the durable human key.
   Provide an unused `id`, a live `parent_id` held by that owner, the matching
   `recipient`, and explicit `project`, `branch`, and `actions`. You can
   include `expires_at` and set `delegable` when needed. Delegation defaults
   to false. The child cannot exceed the parent scope, rights, or lifetime.
4. Sign `GET /v1/deployment/devices` with the owner key to check enrollment.
   The inventory records the public device key, grant lineage, and proof and
   approval event IDs. Enrolled devices remain attributable across cold-root
   generations. Related device keys cannot review each other's access
   requests or approve their own enrollment.

A signed `POST /v1/deployment/devices/{device}/revoke` with an empty JSON
object revokes the entire device identity. Descendant grants and its browser
sessions cease to be usable. Other devices retain their own grants. If only
a grant should be withdrawn, use the deployment grant revocation endpoint
instead. Normal administrator continuity checks still apply.

If all working devices are lost, restore the durable human key from its
offline backup on a trusted machine and verify the expected public identity
locally. Revoke the lost device keys and enroll a fresh key. An expired or
revoked authority lineage requires a fresh grant from the established trusted
authority. A revoked key cannot be reenrolled, including after root rotation.
For a lost durable key without a usable backup, arrange a new identity through
the deployment's trusted administrators. That process issues fresh authority
and does not transfer the original identity.

## Find or revoke passkeys

Sign `POST /v1/passkeys/inventory` with the account's Nostr key and send
`{"account":"<account-pubkey>"}`. The site returns credential IDs, active
status, and the WebAuthn backup flags for active credentials. The credential
ID lets the account holder identify a lost passkey even when the original
registration handoff is unavailable. A true `backup_eligible` flag means the
authenticator allows backup or sync. `backup_state` reports the state at
the last validated ceremony. These flags do not identify a physical device
or prove that a copy is currently available.

To remove only a passkey, sign `POST /v1/passkeys/revoke` with the account key
and send its `account` and `credential_id`. The revoked credential's sessions
are invalidated. Sessions created before credential attribution was
introduced are invalidated conservatively for that site and account.
Passkeys and their browser sessions never grant Nostr signing authority.
