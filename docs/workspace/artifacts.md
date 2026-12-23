# Project artifacts

An artifact is a reusable project resource. It can be registered before it is
referenced by a ticket, chat, or other application record. The caller generates
a random 128-bit identifier and sends it as 32 lowercase hexadecimal digits.
Keep the returned `iri` as the reference in application records. The IRI uses
`urn:tixology:artifact:<hex-encoded UTF-8 canonical project URL>:<id>`. The server records the configured project URL on first registration. Resolve the
reference in its issuing catalog.

The API uses the existing project request authentication. The catalog is scoped
by the root task grant branch `/task/`. Ticket subtree grants have no catalog access. A write grant allows registration
and link issuance. A read grant allows metadata and byte resolution. A caller
holding only write can get a reference but cannot resolve it. A caller holding
only read cannot issue a link. Including an artifact IRI in another record does
not grant catalog access.

| Method and project-relative route | Purpose |
| --- | --- |
| `PUT /artifacts/<id>` | Register or replay the same registration by its original owner. A conflicting registration returns 409. |
| `GET /artifacts/<id>` | Get authorized metadata. |
| `GET /artifacts/<id>/bytes` | Get an archive upload as JSON containing standard Base64 `data`. |
| `POST /artifacts/<id>/link` | Issue a reference containing only `iri`. |

An external reference takes `url` and `provenance`. It stores a canonical
HTTPS URL of at most 2,048 bytes. The service does no DNS resolution, URL
fetch, redirect, or preview. User information, query strings, fragments, IP
literals, and common local-only hostname forms are rejected. The resource
behind the URL can change independently of the registration. Its byte digest,
size and media type are absent.

An upload takes standard Base64 `data`, `media_type`, `provenance`, and
`retention_policy`. The decoded payload limit is 1 MiB. The catalog records
owner, registration time in UTC Unix seconds, origin, provenance, supplied media
type and retention policy, byte length, and SHA-256 digest. The retention policy
is a caller-supplied metadata label. The bytes use the existing authenticated
archive format. Registration authorizes the requester, conditionally writes and
authenticates the archived object, and rechecks permissions before committing
its object pointer. Reads recheck permission and the pointer before returning
authenticated bytes. A rejected or interrupted upload can leave an
unreferenced encrypted object with no catalog entry.

The native qualification host uses its private archive directory. The worker
uses the existing archive binding and versioned keys. External references and
catalog reads remain available independently of the byte store.
