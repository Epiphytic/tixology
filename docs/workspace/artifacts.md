# Project artifacts

An artifact is a reusable project resource. It can be registered before it is
referenced by a ticket, chat, or other application record. The caller generates
a random 128-bit identifier and sends it as 32 lowercase hexadecimal digits.
Keep the returned `iri` as the reference in application records. The IRI uses
`urn:tixology:artifact:<hex-encoded UTF-8 canonical project URL>:<id>`. The server records the configured project URL on first registration. Resolve the
reference in its issuing catalog.

The API uses the existing project request authentication. The catalog is scoped
by the root task grant branch `/task/`. Catalog authorization requires direct
project grants. Requests that rely on ticket subtree grants or pool-derived
grants are denied. A write grant allows registration and link issuance. A read grant allows metadata and byte resolution. A caller
holding only write can get a reference but cannot resolve it. A caller holding
only read cannot issue a link. Including an artifact IRI in another record does
not grant catalog access.

| Method and project-relative route | Purpose |
| --- | --- |
| `PUT /artifacts/<id>` | Register or replay the same registration by its original owner. A conflicting registration returns 409. |
| `GET /artifacts/<id>` | Get authorized metadata. |
| `GET /artifacts/<id>/bytes` | Get an archive upload as JSON containing standard Base64 `data`. |
| `POST /artifacts/<id>/link` | Issue a reference containing only `iri`. |

An external reference takes `url` and `provenance`. Both the supplied URL
and its canonical HTTPS form must fit within 2,048 bytes. The full stored URL
is visible to catalog readers. Keep credentials and secret tokens out of URL
paths. The service rejects user information, query strings, fragments, IP
literals, and common local-only hostname forms. It performs no DNS resolution,
fetch, redirect, or preview. An accepted DNS name may resolve to a private
address. The resource behind the URL can change independently of the
registration. Byte digest, size, and media type are absent.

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

## Local qualification

Run `uv run qa/workspace_artifacts.py` for the SQLite host and
`uv run qa/workspace_artifacts.py --workerd` for workerd with local R2. Both
exercise authorization, restart, concurrent publication, deployment scoping,
and the configured payload limit. The SQLite run also scans the stored
files for the test plaintext and exercises authenticated read failure after
changing an archive envelope.

One local run on macOS arm64 measured the following signed request times.
Measurements include JSON and Base64 encoding, authorization, and storage.
They exclude startup and compilation. The SQLite run used a debug build
while the worker build was running. The workerd run used a release build.

| Host | Bytes | Upload | Read |
| --- | ---: | ---: | ---: |
| SQLite | 4,096 | 66.3 ms | 30.8 ms |
| SQLite | 1,048,576 | 637.4 ms | 291.1 ms |
| workerd and local R2 | 4,096 | 31.6 ms | 11.5 ms |
| workerd and local R2 | 1,048,576 | 145.6 ms | 24.8 ms |

Both hosts rejected an upload of 1,048,577 bytes with HTTP 413.
