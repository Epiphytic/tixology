# JWT access for agents

The project operator bootstraps and recovers roots using Nostr. An operator or an existing grant holder can delegate to an agent authenticated by a configured JWT issuer. That agent can delegate its permissions to another JWT principal or a Nostr public key. Both adapters use the same SQLite grants, ancestry checks, expiry and revocation.

## Configure an issuer

Set `TIXOLOGY_JWT_CONFIG` on the native process or as a Worker binding. Supply the exact issuer string, a deployment-specific audience, and the issuer's published P-256 public verification keys. For example, given a local file of public ES256 JWKs:

```sh
export TIXOLOGY_JWT_CONFIG=$(jq -nc --arg issuer "$ISSUER" --arg audience "$AUDIENCE" \
    --slurpfile jwks issuer-public.jwks.json \
    '{issuer:$issuer,audience:$audience,jwks:$jwks[0]}')
```

Configure the issuer to mint ES256 access tokens with JOSE headers `typ=at+jwt`, `alg=ES256`, and a pinned `kid`. Claims include `iss`, `sub`, `iat`, `exp`, and `aud` as a string or array. The issuer clock may be up to 60 seconds ahead for `iat` and optional `nbf`. Expiration is exclusive and has no grace period. The maximum token lifetime defaults to 3,600 seconds and accepts a `max_token_lifetime_seconds` override from 1 to 86,400. To rotate issuer keys, configure both public keys under distinct IDs until clients have replaced the old tokens. The verifier performs local signature checks. [JWT access-token typing](https://www.rfc-editor.org/rfc/rfc9068.html)

Derive the grant recipient from the issuer, agent subject, and project ID. The same subject has independent principals in different projects.

```sh
tixology jwt-principal "$ISSUER" "$SUBJECT" "$TIXOLOGY_PROJECT"
```

Copy the complete `jwt:` value into a grant's `recipient` or a handoff's `assignee`. The principal is the SHA-256 digest of the ASCII domain `tixology/jwt-principal/v1` followed by the issuer, subject and project ID in that order. Each UTF-8 field is preceded by its byte length as an unsigned 64-bit big-endian integer. Output uses lowercase hexadecimal.

## Read and write

On the client, set `TIXOLOGY_ACCESS_TOKEN`, `TIXOLOGY_ORIGIN` and `TIXOLOGY_PROJECT`. Unset `TIXOLOGY_SECRET_KEY` when selecting JWT. An unbound bearer access token can read, search, export, and subscribe to watches. The server checks grants on delivery and closes an idle JWT watch with code 4003 when its token expires.

For writes, obtain an access token bound by `cnf.jkt` to the agent's own P-256 proof key. Set `TIXOLOGY_DPOP_SECRET_KEY` to the corresponding 32-byte hexadecimal private scalar. The CLI sends the token under the DPoP authorization scheme and signs a fresh proof for each request, including reads and upgrades with a bound token. Keep the issuer's signing key at the issuer.

The proof uses `typ=dpop+jwt`, `alg=ES256` and a public P-256 JWK. It covers the method, target without query (`htu`), issuance time, unique proof ID and access-token hash. Tixology also requires `target` containing the exact absolute HTTP(S) URL including query, and `body_sha256` containing the lowercase hexadecimal SHA-256 digest of the request body, including the empty body. A generic DPoP client must add those two claims. Successful mutations consume the proof ID in the same transaction as the change. [DPoP proof fields](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)

The [Rust conformance fixture](../qa/tests/jwt.rs) independently signs tokens and proofs using disposable local keys. It exercises narrowed delegation, denied sibling writes, ancestor revocation, mutation replay, body binding, bearer reads, and token expiry on a live socket against both hosts.
