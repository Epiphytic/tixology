# OIDC and SPIFFE authentication

A grant belongs to an individual project principal or to a project-local pool. The same worker keeps its principal when its credentials rotate. Assign each independently accountable worker its own SPIFFE ID or OIDC issuer/subject pair. Two processes sharing an ID share a claimant, even when they hold different keys.

| Credential | SQLite | Cloudflare Worker |
| --- | --- | --- |
| OIDC ES256 API access token | Read, search, export and watch | Same |
| OIDC API token bound to a DPoP key | Granted reads and mutations | Same |
| ES256 JWT-SVID | Read, search, export and watch | Same |
| X.509-SVID over mutual TLS | Granted reads and mutations | Disabled |

Cold root, epoch changes and encrypted secret delivery use Nostr profiles. Static JWT configurations and existing Nostr profiles continue to work offline.

## Configure verification

Supply a JSON object in `TIXOLOGY_FEDERATED_AUTH_CONFIG` to the native process. For Terraform set `DEV_FEDERATED_AUTH_CONFIG`, `PROD_FEDERATED_AUTH_CONFIG`, or the matching site prefix, to single-line JSON in the private deployment `.env`. This configuration contains public trust information. Keep all signing keys at the issuer or workload.

```json
{
  "profiles": {
    "staff": {
      "kind": "oidc",
      "issuer": "https://login.example.org",
      "audience": "urn:tix:staff",
      "discovery_url": "https://login.example.org/.well-known/openid-configuration",
      "jwks_origin": "https://login.example.org",
      "group_claims": ["groups"],
      "max_token_lifetime_seconds": 3600
    },
    "agents": {
      "kind": "jwt_svid",
      "trust_domain": "example.org",
      "audience": "urn:tix:workloads",
      "bundle_url": "https://trust.example.org/bundle"
    }
  }
}
```

For offline verification, replace the discovery and JWKS-origin fields, or the SPIFFE bundle URL, with `"jwks": {"keys": [...]}`. SPIFFE JWT authorities use the standard `jwt-svid` key use. Give each verifier its own audience and signing keys, including any legacy `TIXOLOGY_JWT_CONFIG` verifier. Removing a profile from the deployment configuration stops new requests under that profile. Existing watches are bounded by their credential deadline. Remove the applicable project binding or revoke the grant to end live authorization.

HTTP clients select a configured verifier with `Tixology-Auth-Profile`. The server rejects invalid selections and verifies the complete token under the selected profile. Remote discovery must match the configured issuer. Remote documents have a 64 KiB limit, with up to 16 profiles and 16 verification keys per source. Refresh has a five-second timeout, a ten-second retry interval and a five-minute cache lifetime. Token-controlled URLs never select a key source. In Worker deployments refresh requests for one source meet at the same Durable Object.

## Sign in through an OpenID Provider

Place the following in `$XDG_CONFIG_HOME/tixology/profiles/alice.json`, or `~/.config/tixology/profiles/alice.json`. Supply the project through a local client configuration, `TIXOLOGY_PROJECT` or `--project`.

```json
{
  "kind": "oidc",
  "origin": "https://tix.example.org",
  "server_profile": "staff",
  "issuer": "https://login.example.org",
  "client_id": "tix-native",
  "audience": "urn:tix:staff",
  "dpop": true
}
```

Register a public native client supporting authorization code, S256 PKCE and loopback redirects to `http://127.0.0.1:<ephemeral-port>/callback`. The tested provider contract accepts the `audience` parameter and the scopes `openid offline_access`. The CLI requires HTTPS provider endpoints on the configured issuer origin. An optional `issuer_ca` names an absolute PEM file for a private provider CA.

The API requires an ES256 access token with `typ=at+jwt`, a matching audience and an exclusive expiry. Configure `dpop: true` for writes and an issuer that binds the token to the proof key using `cnf.jkt`. Use `dpop: false` for a read-only bearer profile. Login validates the ID token separately, including its nonce, client audience and authorized party. The CLI prints the principal derived from the verified API access token. The provider may use a different subject for the ID token.

```sh
tix --profile alice --project alpha login
tix --profile alice --project alpha claim-next
tix --profile alice logout
```

The OS keychain stores the session, refresh token when issued, and DPoP key. Refresh and logout serialize by profile. Logout deletes the local session. Issuer-side revocation uses the provider's administration interface.

## Authenticate a workload

Set `SPIFFE_ENDPOINT_SOCKET` to the Unix socket exposed by the local Workload API. The CLI requests its configured identity when a new invocation starts. A JWT-SVID and an X.509-SVID with the same verified ID derive the same project principal.

```json
{
  "kind": "jwt-svid",
  "origin": "https://tix.example.org",
  "server_profile": "agents",
  "audience": "urn:tix:workloads",
  "spiffe_id": "spiffe://example.org/agents/w17"
}
```

For native mTLS set `TIXOLOGY_X509_CONFIG` on the server. The server certificate authenticates the API hostname. The trust-domain map contains the public CA chains that issue workload certificates.

```json
{
  "listen": "127.0.0.1:8443",
  "server_cert": "/etc/tix/server-chain.pem",
  "server_key": "/etc/tix/server-key.pem",
  "trust_domains": {"example.org": "/etc/tix/workload-authorities.pem"}
}
```

Use a separate client profile for this listener. The optional `server_ca` is a PEM file containing the CA for the API hostname. With it omitted the CLI uses its public Web PKI trust roots. Restart the native listener after replacing its CA files.

```json
{
  "kind": "x509-svid",
  "origin": "https://tix.example.org:8443",
  "spiffe_id": "spiffe://example.org/agents/w17",
  "server_ca": "/etc/tix/api-authority.pem"
}
```

The mTLS handshake supplies the peer ID. A mutation additionally requires a fresh `Tixology-Mutation-Id` and Unix-second `Tixology-Issued-At` within 60 seconds. The CLI generates both. The server consumes the ID transactionally and retains it through the full acceptance window, including when the client rotates its certificate. A previously consumed ID returns HTTP 409. The Worker has no peer-certificate write adapter. Enabling one requires a separately qualified ingress that verifies private trust bundles and supplies the authenticated SPIFFE URI on every route.

<a name="give-a-pool-common-context-and-an-agent-its-ticket"></a>

## Give a pool common context and an agent its tix

With project `alpha` selected, run these commands under an authorized administrator profile. The first request registers membership. The next issues the scope and privilege. Repeat the grant for additional trees such as `/task/` when the workers need project-wide visibility there.

```sh
tix request POST /pool-bindings --json - <<'JSON'
{"id":"w17-membership","pool":"workers","membership":{"kind":"spiffe","id":"spiffe://example.org/agents/w17"}}
JSON
tix delegate - <<'JSON'
{"id":"worker-specs","parent_id":"root-spec","recipient":"pool:workers","branch":"/spec/","actions":["read"],"delegable":false}
JSON
worker=$(tix spiffe-principal spiffe://example.org/agents/w17 alpha)
tix delegate - <<JSON
{"id":"w17-ticket","parent_id":"root-task","recipient":"$worker","branch":"/task/T42/","actions":["read","claim","write"],"delegable":false}
JSON
```

For OIDC membership supply `{"kind":"oidc","issuer":"https://login.example.org","audience":"urn:tix:staff","claim":"groups","value":"tix-alpha-workers"}` in the membership field. The configured issuer must control that claim and issue it as an array of strings. A missing or malformed claim contributes zero pool grants. Use `tix jwt-principal ISSUER SUBJECT PROJECT` for individual OIDC grants.

Pool grants permit nondelegable read only. Individual grants authorize claim, write, suggest, approve and delegation under the ordinary grant-chain rules. Pool membership never changes who owns a claim.

```sh
tix request POST /pool-bindings/w17-membership/remove
tix request POST "/principals/$worker/disable"
```

Removing a local binding cuts off that membership immediately. Direct grants retain their own scopes. Removing an issuer-side group takes effect as tokens expire, with the maximum accepted lifetime set by the verifier. A project-local disable cuts off direct, pool and dependent authorization and releases claims that have lost authority. The disable persists across sign-ins. Pool audit records identify the individual, binding and grant used.

## Deploy Worker trust changes

Deploy the first federated Worker and subsequent changes to federated or legacy JWT trust configuration at 100% traffic in one deployment. During a percentage rollout, a Worker and its trust Durable Object can run different configurations. Remote-profile authentication then fails closed until the versions agree. Ordinary issuer signing-key rotation through the configured JWKS URL does not require a deployment.

## Reproduce the checks

Run `make check` for the common HTTP contract on SQLite and workerd. Run `python3 qa/profile.py --federated-only` for the host measurements. The workload, percentiles, memory use and build sizes are recorded in the [performance report](federated-auth-performance.md). For the live client tests build the CLI and native crates, then run the following. The OIDC fixture uses Python's cryptography package and OpenSSL. On Linux run it under an unlocked disposable Secret Service session. To exercise Keychain, run inside an isolated macOS VM with `TIX_QA_MACOS_VM=1`. The fixture checks for a VM before creating its disposable Keychain. The SPIFFE fixture needs a Workload API issuing the selected identity and its public trust-domain bundle, available from `spire-server bundle show -format spiffe`.

```sh
python3 qa/oidc_session.py crates/cli/target/debug/tix crates/native/target/debug/tixology-native
SPIFFE_ENDPOINT_SOCKET=unix:///run/spire/agent.sock python3 qa/spiffe_session.py \
  crates/cli/target/debug/tix crates/native/target/debug/tixology-native \
  spiffe://example.org/agents/w17 bundle.json
```
