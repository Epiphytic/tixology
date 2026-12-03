# Running and restoring Tixology

## Local SQLite

Build the native server, signer, and CLI. Set `TIXOLOGY_OPERATOR` to the operator's **public** Nostr key and run the server. It prints its loopback address. Each project gets a separate SQLite database in the chosen directory.

```sh
cargo build --release --locked --manifest-path crates/native/Cargo.toml
cargo build --release --locked --manifest-path crates/identity/Cargo.toml
cargo build --release --locked --manifest-path crates/cli/Cargo.toml
./crates/native/target/release/tixology-native --db-dir ./tixology-data --port 8787
```

In the client shell set `TIXOLOGY_PROJECT=demo`, `TIXOLOGY_ORIGIN=http://127.0.0.1:8787`, and `TIXOLOGY_SECRET_KEY` to the operator's private key. Export these variables, then run `./crates/cli/target/release/tixology bootstrap`. Pass the intended lead agent's public principal as the argument to bootstrap if it should receive the root grants. The [authority guide](authority.md) shows a scoped handoff.

Both hosts migrate each project transactionally on access. Native stores its version in `PRAGMA user_version`. The Durable Object uses `tixology_schema`. A failed migration rolls back so the previous version can be retried. Keep a backup before upgrading a running installation.

### Back up and restore a local project

The filename is the lowercase SHA-256 digest of the exact project ID followed by `.sqlite3`. The following example takes a consistent backup while the server is running and restores it into a fresh directory. Use a unique backup filename for each snapshot.

```sh
project=demo
name=$(printf %s "$project" | shasum -a 256 | cut -d' ' -f1).sqlite3
sqlite3 -bail "./tixology-data/$name" ".backup 'demo-snapshot.sqlite3'"
mkdir ./restored-data
sqlite3 -bail "./restored-data/$name" ".restore 'demo-snapshot.sqlite3'"
sqlite3 -bail "./restored-data/$name" 'PRAGMA integrity_check'
./crates/native/target/release/tixology-native --db-dir ./restored-data --port 8788
```

Sign a read at the new origin and verify a known node or decision before switching clients. A backup restores grants, revocations, leases, history, and the search index to the snapshot time. Review changes to authority since that time before reconnecting agents. The native integration test `online_backup_restores_nodes_grants_and_the_search_index` exercises this procedure. [SQLite online backup](https://www.sqlite.org/backup.html)

## Cloudflare Worker

Terraform manages the dev and prod Workers, their custom domains, and their deployed versions. Each Worker declares its own SQLite-backed `Project` Durable Object and binds it as `PROJECTS`. The same project ID in dev and prod selects a different object in each Worker's namespace. The custom domains are the public endpoints. Both workers.dev and version preview URLs are disabled.

Install Terraform 1.12 or newer, the Wasm target, and the pinned Rust Worker build tool.

```sh
rustup target add wasm32-unknown-unknown
cargo install worker-build --version 0.9.0 --locked
cp -n .env.example .env
chmod 600 .env
```

Fill in the repository-root `.env` using shell assignment syntax. Set `CLOUDFLARE_ACCOUNT_ID` and a `CLOUDFLARE_API_TOKEN` with Account > Workers Scripts > Edit scoped to that account and Zone > Workers Routes > Edit scoped to both zones. [Cloudflare Workers token permissions](https://developers.cloudflare.com/workers/authorization/workers/) Use an active Cloudflare zone in that account for each site. Set `DEV_ZONE_ID` and `PROD_ZONE_ID` to those zone IDs, `DEV_HOSTNAME` and `PROD_HOSTNAME` to the DNS names, and choose distinct Worker names. Cloudflare manages the domain's DNS and TLS certificate. Check for existing DNS records or a Custom Domain already attached to each hostname. An existing CNAME prevents Cloudflare from attaching the Custom Domain. [Cloudflare Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)

Set each site's `OPERATOR_PUBLIC_KEY` to its 64-character lowercase hex Nostr public key. Use `tixology --profile NAME pubkey` to print the key from an [OS keystore profile](../crates/cli/README.md). The Worker origin is `https://` followed by the hostname, with no trailing slash. If the site accepts JWTs, set its `JWT_CONFIG` to a quoted JSON object with public verification settings. Keep the Cloudflare API token in `.env` and keep client signing keys in the client environment. [JWT configuration](jwt.md)

Run these commands from the repository root. The wrapper builds `index.js` and `index_bg.wasm`, and Terraform uploads both modules to the Workers Versions API. Each applied version receives 100% of that Worker's traffic. Keep the Terraform compatibility date in sync with the local Worker configuration when upgrading it. [Cloudflare Worker Versions API](https://developers.cloudflare.com/api/resources/workers/subresources/beta/subresources/workers/subresources/versions/methods/create/)

```sh
./deploy/cloudflare/deploy.sh dev plan
./deploy/cloudflare/deploy.sh dev apply
./deploy/cloudflare/deploy.sh prod plan
./deploy/cloudflare/deploy.sh prod apply
```

Set `STATE_DIR` in `.env` to an absolute directory outside the repository, such as `$HOME/.local/state/tixology/cloudflare`. Dev and prod use separate Terraform state files under `$STATE_DIR/<site>/terraform.tfstate`. Terraform locks each site's local state during plans and applies. Keep the same `STATE_DIR` across clones or worktrees used to deploy from this machine, and keep a secure backup. The Worker owns its namespace. Terraform protects the Worker against deletion or replacement, including changes to its account or name.

After Cloudflare has issued the certificate, use the output origin for `TIXOLOGY_ORIGIN` and bootstrap the selected project with the matching operator key using the same signed client as for local SQLite.

For offline verification, run the wrapper's tests and the Terraform mock plans. Terraform initialization downloads the pinned provider from its registry.

```sh
python3 deploy/cloudflare/tests/test_deploy.py
terraform -chdir=deploy/cloudflare init -backend=false
terraform -chdir=deploy/cloudflare fmt -check -recursive
terraform -chdir=deploy/cloudflare validate
terraform -chdir=deploy/cloudflare test
```

Cloudflare's point-in-time recovery API operates on one deployed object. Select the object by the project ID used with `PROJECTS.idFromName(project)`. From trusted maintenance code on that object, obtain the desired bookmark with `ctx.storage.getBookmarkForTime(date)`, call `ctx.storage.onNextSessionRestoreBookmark(bookmark)`, save the returned undo bookmark externally, then call `ctx.abort()` to start a fresh session. Verify known records and review intervening revocations before resuming clients. Cloudflare supplies this API on deployed SQLite objects. Local workerd cannot exercise it. [Cloudflare recovery API](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#pitr-point-in-time-recovery-api)
