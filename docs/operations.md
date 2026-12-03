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

Install the Wasm target and the Worker build tool, then validate the upload bundle locally.

```sh
rustup target add wasm32-unknown-unknown
cargo install worker-build --version 0.9.0 --locked
cd crates/worker
npx --yes wrangler@4.170.0 deploy --dry-run --outdir build/release
```

For your account, configure a Worker name and an HTTPS route or custom domain in `wrangler.toml`. The checked-in configuration has public preview URLs disabled. Keep the `PROJECTS` SQLite Durable Object binding and its class migration. Set `TIXOLOGY_ORIGIN` to the public HTTPS origin without a trailing slash and `TIXOLOGY_OPERATOR` to the trusted public key. Optionally configure `TIXOLOGY_JWT_CONFIG` as described in the [JWT guide](jwt.md). Run `npx --yes wrangler@4.170.0 deploy` from the Worker directory to deploy to your account. Bootstrap through the same signed client using the deployed origin. [Workers routes](https://developers.cloudflare.com/workers/configuration/routing/) · [SQLite Durable Objects](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)

Cloudflare's point-in-time recovery API operates on one deployed object. Select the object by the project ID used with `PROJECTS.idFromName(project)`. From trusted maintenance code on that object, obtain the desired bookmark with `ctx.storage.getBookmarkForTime(date)`, call `ctx.storage.onNextSessionRestoreBookmark(bookmark)`, save the returned undo bookmark externally, then call `ctx.abort()` to start a fresh session. Verify known records and review intervening revocations before resuming clients. Cloudflare supplies this API on deployed SQLite objects. Local workerd cannot exercise it. [Cloudflare recovery API](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#pitr-point-in-time-recovery-api)
