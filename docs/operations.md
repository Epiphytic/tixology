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

Use `tixology setup` from a Tixology checkout to configure and deploy the dev site. Use `tixology setup prod` for production. You can also choose a site name such as `tixology setup staging`. Each site has its own Worker, custom domain, Terraform state, and SQLite-backed Durable Object namespace. Both workers.dev and version preview URLs are disabled.

Install Terraform 1.12 or newer, the Wasm target, and the pinned Rust Worker build tool. Build the CLI and put it on your `PATH`.

```sh
rustup target add wasm32-unknown-unknown
cargo install worker-build --version 0.9.0 --locked
cargo install --path crates/cli --locked
```

From the checkout, create the private `.env` from `.env.example` if needed. Set the Cloudflare account ID, site zone IDs, hostnames, Worker names and a dedicated `R2_STATE_BUCKET`. Use the credential onboarding commands to issue the local Terraform credential and the bucket-scoped state credentials. The issuer credential is entered separately. [Credential onboarding](../deploy/cloudflare/credentials.md)

```sh
python3 deploy/cloudflare/credentials.py terraform
python3 deploy/cloudflare/credentials.py r2
tix init deploy dev
tix init deploy prod
```

Existing installations using a local state file must migrate each site's state before running setup. Terraform stores dev and prod under separate keys in the private R2 bucket. Cloudflare manages DNS and TLS for each Worker's custom domain. [State configuration and migration](../deploy/cloudflare/state.md) · [Cloudflare Custom Domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)

Setup prompts for missing values and reads the token with terminal echo disabled. It also accepts an exported `CLOUDFLARE_API_TOKEN` and optional `--account-id`, `--zone-id`, and `--worker-name` flags. The account and token settings are shared across the checkout's sites. Setup writes them to an ignored, private `.env` file and preserves existing nonempty settings. Each site needs a distinct hostname and Worker name. To use JWTs, add the site's `JWT_CONFIG` with its public verification settings as a single-line JSON object. [JWT configuration](jwt.md)

Setup generates separate `SITE-cold` and `SITE-epoch` signing profiles in the OS credential store. On macOS you can create a dedicated password-protected keychain in Keychain Access and give setup its path with `--cold-keychain FILE` on the first run. Choose your desired lock settings and unlock that keychain for cold-root operations. Without that option the cold profile uses the default OS credential store. Only the cold public key goes into Terraform. [CLI signing profiles](../crates/cli/README.md)

Setup builds the Worker and presents a Terraform plan. Type `yes` to apply that saved plan. Once the HTTPS endpoint reports the configured cold root, setup authorizes the first working epoch. If deployment is interrupted or the certificate is still provisioning, rerun setup for the same site. Setup reuses the saved settings and signing keys. After an epoch has been issued, any later issuance requires an explicit authority command.

Select the site when sending signed requests. Ordinary commands use the site's working epoch and cold administration uses its cold profile. To rotate the site's working key, supply a new epoch ID and an OS profile name. The CLI saves the new working profile for the site after it is authorized. Revoke the old key separately when clients have switched.

```sh
tixology --site dev authority status
tixology --site dev --project demo ready
tixology --site dev authority epoch epoch-2 --working-profile dev-epoch-2
tixology --site dev authority grant grant.json
tixology --site dev authority revoke OLD_EPOCH_PUBLIC_KEY --cold
```

For direct Terraform maintenance, the wrapper also accepts `./deploy/cloudflare/deploy.sh SITE plan` and `./deploy/cloudflare/deploy.sh SITE apply`. It reads literal assignments and comments from `.env`. Set `STATE_DIR` to an absolute directory outside the repository or use the default `$HOME/.local/state/tixology/cloudflare`. This directory holds local Terraform working data. Keep all checkouts pointed at the same R2 account, bucket and site key. Terraform protects each Worker against deletion or replacement, including changes to its account or name.

If a site already has Terraform state from an operator-key deployment, setup requires an explicit first deployment with the new cold-root configuration. Review that plan, apply it with `./deploy/cloudflare/deploy.sh SITE deploy`, and rerun setup to authorize the initial epoch.

### Automatic dev releases and manual production

Bootstrap each Worker, custom domain, SQLite namespace and epoch locally with `tix init deploy dev` or `tix init deploy prod`. Once dev exists, configure the repository's GitHub **dev** environment to allow deployments only from the `main` branch. From the same checkout, run the following command to issue the dev credential and configure the environment. Replace `OWNER/REPO` with the checkout's GitHub repository.

```sh
python3 deploy/cloudflare/credentials.py github-dev --repo OWNER/REPO
```

The release job uses these environment settings.

| GitHub setting | Value |
| --- | --- |
| Variable `CLOUDFLARE_ACCOUNT_ID` | The account containing the dev Worker |
| Variable `DEV_WORKER_NAME` | The existing dev Worker name from the private deployment configuration |
| Variable `DEV_HOSTNAME` | The dev hostname without scheme or path |
| Secret `CLOUDFLARE_API_TOKEN` | A Cloudflare token with **Individual Workers Editor** on the dev Worker only |

Select the individual dev Worker when issuing the token. The CI job only creates Worker versions and deploys them. Domain administration and Tixology signing keys stay with the local operator. [Cloudflare Worker roles and scopes](https://developers.cloudflare.com/workers/authorization/workers/)

After the release workflow publishes the CLI binaries, its dev job deploys the Worker bundle built from that release commit. It checks GitHub's latest published tag and its resolved commit under a shared deployment lock. A superseded release skips deployment. CI inherits runtime bindings from the version currently serving traffic, including the cold public key and SQLite binding. It records the release tag and commit on the new version, then verifies that version receives 100% of traffic and checks the cold root over HTTPS. An existing split-traffic rollout needs operator attention before CI can proceed.

If a dev deployment fails, correct the environment settings or connectivity and rerun the failed jobs on the original release run. An already deployed release repeats the HTTPS check. For infrastructure changes, run the local Terraform wrapper from the release you want to serve and avoid concurrent manual and CI writes to dev. For production, select the desired release locally and run `./deploy/cloudflare/deploy.sh prod deploy` with the private production configuration. Review and confirm the saved plan, then check `tix --site prod authority status`.

### Replace a lost or compromised cold root

Generate a fresh cold profile and save its public key. For example, the default OS credential store can hold a replacement called `dev-recovery-cold`.

```sh
tixology --profile dev-recovery-cold key generate
```

In `.env` set `DEV_COLD_PROFILE=dev-recovery-cold` and `DEV_COLD_ROOT` to the new public key. Clear `DEV_COLD_KEYCHAIN` if the replacement uses the default credential store. Preserve the existing epoch settings so the CLI can recognize the previous working key. Review and apply the new deployment configuration, then use the new cold profile to authorize a fresh working key.

```sh
./deploy/cloudflare/deploy.sh dev deploy
tixology --site dev authority status
tixology --site dev authority epoch recovery-1 --working-profile dev-recovery-epoch
```

Repeat the commands with the selected site's name and variable prefix when recovering another site. The server retires the previous cold generation, including its epochs and deployment grants. Issue the grants needed by returning clients under the new epoch.

For offline verification, run the wrapper's tests and the Terraform mock plans. Terraform initialization downloads the pinned provider from its registry.

```sh
python3 deploy/cloudflare/tests/test_deploy.py
terraform -chdir=deploy/cloudflare init -backend=false
terraform -chdir=deploy/cloudflare fmt -check -recursive
terraform -chdir=deploy/cloudflare validate
terraform -chdir=deploy/cloudflare test
```

Cloudflare's point-in-time recovery API operates on one deployed object. Select the object by the project ID used with `PROJECTS.idFromName(project)`. From trusted maintenance code on that object, obtain the desired bookmark with `ctx.storage.getBookmarkForTime(date)`, call `ctx.storage.onNextSessionRestoreBookmark(bookmark)`, save the returned undo bookmark externally, then call `ctx.abort()` to start a fresh session. Verify known records and review intervening revocations before resuming clients. Cloudflare supplies this API on deployed SQLite objects. Local workerd cannot exercise it. [Cloudflare recovery API](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#pitr-point-in-time-recovery-api)
