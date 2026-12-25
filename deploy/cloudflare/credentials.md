# Generate deployment credentials

> Note (RCP-11): The Python `deploy/cloudflare/credentials.py` and
> `deploy/cloudflare/discovery.py` scripts are retired. Their Rust replacements
> live in `crates/plugin-cloud-cloudflare/src/{credentials,discovery}.rs`.
> Resolve Cloudflare plugin settings with `tix plugin resolve --target cloudflare`.

## Sign in with the Cloudflare CLI

Install Node.js 22.23+ on the 22.x line, 24.22+ on 24.x, or 26.12+ on 26.x and Cloudflare’s `cf` CLI. These commands use the version tested with this checkout. Run login and identity checks from outside the checkout so its private `.env` does not select an existing Terraform token.

```sh
npm install --global cf@1.0.0-rc.7
cf auth login
cf auth whoami
cf auth scopes --filter account_api_tokens
```

The provisioning identity needs access to the account and zones, permission to create account-owned API tokens and grant the requested Worker, route and R2 permissions, and permission to manage the state bucket. Cloudflare checks both the identity’s account policy and its login scopes. Inspect the current session with `cf auth scopes --all`. If you change the account permissions, sign in again using `cf auth login --force`. [Cloudflare CLI authentication](https://developers.cloudflare.com/cf/get-started/) · [Account-owned tokens](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/)

The script runs `cf` in a temporary directory. It uses the default login, a named profile selected with `CLOUDFLARE_AUTH_PROFILE`, or an operator credential supplied through the standard `CLOUDFLARE_API_TOKEN` environment variable. An exported token takes precedence over profiles. Keep an operator token out of the checkout’s `.env`. The script writes only the narrower credentials it issues.

## Discover the deployment settings

From the repository root, run the discovery command. It offers the accessible accounts and active zones when you need to choose, then resolves each hostname to the most specific matching active zone in the selected account. It also offers a default name for the private R2 state bucket. Discovery writes nonsecret settings to the ignored `.env` and preserves existing values.

```sh
python3 deploy/cloudflare/credentials.py discover
```

For a noninteractive run, pass missing hostnames as `--dev-hostname` and `--prod-hostname`. Use `--account-id` to select among multiple accessible accounts and `--state-bucket` to choose a bucket name.

## Issue the scoped credentials and deploy locally

```sh
python3 deploy/cloudflare/credentials.py terraform
python3 deploy/cloudflare/credentials.py r2
env -u CLOUDFLARE_API_TOKEN tix init deploy dev
env -u CLOUDFLARE_API_TOKEN tix init deploy prod
```

- **terraform** creates an account-owned token with Workers Scripts Write on the selected account and Workers Routes Write on only the configured zones. The script verifies the child token’s ID and status before saving it to the private checkout’s `CLOUDFLARE_API_TOKEN`. All configured sites use that token for local provisioning. [Workers authorization](https://developers.cloudflare.com/workers/authorization/workers/)
- **r2** uses the signed-in operator to create or inspect the state bucket. It checks that r2.dev is disabled and there are no custom domains, then creates a token with Workers R2 Storage Bucket Item Write scoped to that bucket. Using curl with AWS SigV4 support, it writes a random probe object, compares its bytes on readback and deletes it. It allows a short interval for newly issued credentials to propagate. The script stores the token ID and SHA-256 of its value as the local `R2_ACCESS_KEY_ID` and `R2_SECRET_ACCESS_KEY`. The bucket persists if a later step fails. [Cloudflare R2 credentials](https://developers.cloudflare.com/r2/api/tokens/)

Rerunning the command preserves existing destination credentials. If delivery fails, the script requests revocation. A successful deletion with an empty response triggers a token lookup to confirm its absence. A login that can create tokens may lack permission to delete them or check their status. If cleanup cannot be confirmed, the script prints the nonsecret token ID for an account token administrator to inspect and revoke if needed. If the process exited abruptly during issuance, check the account’s tokens for an unused `Tixology local Terraform` or `Tixology state BUCKET` before retrying. To rotate, pause deployments, revoke the old token in Cloudflare, clear its matching local `.env` entries, and rerun the corresponding provisioning command.
