# Generate deployment credentials

## Sign in and discover the deployment settings

Install Node.js 22.12 or later with npm. The commands below use `npx` to download the same Wrangler version used in Tixology’s Worker tests. Use a shell with exported Cloudflare API tokens unset. Run the login commands outside the checkout so Wrangler uses your personal session even if the repository already has a Terraform token in its `.env`. Wrangler opens a browser for authorization. Select the account that owns the Worker sites and grant access to read its accounts and zones. Use `whoami` to confirm the expected account is listed. [Install Node.js](https://nodejs.org/en/download) · [Cloudflare’s Wrangler installation guide](https://developers.cloudflare.com/workers/wrangler/install-and-update/) · [Wrangler login and whoami](https://developers.cloudflare.com/workers/wrangler/commands/general/)

```sh
npx --yes wrangler@4.170.0 --version
npx --yes wrangler@4.170.0 login
npx --yes wrangler@4.170.0 whoami
```

From the repository root, run the discovery command. It reads the Wrangler login, offers the accessible accounts when a choice is needed, and asks for any missing site hostnames. For each hostname it looks up the most specific matching active Cloudflare zone in the chosen account. It also offers a default R2 state bucket name on first setup. It records the settings in the private, ignored `.env`; bucket creation happens later in the `r2` step. Discovery can run before you have a token issuer.

```sh
python3 deploy/cloudflare/credentials.py discover
```

For a noninteractive run, pass missing hostnames as `--dev-hostname` and `--prod-hostname`. Use `--account-id` to select among multiple accessible accounts and `--state-bucket` to choose a bucket name. Existing values are checked before the file is updated.

## Issue the scoped credentials

The one-time issuer is an operator credential with **Account API Tokens Write** on that account, whose principal can select the permission groups described below. If you have API Token Provisioning or Super Administrator access, select the discovered account in the Cloudflare dashboard and open **Manage account → Account API tokens → Create Token**. Otherwise ask your account administrator to supply the issuer through your credential manager. Each command prompts without echo, or reads the issuer from `CLOUDFLARE_TOKEN_ISSUER` set by your credential manager. The issuer stays local to the script. Cloudflare verifies the authority to mint each child. [Cloudflare account API token setup](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/)

```sh
python3 deploy/cloudflare/credentials.py terraform
python3 deploy/cloudflare/credentials.py r2
tix init deploy dev
python3 deploy/cloudflare/credentials.py github-dev --repo OWNER/REPOSITORY
```

- **terraform** creates an account-owned token with Workers Admin on the selected account so Terraform can create Workers, and Workers Routes Write on only the configured zones. It writes the token to the private checkout’s `CLOUDFLARE_API_TOKEN`. All configured sites use it for manual provisioning. [Workers authorization](https://developers.cloudflare.com/workers/authorization/workers/)
- **r2** needs **Workers R2 Storage Write** to create and inspect the bucket. Give this access to the issuer, or supply a separate `CLOUDFLARE_R2_BOOTSTRAP_TOKEN` for the bucket operations. It checks that r2.dev is disabled and there are no custom domains, then mints an object read/write credential scoped to that single bucket. Using curl with AWS SigV4 support it writes a random probe object, reads and compares its bytes, and deletes it. The script stores the token ID and SHA-256 of the token value as `R2_ACCESS_KEY_ID` and `R2_SECRET_ACCESS_KEY` in the local file. The bucket persists if a later step fails. [Cloudflare R2 credential format](https://developers.cloudflare.com/r2/api/tokens/)
- **github-dev** needs the local provisioning token to identify the existing dev Worker and verify its configured custom domain already serves that Worker, plus an authenticated GitHub CLI with environment variable and secret management access. The checkout must resolve to the requested repository. Configure its `dev` environment with a custom deployment branch policy containing exactly the `main` branch. The script sets the three dev environment variables, then pipes the new token directly to the environment’s `CLOUDFLARE_API_TOKEN` secret. Its only grant is Individual Workers Editor on the immutable tag of the configured dev Worker. Before delivery, the script checks the token identity and reads its stored policy from Cloudflare to verify the exact resource scope. The GitHub credential can deploy Worker versions. DNS, Terraform state, production and credential issuance stay local. [Worker token scope](https://developers.cloudflare.com/workers/authorization/workers/)

Run `tix init deploy prod` locally for production. For an interrupted onboarding run, rerun the same command. Each command preserves an existing destination credential. If delivery fails, it tries to revoke the newly issued token and reports its ID if revocation fails. If the client lost contact during token creation or exited abruptly, check the account’s API Tokens listing for an unused token named `Tixology local Terraform`, `Tixology state BUCKET`, or `OWNER/REPOSITORY dev release` before retrying. To rotate, schedule a deployment pause, revoke the old child in Cloudflare, clear its matching destination secret(s), and rerun the command with the issuer.
