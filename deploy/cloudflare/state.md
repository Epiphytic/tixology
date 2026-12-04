# Terraform state in R2

Provision a private standard-jurisdiction R2 bucket before the first Terraform run. The onboarding credential flow configures its name and a bucket-scoped Object Read & Write S3 key pair in the checkout’s ignored `.env` as `R2_STATE_BUCKET`, `R2_ACCESS_KEY_ID` and `R2_SECRET_ACCESS_KEY`. The bucket belongs to `CLOUDFLARE_ACCOUNT_ID`. Keep public access disabled. Keep R2 credentials on the machine running Terraform.

Run the deployment wrapper as usual. Each site uses the S3 backend at `tixology/<site>/terraform.tfstate`. Terraform acquires the adjacent `.tflock` object for writes. Keep both objects outside bucket retention rules that prevent overwrites or deletes. Access to the state bucket grants access to the state of every site sharing it. The GitHub development release job only calls the Workers API.

`STATE_DIR` identifies a private local cache. Saved plans and snapshots used to verify a cold root exist temporarily in a private run directory. Reuse the cache across checkouts. Terraform detects backend configuration changes when initializing an existing cache. Verify the Cloudflare account, bucket, and site spelling on new machines. Include state in your normal private backup process. [Cloudflare R2 backend](https://developers.cloudflare.com/terraform/advanced-topics/remote-backend/) · [R2 conditional writes](https://developers.cloudflare.com/r2/api/s3/conditional-operations/)

## Migrate an existing local deployment

Before the first R2-backed plan, stop other Terraform clients for that site. Keep them stopped until migration finishes. Use the existing checkout or set `STATE_DIR` to its original path. Make a private backup of the local state. Install AWS CLI v2 with `s3api put-object --if-none-match` support, then run the following for each site with legacy local state.

```sh
./deploy/cloudflare/deploy.sh dev migrate-state
./deploy/cloudflare/deploy.sh dev plan
```

Migration conditionally creates the R2 object, downloads it, and compares its exact bytes with local state. It archives the verified local copy as `$STATE_DIR/<site>/terraform.tfstate.pre-r2` with mode 0600. It leaves a marker at the former state path so older checkouts fail safely. An interrupted upload can be retried. A different existing object or a failed verification leaves the local state in place. Inspect any differences before proceeding.
