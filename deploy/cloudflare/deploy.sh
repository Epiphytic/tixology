#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ( $1 != dev && $1 != prod ) || ( $2 != plan && $2 != apply ) ]]; then
    printf 'Usage: %s dev|prod plan|apply\n' "$0" >&2
    exit 2
fi

site="$1"
operation="$2"
directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(cd -- "$directory/../.." && pwd -P)"

if [[ ! -f "$root/.env" ]]; then
    printf 'Copy .env.example to .env at the repository root and fill in the deployment settings.\n' >&2
    exit 2
fi
# The local configuration is a trusted shell assignment file.
source "$root/.env"

if [[ "$site" == dev ]]; then
    prefix=DEV
else
    prefix=PROD
fi
hostname="${prefix}_HOSTNAME"
zone_id="${prefix}_ZONE_ID"
worker_name="${prefix}_WORKER_NAME"
operator_public_key="${prefix}_OPERATOR_PUBLIC_KEY"
jwt_config="${prefix}_JWT_CONFIG"

for name in CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID "$hostname" "$zone_id" "$worker_name" "$operator_public_key"; do
    if [[ -z "${!name:-}" ]]; then
        printf 'Set %s in .env.\n' "$name" >&2
        exit 2
    fi
done

if [[ "${DEV_WORKER_NAME:-}" == "${PROD_WORKER_NAME:-}" ]]; then
    printf 'Dev and prod require distinct Worker names.\n' >&2
    exit 2
fi
if [[ "${DEV_HOSTNAME:-}" == "${PROD_HOSTNAME:-}" ]]; then
    printf 'Dev and prod require distinct hostnames.\n' >&2
    exit 2
fi

if [[ "${STATE_DIR:-}" != /* ]]; then
    printf 'Set STATE_DIR in .env to an absolute path outside the checkout.\n' >&2
    exit 2
fi
umask 077
mkdir -p -- "$STATE_DIR"
state_root="$(cd -- "$STATE_DIR" && pwd -P)"
if [[ "$state_root" == / || "$state_root" == "$root" || "$state_root" == "$root/"* ]]; then
    printf 'Set STATE_DIR in .env to a dedicated directory outside the checkout.\n' >&2
    exit 2
fi
state="$state_root/$site"
if [[ -L "$state" || -L "$state/data" || -L "$state/terraform.tfstate" ]]; then
    printf 'Use regular files and directories for the selected site in STATE_DIR.\n' >&2
    exit 2
fi
mkdir -p -- "$state/data"
chmod 700 "$state" "$state/data"

export CLOUDFLARE_API_TOKEN
export TF_VAR_account_id="$CLOUDFLARE_ACCOUNT_ID"
export TF_VAR_hostname="${!hostname}"
export TF_VAR_zone_id="${!zone_id}"
export TF_VAR_worker_name="${!worker_name}"
export TF_VAR_operator_public_key="${!operator_public_key}"
export TF_VAR_jwt_config="${!jwt_config:-}"
unset TF_CLI_ARGS TF_CLI_ARGS_init TF_CLI_ARGS_plan TF_CLI_ARGS_apply
export TF_WORKSPACE=default
export TF_DATA_DIR="$state/data"
worker_dir="$root/crates/worker"
mkdir -p "$worker_dir/build"
bundle="$(mktemp -d "$worker_dir/build/deploy.XXXXXXXX")"
trap 'rm -rf -- "$bundle"' EXIT
export TF_VAR_bundle_directory="$bundle"

(cd "$worker_dir" && worker-build --release --out-dir "${bundle#"$worker_dir/"}" --locked)
cd "$directory"
terraform init -input=false -reconfigure "-backend-config=path=$state/terraform.tfstate"
terraform "$operation" -lock-timeout=30s
