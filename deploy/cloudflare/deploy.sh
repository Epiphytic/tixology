#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ $# != 2 || ! $1 =~ ^[a-z][a-z0-9-]{0,25}$ || $1 == *- || ( $2 != plan && $2 != apply && $2 != deploy && $2 != setup ) ]]; then
    printf 'Usage: %s SITE plan|apply|deploy|setup\n' "$0" >&2
    exit 2
fi

site="$1"
operation="$2"
directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(cd -- "$directory/../.." && pwd -P)"

if [[ ! -f "$root/.env" || -L "$root/.env" ]]; then
    printf 'Run tixology setup from the checkout or create a regular .env file.\n' >&2
    exit 2
fi

# Read literal assignments. Never interpret their contents as shell code.
assignments=()
assignment_pattern='^[A-Z_][A-Z_0-9]*='
while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" =~ ^[[:space:]]*(\#.*)?$ ]]; then
        continue
    fi
    if [[ ! "$line" =~ $assignment_pattern ]]; then
        printf '.env must contain only literal KEY=VALUE assignments and comments.\n' >&2
        exit 2
    fi
    name="${line%%=*}"
    value="${line#*=}"
    case "$value" in
        \'*\'|\"*\") value="${value:1:${#value}-2}" ;;
        \'*|\"*) printf 'Unclosed quoted value for %s in .env.\n' "$name" >&2; exit 2 ;;
    esac
    for entry in "${assignments[@]:-}"; do
        if [[ "${entry%%=*}" == "$name" ]]; then
            printf 'Duplicate setting %s in .env.\n' "$name" >&2
            exit 2
        fi
    done
    assignments+=("$name=$value")
done <"$root/.env"

setting() {
    for entry in "${assignments[@]:-}"; do
        if [[ "${entry%%=*}" == "$1" ]]; then
            printf '%s' "${entry#*=}"
            break
        fi
    done
}

prefix="$(printf '%s' "$site" | tr 'a-z-' 'A-Z_')"
for name in CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID "${prefix}_HOSTNAME" "${prefix}_ZONE_ID" "${prefix}_WORKER_NAME" "${prefix}_COLD_ROOT"; do
    if [[ -z "$(setting "$name")" ]]; then
        printf 'Set %s in .env.\n' "$name" >&2
        exit 2
    fi
done

hostname="$(setting "${prefix}_HOSTNAME")"
worker_name="$(setting "${prefix}_WORKER_NAME")"
for entry in "${assignments[@]}"; do
    name="${entry%%=*}"
    value="${entry#*=}"
    if [[ "$name" == *_WORKER_NAME && "$name" != "${prefix}_WORKER_NAME" && "$value" == "$worker_name" ]]; then
        printf 'Configured sites require distinct Worker names.\n' >&2
        exit 2
    fi
    if [[ "$name" == *_HOSTNAME && "$name" != "${prefix}_HOSTNAME" && "$value" == "$hostname" ]]; then
        printf 'Configured sites require distinct hostnames.\n' >&2
        exit 2
    fi
done

state_dir="$(setting STATE_DIR)"
if [[ "$state_dir" == '$HOME/'* ]]; then
    state_dir="${HOME:?HOME is required for STATE_DIR}/${state_dir#*/}"
fi
if [[ "$state_dir" != /* ]]; then
    printf 'Set STATE_DIR in .env to an absolute path outside the checkout.\n' >&2
    exit 2
fi
umask 077
mkdir -p -- "$state_dir"
state_root="$(cd -- "$state_dir" && pwd -P)"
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

unset CLOUDFLARE_API_TOKEN TF_CLI_ARGS TF_CLI_ARGS_init TF_CLI_ARGS_plan TF_CLI_ARGS_apply TF_CLI_ARGS_output TF_LOG TF_LOG_CORE TF_LOG_PROVIDER TF_LOG_PATH
export TF_WORKSPACE=default
export TF_DATA_DIR="$state/data"
cold_root="$(setting "${prefix}_COLD_ROOT")"
scratch="$(mktemp -d "$state/run.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
verify_state_cold_root() {
    if [[ "$operation" != setup || ! -s "$state/terraform.tfstate" ]]; then
        return
    fi
    local state_cold_root
    if ! state_cold_root="$(TF_DATA_DIR="$scratch/state-read" terraform "-chdir=$scratch" output "-state=$state/terraform.tfstate" -no-color -raw cold_root 2>/dev/null)"; then
        printf 'Setup could not verify the cold root in existing Terraform state. Review the deployment with deploy.sh SITE plan before applying configuration explicitly.\n' >&2
        exit 2
    fi
    if [[ "$state_cold_root" != "$cold_root" ]]; then
        printf 'Setup cannot replace the existing Terraform cold root. Restore the original configuration or deploy the replacement explicitly.\n' >&2
        exit 2
    fi
}
verify_state_cold_root
worker_dir="$root/crates/worker"
mkdir -p "$worker_dir/build"
bundle="$(mktemp -d "$worker_dir/build/deploy.XXXXXXXX")"
trap 'rm -rf -- "$bundle" "$scratch"' EXIT
export TF_VAR_bundle_directory="$bundle"

(cd "$worker_dir" && worker-build --release --out-dir "${bundle#"$worker_dir/"}" --locked)

export CLOUDFLARE_API_TOKEN="$(setting CLOUDFLARE_API_TOKEN)"
export TF_VAR_account_id="$(setting CLOUDFLARE_ACCOUNT_ID)"
export TF_VAR_hostname="$hostname"
export TF_VAR_zone_id="$(setting "${prefix}_ZONE_ID")"
export TF_VAR_worker_name="$worker_name"
export TF_VAR_cold_root="$cold_root"
export TF_VAR_jwt_config="$(setting "${prefix}_JWT_CONFIG")"
export TF_VAR_federated_auth_config="$(setting "${prefix}_FEDERATED_AUTH_CONFIG")"
cd "$directory"
terraform init -input=false -reconfigure "-backend-config=path=$state/terraform.tfstate"
if [[ "$operation" == deploy || "$operation" == setup ]]; then
    plan="$scratch/site.tfplan"
    terraform plan -input=false -lock-timeout=30s "-out=$plan"
    verify_state_cold_root
    printf 'Apply this plan for %s? Type yes to confirm. ' "$site" >&2
    if ! IFS= read -r approval || [[ "$approval" != yes ]]; then
        printf '\nDeployment cancelled.\n' >&2
        exit 1
    fi
    terraform apply -lock-timeout=30s "$plan"
else
    terraform "$operation" -lock-timeout=30s
fi
