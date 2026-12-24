#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ $# != 2 || ! $1 =~ ^[a-z][a-z0-9-]{0,25}$ || $1 == *- || ( $2 != plan && $2 != apply && $2 != deploy && $2 != setup && $2 != migrate-state ) ]]; then
    printf 'Usage: %s SITE plan|apply|deploy|setup|migrate-state\n' "$0" >&2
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
for name in CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID R2_STATE_BUCKET R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY "${prefix}_HOSTNAME" "${prefix}_ZONE_ID" "${prefix}_WORKER_NAME" "${prefix}_COLD_ROOT"; do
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
if [[ -L "$state" || -L "$state/r2-data" || -L "$state/terraform.tfstate" ]]; then
    printf 'Use regular files and directories for the selected site in STATE_DIR.\n' >&2
    exit 2
fi
mkdir -p -- "$state/r2-data"
chmod 700 "$state" "$state/r2-data"

unset CLOUDFLARE_API_TOKEN TF_CLI_ARGS TF_CLI_ARGS_init TF_CLI_ARGS_plan TF_CLI_ARGS_apply TF_CLI_ARGS_state TF_LOG TF_LOG_CORE TF_LOG_PROVIDER TF_LOG_PATH
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE
unset AWS_ENDPOINT_URL AWS_ENDPOINT_URL_S3 AWS_CONFIG_FILE AWS_SHARED_CREDENTIALS_FILE
export TF_WORKSPACE=default
export TF_DATA_DIR="$state/r2-data"
cold_root="$(setting "${prefix}_COLD_ROOT")"
scratch="$(mktemp -d "$state/run.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
account="$(setting CLOUDFLARE_ACCOUNT_ID)"
bucket="$(setting R2_STATE_BUCKET)"
if [[ ! "$account" =~ ^[a-f0-9]{32}$ || ! "$bucket" =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ ]]; then
    printf 'Set a valid CLOUDFLARE_ACCOUNT_ID and R2_STATE_BUCKET in .env.\n' >&2
    exit 2
fi
endpoint="https://${account}.r2.cloudflarestorage.com"
key="tixology/$site/terraform.tfstate"
legacy="$state/terraform.tfstate"
printf 'Terraform state migrated to R2 %s/%s/%s\n' "$account" "$bucket" "$key" >"$scratch/migrated"

# S3 credentials go only to Terraform and the explicit state migration.
use_state_credentials() {
    export AWS_ACCESS_KEY_ID="$(setting R2_ACCESS_KEY_ID)"
    export AWS_SECRET_ACCESS_KEY="$(setting R2_SECRET_ACCESS_KEY)"
}

if [[ "$operation" == migrate-state ]]; then
    if [[ ! -s "$legacy" || -L "$legacy.pre-r2" || ( -e "$legacy.pre-r2" && ! "$legacy" -ef "$legacy.pre-r2" )
          || -e "$state/.terraform.tfstate.lock.info" ]]; then
        printf 'Migration requires unlocked local state and a regular .pre-r2 backup path.\n' >&2
        exit 2
    fi
    python3 - "$legacy" "$account" "$worker_name" <<'PYTHON'
import json, sys
with open(sys.argv[1]) as f:
    snapshot = json.load(f)
if snapshot.get("version") != 4 or not snapshot.get("lineage") or not isinstance(snapshot.get("resources"), list):
    sys.exit("Invalid local Terraform state")
found_worker = False
for resource in snapshot["resources"]:
    if resource["type"] == "cloudflare_worker" and resource["name"] == "site":
        for instance in resource["instances"]:
            attrs = instance["attributes"]
            if (attrs.get("account_id"), attrs.get("name")) != tuple(sys.argv[2:]):
                sys.exit("Local state identifies a different Worker or account")
            found_worker = True
if snapshot["resources"] and not found_worker:
    sys.exit("Local Terraform state does not identify this Worker")
PYTHON
    use_state_credentials
    export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
    s3=(aws --region auto --endpoint-url "$endpoint" s3api)
    target=(--bucket "$bucket" --key "$key")
    # Conditional creation will refuse any existing object. An identical remote
    # copy lets the operator resume after an interrupted verification.
    if ! "${s3[@]}" put-object "${target[@]}" --if-none-match '*' --body "$legacy" >/dev/null 2>"$scratch/upload-error"; then
        if ! grep -Eq 'PreconditionFailed|\(412\)' "$scratch/upload-error"; then
            cat "$scratch/upload-error" >&2
            exit 1
        fi
    fi
    "${s3[@]}" get-object "${target[@]}" "$scratch/remote-state" >/dev/null
    if ! cmp -s "$legacy" "$scratch/remote-state"; then
        printf 'Remote state differs. The local state is still at %s.\n' "$legacy" >&2
        exit 2
    fi
    chmod 600 "$legacy"
    if [[ ! "$legacy" -ef "$legacy.pre-r2" ]]; then
        ln "$legacy" "$legacy.pre-r2"
    fi
    # Atomic replacement also prevents old local-backend checkouts from
    # interpreting a missing file as a brand new deployment.
    mv -- "$scratch/migrated" "$legacy"
    printf 'Verified R2 state at %s/%s. Local backup: %s.pre-r2\n' "$bucket" "$key" "$legacy"
    exit 0
fi
if [[ -e "$legacy" ]] && ! cmp -s "$scratch/migrated" "$legacy"; then
    printf 'Legacy state exists. Run deploy.sh %s migrate-state before using the R2 backend.\n' "$site" >&2
    exit 2
fi

verify_state_cold_root() {
    if [[ "$operation" != setup ]]; then
        return
    fi
    local state_cold_root
    terraform state pull >"$scratch/remote-state"
    if [[ ! -s "$scratch/remote-state" ]]; then
        return
    fi
    if ! state_cold_root="$(python3 - "$scratch/remote-state" <<'PYTHON'
import json, sys
with open(sys.argv[1]) as f:
    state = json.load(f)
if state["outputs"] or state.get("resources") != []:
    value = state["outputs"]["cold_root"]["value"]
    if not isinstance(value, str) or not value:
        sys.exit("Missing public cold root")
    print(value)
PYTHON
    )"; then
        printf 'Setup could not verify the cold root in existing Terraform state. Review the deployment with deploy.sh SITE plan.\n' >&2
        exit 2
    fi
    if [[ -n "$state_cold_root" && "$state_cold_root" != "$cold_root" ]]; then
        printf 'Setup cannot replace the existing Terraform cold root. Restore the original configuration or deploy the replacement explicitly.\n' >&2
        exit 2
    fi
}
for tool in wasm-opt brotli python3 "${WASM_BINDGEN:-wasm-bindgen}"; do
    if ! command -v "$tool" >/dev/null; then
        printf 'Missing dashboard build tool %s. See docs/operations.md.\n' "$tool" >&2
        exit 2
    fi
done
if [[ "$("${WASM_BINDGEN:-wasm-bindgen}" --version)" != "wasm-bindgen 0.2.130" ]]; then
    printf 'Install wasm-bindgen-cli 0.2.130 or set WASM_BINDGEN to the matching executable.\n' >&2
    exit 2
fi

worker_dir="$root/crates/worker"
mkdir -p "$worker_dir/build"
bundle="$(mktemp -d "$worker_dir/build/deploy.XXXXXXXX")"
trap 'rm -rf -- "$bundle" "$scratch"' EXIT
export TF_VAR_bundle_directory="$bundle"

(cd "$worker_dir" && worker-build --release --out-dir "${bundle#"$worker_dir/"}" --locked)

mkdir "$scratch/dashboard"
TIX_DASHBOARD_SYNTHETIC_VECTOR=0 bash "$root/qa/dashboard-web/build.sh" "$scratch/dashboard"
python3 "$directory/bundle_dashboard.py" "$scratch/dashboard" "$bundle/onboarding.js"

export CLOUDFLARE_API_TOKEN="$(setting CLOUDFLARE_API_TOKEN)"
export TF_VAR_account_id="$(setting CLOUDFLARE_ACCOUNT_ID)"
export TF_VAR_hostname="$hostname"
export TF_VAR_zone_id="$(setting "${prefix}_ZONE_ID")"
export TF_VAR_worker_name="$worker_name"
export TF_VAR_cold_root="$cold_root"
export TF_VAR_jwt_config="$(setting "${prefix}_JWT_CONFIG")"
export TF_VAR_federated_auth_config="$(setting "${prefix}_FEDERATED_AUTH_CONFIG")"
cd "$directory"
use_state_credentials
terraform init -input=false "-backend-config=bucket=$bucket" "-backend-config=key=$key" \
    "-backend-config=endpoints={s3=\"$endpoint\"}"
verify_state_cold_root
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
