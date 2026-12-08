#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'tix setup: %s\n' "$*" >&2
    exit 1
}

codex_hook_status() {
    python3 - "$1" "$2" <<'PYTHON'
from collections import Counter
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time


def list_hooks(cwd):
    with subprocess.Popen(
        ["codex", "app-server", "--listen", "stdio://"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as server:
        deadline = time.monotonic() + 5
        pending = b""

        def request(method, params, request_id=None):
            nonlocal pending
            message = {"method": method, "params": params}
            if request_id is not None:
                message["id"] = request_id
            server.stdin.write(json.dumps(message).encode() + b"\n")
            server.stdin.flush()
            if request_id is None:
                return None
            while True:
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    response = json.loads(line)
                    if response.get("id") == request_id:
                        return response["result"]
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([server.stdout], [], [], remaining)[0]:
                    raise TimeoutError
                chunk = os.read(server.stdout.fileno(), 65536)
                if not chunk or len(pending) + len(chunk) > 4 * 1024 * 1024:
                    raise ValueError("Incomplete Codex response")
                pending += chunk

        try:
            request("initialize", {"clientInfo": {"name": "tix-setup", "version": "1"}}, 0)
            request("initialized", {})
            return request("hooks/list", {"cwds": [cwd]}, 1)["data"]
        finally:
            server.kill()


strict, installed = sys.argv[1:]
try:
    cwd = os.getcwd()
    entries = list_hooks(cwd)
    if len(entries) != 1 or Path(entries[0]["cwd"]).resolve() != Path(cwd):
        raise ValueError("Unexpected Codex working directory")
    entry = entries[0]
    hooks = [
        hook for hook in entry["hooks"]
        if hook["source"] == "plugin" and hook.get("pluginId") == "agent-turn@tixology"
        and hook["enabled"]
    ]
    if strict == "yes":
        if entry["errors"] or not hooks:
            raise ValueError("Expected enabled Codex hooks")
        sources = {Path(hook["sourcePath"]).resolve() for hook in hooks}
        if len(sources) != 1:
            raise ValueError("Unexpected plugin hook sources")
        manifest = sources.pop()
        if installed and manifest != (Path(installed) / "hooks" / "hooks.json").resolve():
            raise ValueError("Unexpected installed plugin path")
        definitions = json.loads(manifest.read_text())["hooks"]
        expected = Counter({
            event.lower(): sum(len(group["hooks"]) for group in groups)
            for event, groups in definitions.items()
        })
        if Counter(hook["eventName"].lower() for hook in hooks) != expected:
            raise ValueError("Incomplete enabled plugin hooks")
    waiting = []
    for hook in hooks:
        status = hook["trustStatus"]
        if status in ("untrusted", "modified"):
            event = hook["eventName"]
            if not event.isascii() or not event.isalpha():
                raise ValueError("Invalid hook event")
            waiting.append(f"{event} ({status})")
        elif strict == "yes" and status != "trusted":
            raise ValueError("Unexpected plugin hook trust status")
except (OSError, ValueError, KeyError, TypeError, AttributeError):
    sys.exit(1)

if waiting:
    print("tix setup: Codex requires review of agent-turn@tixology hooks:", file=sys.stderr)
    for hook in waiting:
        print(f"  {hook}", file=sys.stderr)
    print(
        "Start a fresh Codex session and open /hooks. "
        "Review each listed hook and trust it there if you approve.",
        file=sys.stderr,
    )
    sys.exit(2)
PYTHON
}

codex_readiness() {
    local strict=$1 installed=$2 review=$3 status=0
    if command -v codex >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
        codex_hook_status "$strict" "$installed" || status=$?
    else
        status=1
    fi
    if [[ "$status" == 2 && "$review" == yes ]]; then
        if [[ -t 0 && -t 1 ]]; then
            printf 'Opening Codex. Open /hooks to review agent-turn@tixology. Exit Codex to check the result.\n'
            if codex; then
                status=0
                codex_hook_status "$strict" "$installed" || status=$?
            else
                status=1
            fi
        else
            printf 'tix setup: interactive Codex review requires a terminal.\n' >&2
        fi
    fi
    if [[ "$strict" == yes && "$status" != 0 ]]; then
        printf 'tix setup: agent-turn@tixology is not ready. Use /hooks in Codex, then run "bash setup.sh --check-codex-hooks" in this directory.\n' >&2
        return 1
    fi
}

install_codex_plugin() {
    local checkout=$1 result installed
    command -v codex >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 ||
        fail "The CLI is installed. Install Codex and Python 3 to install the agent-turn plugin."
    result=$(codex plugin marketplace add "$checkout" --json) ||
        fail "The CLI is installed, but the Codex marketplace registration failed."
    python3 -c '
import json, sys
from pathlib import Path
value = json.load(sys.stdin)
root = Path(value["installedRoot"]).resolve(strict=True)
sys.exit(0 if value["marketplaceName"] == "tixology" and root == Path(sys.argv[1]) else 1)
' "$checkout" <<< "$result" ||
        fail "The CLI is installed, but Codex did not select the requested Tixology marketplace."
    result=$(codex plugin add agent-turn@tixology --json) ||
        fail "The CLI is installed, but the Codex plugin install failed."
    installed=$(python3 -c '
import json, sys
from pathlib import Path
value = json.load(sys.stdin)
if value["pluginId"] != "agent-turn@tixology":
    sys.exit(1)
print(Path(value["installedPath"]).resolve(strict=True))
' <<< "$result") || fail "The CLI is installed, but Codex did not return the Tixology plugin location."
    diff -qr -x __pycache__ "$checkout/integrations/agent-turn" "$installed" >/dev/null ||
        fail "The CLI is installed, but the installed Codex plugin differs from the checkout. Refresh the plugin in Codex and rerun setup."
    printf '%s\n' "$installed"
}

main() {
    local repo=Epiphytic/tixology
    local host=github.com
    local source_ref=refs/heads/main
    local install_dir="${TIX_INSTALL_DIR:-${HOME:?Set HOME or TIX_INSTALL_DIR}/.local/bin}"
    local os arch platform asset tag object_type object_sha tag_depth=0
    local codex_checkout= review_codex=no installed_plugin=

    case "${1:-}" in
        --check-codex-hooks|--review-codex-hooks)
            [[ "$#" == 1 ]] || fail "Specify one Codex hook operation."
            [[ "$1" != --review-codex-hooks ]] || review_codex=yes
            codex_readiness yes "" "$review_codex"
            return
            ;;
        --codex-plugin)
            [[ "$#" == 2 || ( "$#" == 3 && "$3" == --review-codex-hooks ) ]] ||
                fail "Usage: bash setup.sh --codex-plugin TIXOLOGY_CHECKOUT [--review-codex-hooks]"
            [[ "$#" != 3 ]] || review_codex=yes
            codex_checkout=$(cd -- "$2" && pwd -P) || fail "Cannot open the Codex marketplace checkout."
            [[ -f "$codex_checkout/.agents/plugins/marketplace.json" &&
                -f "$codex_checkout/integrations/agent-turn/hooks/hooks.json" ]] ||
                fail "Cannot find the Tixology Codex marketplace and plugin in $codex_checkout."
            ;;
        '') ;;
        *) fail "Usage: bash setup.sh [--codex-plugin TIXOLOGY_CHECKOUT [--review-codex-hooks]]" ;;
    esac

    case "$install_dir" in
        /*) ;;
        *) install_dir="$PWD/$install_dir" ;;
    esac

    os=$(uname -s)
    arch=$(uname -m)
    case "$os" in
        Darwin) platform=apple-darwin ;;
        Linux) platform=unknown-linux-gnu ;;
        *) fail "Unsupported operating system $os. Use macOS or Linux." ;;
    esac
    case "$arch" in
        arm64|aarch64) arch=aarch64 ;;
        x86_64) ;;
        *) fail "Unsupported architecture $arch. Use an arm64 or x86_64 machine." ;;
    esac
    asset="tix-$arch-$platform"

    command -v gh >/dev/null 2>&1 ||
        fail "Install the current GitHub CLI from https://cli.github.com and run 'gh auth login --hostname $host'."
    tag=$(gh api --hostname "$host" "repos/$repo/releases/latest" --jq .tag_name) ||
        fail "Cannot read the latest release. Check that a release exists and your GitHub CLI credentials can read $repo."
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
        fail "Expected a release tag in vMAJOR.MINOR.PATCH format. Received '$tag'."

    # Read the tag ref itself, then peel annotated tag objects down to a commit.
    local object
    object=$(gh api --hostname "$host" "repos/$repo/git/ref/tags/$tag" --jq '.object | [.type, .sha] | @tsv') ||
        fail "Cannot read the Git tag $tag. Check your GitHub CLI repository access."
    while :; do
        IFS=$'\t' read -r object_type object_sha <<< "$object"
        [[ "$object_sha" =~ ^[0-9a-f]{40}$ ]] ||
            fail "GitHub returned an invalid object SHA for release tag $tag."
        case "$object_type" in
            commit) break ;;
            tag)
                ((tag_depth < 16)) || fail "Release tag $tag has too many nested tag objects."
                tag_depth=$((tag_depth + 1))
                object=$(gh api --hostname "$host" "repos/$repo/git/tags/$object_sha" --jq '.object | [.type, .sha] | @tsv') ||
                    fail "Cannot resolve annotated release tag $tag."
                ;;
            *) fail "Release tag $tag does not identify a commit." ;;
        esac
    done

    mkdir -p "$install_dir" || fail "Cannot create $install_dir. Choose a writable TIX_INSTALL_DIR."
    [[ ! -d "$install_dir/tix" && ! -d "$install_dir/tixology" ]] ||
        fail "An installation path in $install_dir is a directory. Choose another TIX_INSTALL_DIR."
    # Staging under the destination keeps the final replacement on one filesystem.
    stage=$(mktemp -d "$install_dir/.tix-install.XXXXXXXX") ||
        fail "Cannot create a staging directory in $install_dir. Choose a writable TIX_INSTALL_DIR."
    trap 'rm -rf "$stage"' EXIT
    trap 'exit 1' HUP INT TERM

    gh release download "$tag" --repo "$host/$repo" --pattern "$asset" --output "$stage/$asset" ||
        fail "Cannot download $asset from $tag. Check that the release includes the asset and your credentials can read it."
    # Require the runner environment from a verified signing certificate.
    local self_hosted
    self_hosted=$(gh attestation verify "$stage/$asset" \
        --hostname "$host" \
        --repo "$repo" \
        --cert-identity "https://$host/$repo/.github/workflows/release.yml@$source_ref" \
        --cert-oidc-issuer https://token.actions.githubusercontent.com \
        --source-ref "$source_ref" \
        --source-digest "$object_sha" \
        --format json \
        --jq 'any(.[]; .verificationResult.signature.certificate.runnerEnvironment == "self-hosted")') ||
        fail "Attestation verification failed for $asset at $tag ($object_sha). Check your GitHub access and upgrade gh if it does not recognize a verification flag."
    [[ "$self_hosted" == true ]] ||
        fail "No verified attestation for $asset at $tag ($object_sha) came from a self-hosted runner."

    chmod 0755 "$stage/$asset" || fail "Cannot make the verified binary executable."
    ln -s tix "$stage/tixology" || fail "Cannot prepare the tixology alias."
    mv -f "$stage/tixology" "$install_dir/tixology" || fail "Cannot install the tixology alias in $install_dir."
    mv -f "$stage/$asset" "$install_dir/tix" || fail "Cannot replace tix in $install_dir."
    printf 'Installed tix %s in %s.\n' "$tag" "$install_dir"
    local catalog_help
    if catalog_help=$(cd / && "$install_dir/tix" workflow catalog upgrade --help </dev/null 2>/dev/null) &&
        [[ "$catalog_help" == *'Usage: tix workflow catalog upgrade'* && "$catalog_help" == *'--preview'* ]]; then
        if ! (cd / && "$install_dir/tix" workflow catalog upgrade </dev/null >/dev/null); then
            printf 'tix setup: warning: the CLI is installed, but the workflow catalog update failed. Run "tix workflow catalog upgrade" to retry.\n' >&2
        fi
    fi
    if [[ -n "$codex_checkout" ]]; then
        installed_plugin=$(install_codex_plugin "$codex_checkout") || exit 1
        codex_readiness yes "$installed_plugin" "$review_codex"
    else
        codex_readiness no "" no
    fi
    case ":${PATH:-}:" in
        *":$install_dir:"*) ;;
        *) printf 'Add %s to your PATH to run tix and tixology by name.\n' "$install_dir" ;;
    esac
}

main "$@"
