#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'tix setup: %s\n' "$*" >&2
    exit 1
}

main() {
    local repo=Epiphytic/tixology
    local host=github.com
    local source_ref=refs/heads/main
    local install_dir="${TIX_INSTALL_DIR:-${HOME:?Set HOME or TIX_INSTALL_DIR}/.local/bin}"
    local os arch platform asset tag object_type object_sha tag_depth=0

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
    case ":${PATH:-}:" in
        *":$install_dir:"*) ;;
        *) printf 'Add %s to your PATH to run tix and tixology by name.\n' "$install_dir" ;;
    esac
}

main "$@"
