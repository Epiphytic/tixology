#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT
export HOME="$sandbox/home"
export PATH="$sandbox/tools:$PATH"
mkdir -p "$HOME" "$sandbox/tools"
unset TIX_INSTALL_DIR

cat > "$sandbox/tools/uname" <<'UNAME'
#!/usr/bin/env bash
case "$1" in
    -s) printf '%s\n' "$TEST_OS" ;;
    -m) printf '%s\n' "$TEST_ARCH" ;;
    *) exit 1 ;;
esac
UNAME

export TEST_RELEASE_ASSET="$sandbox/old-release"
export TEST_CATALOG_LOG="$sandbox/catalog-invocations"
export TEST_REAL_MV
TEST_REAL_MV=$(command -v mv)
: > "$TEST_CATALOG_LOG"

cat > "$sandbox/old-release" <<'ASSET'
#!/bin/sh
if [ "$#" -eq 0 ]; then
    echo verified
    exit 0
fi
printf '%s\n' "$*" >> "$TEST_CATALOG_LOG"
echo 'unknown command' >&2
exit 2
ASSET
cat > "$sandbox/new-release" <<'ASSET'
#!/bin/sh
if [ "$#" -eq 0 ]; then
    echo verified
    exit 0
fi
input=$(cat)
test ! -t 0 && test -z "$input" || exit 3
test "$0" = "$TEST_EXPECTED_EXECUTABLE" && test "$PWD" = / || exit 4
test -L "${0%/*}/tixology" || exit 5
printf '%s\n' "$*" >> "$TEST_CATALOG_LOG"
case "$*" in
    'workflow catalog upgrade --help')
        printf '%s\n' 'Usage: tix workflow catalog upgrade [OPTIONS]' '  --preview'
        ;;
    'workflow catalog upgrade')
        test "${TEST_FAILURE:-}" != catalog_upgrade_failed || exit 6
        ;;
    *) exit 2 ;;
esac
ASSET
cat > "$sandbox/tools/mv" <<'MOVE'
#!/usr/bin/env bash
if [[ "$TEST_FAILURE" == replacement_failed && "${!#}" == "$TEST_EXPECTED_EXECUTABLE" ]]; then
    exit 1
fi
exec "$TEST_REAL_MV" "$@"
MOVE
chmod +x "$sandbox/tools/mv"

# Stand in for the remote GitHub APIs and attestation trust boundary.
cat > "$sandbox/tools/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
repo=Epiphytic/tixology
commit=0123456789abcdef0123456789abcdef01234567
tag_object=abcdef0123456789abcdef0123456789abcdef01
case "$*" in
    "api --hostname github.com repos/$repo/releases/latest --jq .tag_name")
        [[ "$TEST_FAILURE" != auth ]] || exit 1
        echo v1.2.3
        ;;
    "api --hostname github.com repos/$repo/git/ref/tags/v1.2.3 --jq .object | [.type, .sha] | @tsv")
        case "$TEST_FAILURE" in
            bad_tag) printf 'commit\tnull\n' ;;
            wrong_commit) printf 'commit\t%s\n' "$tag_object" ;;
            *) printf 'tag\t%s\n' "$tag_object" ;;
        esac
        ;;
    "api --hostname github.com repos/$repo/git/tags/$tag_object --jq .object | [.type, .sha] | @tsv")
        printf 'commit\t%s\n' "$commit"
        ;;
    "release download v1.2.3 --repo github.com/$repo --pattern $TEST_ASSET --output "*)
        [[ "$TEST_FAILURE" != missing_asset ]] || exit 1
        if [[ "$TEST_FAILURE" == tampered ]]; then
            printf '#!/bin/sh\necho tampered\n' > "${!#}"
        else
            cp "$TEST_RELEASE_ASSET" "${!#}"
        fi
        ;;
    "attestation verify "*)
        artifact=$3
        shift 3
        [[ "$TEST_FAILURE" != missing_attestation ]] || exit 1
        cmp -s "$artifact" "$TEST_RELEASE_ASSET" || exit 1
        identity="--hostname github.com --repo $repo --cert-identity https://github.com/$repo/.github/workflows/release.yml@refs/heads/main"
        source="--source-ref refs/heads/main --source-digest $commit"
        [[ "$#" == 16 && "${*:1:15}" == "$identity --cert-oidc-issuer https://token.actions.githubusercontent.com $source --format json --jq" ]] || exit 1
        if [[ "$TEST_FAILURE" == verification_error ]]; then
            printf 'true\n'
            exit 1
        fi
        case "$TEST_FAILURE" in
            hosted_runner) certificate='{"runnerEnvironment":"github-hosted"}' ;;
            missing_runner) certificate='{}' ;;
            malformed_runner) certificate='{"runnerEnvironment":["self-hosted"]}' ;;
            *) certificate='{"runnerEnvironment":"self-hosted"}' ;;
        esac
        if [[ "$TEST_FAILURE" == empty_attestations ]]; then
            printf '[]\n'
        else
            # The predicate is workflow-controlled and must not satisfy the runner policy.
            printf '[{"verificationResult":{"signature":{"certificate":%s},"statement":{"predicate":{"runnerEnvironment":"self-hosted"}}}}]\n' "$certificate"
        fi | jq "${!#}"
        ;;
    *)
        printf 'Unexpected GitHub CLI invocation: %s\n' "$*" >&2
        exit 1
        ;;
esac
GH
chmod +x "$sandbox/tools/uname" "$sandbox/tools/gh"

: > "$sandbox/output"
install_script() {
    bash "$repo_root/setup.sh" > "$sandbox/output" 2>&1
}

fail() {
    printf '%s\n' "$*" >&2
    cat "$sandbox/output" >&2
    exit 1
}

export TEST_OS TEST_ARCH TEST_ASSET TEST_FAILURE=
while read -r TEST_OS TEST_ARCH TEST_ASSET; do
    install_script || fail "Install failed for $TEST_OS $TEST_ARCH"
    bin="$HOME/.local/bin"
    [[ $("$bin/tix") == verified ]] || fail "tix did not execute the verified asset"
    [[ $("$bin/tixology") == verified ]] || fail "tixology did not execute the verified asset"
    if grep -qFx 'workflow catalog upgrade' "$TEST_CATALOG_LOG"; then
        fail 'An older release unexpectedly ran a catalog upgrade'
    fi
    if grep -qi warning "$sandbox/output"; then
        fail 'An older release printed an upgrade warning'
    fi
done <<'TARGETS'
Darwin arm64 tix-aarch64-apple-darwin
Darwin x86_64 tix-x86_64-apple-darwin
Linux aarch64 tix-aarch64-unknown-linux-gnu
Linux x86_64 tix-x86_64-unknown-linux-gnu
TARGETS

export TEST_OS=Linux TEST_ARCH=x86_64 TEST_ASSET=tix-x86_64-unknown-linux-gnu
export TIX_INSTALL_DIR="$sandbox/custom directory"
mkdir -p "$TIX_INSTALL_DIR"
printf '#!/bin/sh\necho old\n' > "$TIX_INSTALL_DIR/tix"
chmod +x "$TIX_INSTALL_DIR/tix"
ln -s tix "$TIX_INSTALL_DIR/tixology"
TEST_RELEASE_ASSET="$sandbox/new-release"
export TEST_EXPECTED_EXECUTABLE="$TIX_INSTALL_DIR/tix"
: > "$TEST_CATALOG_LOG"
for TEST_FAILURE in auth bad_tag missing_asset tampered wrong_commit missing_attestation verification_error \
    hosted_runner missing_runner malformed_runner empty_attestations replacement_failed; do
    if install_script; then
        fail "Installation unexpectedly succeeded for $TEST_FAILURE"
    fi
    [[ $("$TIX_INSTALL_DIR/tix") == old ]] || fail "Failure replaced tix for $TEST_FAILURE"
    [[ $("$TIX_INSTALL_DIR/tixology") == old ]] || fail "Failure replaced tixology for $TEST_FAILURE"
    [[ ! -s "$TEST_CATALOG_LOG" ]] || fail "Installer ran an uninstalled release for $TEST_FAILURE"
done
TEST_FAILURE=
TEST_ARCH=i686
if install_script; then
    fail 'Installation unexpectedly succeeded for an unsupported architecture'
fi
[[ $("$TIX_INSTALL_DIR/tix") == old ]] || fail 'Unsupported architecture replaced tix'

TEST_ARCH=x86_64
install_script || fail 'Installation into a directory containing spaces failed'
[[ $("$TIX_INSTALL_DIR/tix") == verified ]] || fail 'Verified upgrade did not replace tix'
[[ $("$TIX_INSTALL_DIR/tixology") == verified ]] || fail 'Verified upgrade did not update tixology'
expected_calls=$'workflow catalog upgrade --help\nworkflow catalog upgrade'
[[ $(cat "$TEST_CATALOG_LOG") == "$expected_calls" ]] || fail 'Verified release did not run the catalog upgrade'
: > "$TEST_CATALOG_LOG"
printf 'yes\n' | install_script || fail 'Piped installer failed'
[[ $(cat "$TEST_CATALOG_LOG") == "$expected_calls" ]] || fail 'The installed CLI received the installer input'
: > "$TEST_CATALOG_LOG"
cat "$repo_root/setup.sh" | bash > "$sandbox/output" 2>&1 || fail 'Streamed installer failed'
[[ $(cat "$TEST_CATALOG_LOG") == "$expected_calls" ]] || fail 'The streamed installer did not isolate the CLI from its script input'
: > "$TEST_CATALOG_LOG"
TEST_FAILURE=catalog_upgrade_failed
install_script || fail 'Catalog failure should preserve successful installation'
[[ $("$TIX_INSTALL_DIR/tix") == verified ]] || fail 'Catalog failure replaced the verified binary'
[[ $(cat "$TEST_CATALOG_LOG") == "$expected_calls" ]] || fail 'Installer did not attempt the failing catalog upgrade'
grep -q 'workflow catalog upgrade.*retry' "$sandbox/output" || fail 'Installer omitted the retry warning'
printf 'Installer checks passed\n'
