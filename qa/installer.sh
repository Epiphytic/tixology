#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
sandbox=$(mktemp -d)
sandbox=$(cd "$sandbox" && pwd -P)
trap 'rm -rf "$sandbox"' EXIT
export HOME="$sandbox/home"
export PATH="$sandbox/tools:$PATH"
mkdir -p "$HOME" "$sandbox/tools"
unset TIX_INSTALL_DIR
unset CODEX_HOME
# Keep the initial CLI-only cases independent of the host Codex install.
printf '#!/bin/sh\nexit 1\n' > "$sandbox/tools/codex"
chmod +x "$sandbox/tools/codex"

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
commit=${TEST_RELEASE_COMMIT:-0123456789abcdef0123456789abcdef01234567}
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
        if [[ "$TEST_FAILURE" == session_starts_during_attestation ]]; then
            touch "$TEST_CODEX_LOG.active"
        fi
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
    bash "$repo_root/setup.sh" "$@" > "$sandbox/output" 2>&1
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
# Use Codex's own trust statuses. A release signature authenticates tix, not a hook.
export TEST_CODEX_LOG="$sandbox/codex-invocations"
export TEST_CODEX_STATUS=modified
export TEST_CODEX_PROJECT
TEST_CODEX_PROJECT=$(pwd -P)
export CODEX_HOME="$sandbox/codex home"
plugin_version=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])' \
    < "$repo_root/integrations/agent-turn/plugin.json")
export TEST_CODEX_PLUGIN="$CODEX_HOME/plugins/cache/tixology/agent-turn/$plugin_version"
mkdir -p "$(dirname "$TEST_CODEX_PLUGIN")"
export TEST_CODEX_CHECKOUT="$sandbox/release checkout"
mkdir -p "$TEST_CODEX_CHECKOUT/.agents/plugins" "$TEST_CODEX_CHECKOUT/integrations"
cp "$repo_root/.agents/plugins/marketplace.json" "$TEST_CODEX_CHECKOUT/.agents/plugins/"
cp -R "$repo_root/integrations/agent-turn" "$TEST_CODEX_CHECKOUT/integrations/"
find "$TEST_CODEX_CHECKOUT" -type d -name __pycache__ -prune -exec rm -rf {} +
git -C "$TEST_CODEX_CHECKOUT" init --quiet
git -C "$TEST_CODEX_CHECKOUT" add .agents integrations
git -C "$TEST_CODEX_CHECKOUT" -c core.hooksPath=/dev/null -c user.name=Fixture \
    -c user.email=fixture@example.invalid -c commit.gpgsign=false commit -qm fixture
export TEST_RELEASE_COMMIT
TEST_RELEASE_COMMIT=$(git -C "$TEST_CODEX_CHECKOUT" rev-parse HEAD)
cp -R "$TEST_CODEX_CHECKOUT/integrations/agent-turn" "$TEST_CODEX_PLUGIN"
export TEST_CODEX_HOME_CONTENT="$sandbox/original-config"
mkdir -p "$CODEX_HOME"
printf '# trust belongs to Codex\n' > "$TEST_CODEX_HOME_CONTENT"
cp "$TEST_CODEX_HOME_CONTENT" "$CODEX_HOME/config.toml"
cat > "$sandbox/tools/codex" <<'CODEX'
#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
with open(os.environ["TEST_CODEX_LOG"], "a") as log:
    print(json.dumps(args), file=log)
if args[:3] == ["plugin", "marketplace", "add"]:
    root = os.environ.get("TEST_CODEX_MARKETPLACE", args[3])
    print(json.dumps({"marketplaceName": "tixology", "installedRoot": root}))
    sys.exit(0)
if args == ["plugin", "add", "agent-turn@tixology", "--json"]:
    print(json.dumps({
        "pluginId": "agent-turn@tixology", "installedPath": os.environ["TEST_CODEX_PLUGIN"]
    }))
    sys.exit(0)
if not args:
    if os.environ.get("TEST_CODEX_DECLINE") != "yes":
        Path(os.environ["TEST_CODEX_LOG"] + ".reviewed").touch()
    if os.environ.get("TEST_CODEX_SWAP") == "yes":
        with (Path(os.environ["TEST_CODEX_PLUGIN"]) / "plugin.json").open("a") as plugin:
            plugin.write("\n")
    sys.exit(0)
assert args == ["app-server", "--listen", "stdio://"]
if os.environ["TEST_CODEX_STATUS"] == "unsupported":
    sys.exit(1)
cwd = os.environ["TEST_CODEX_PROJECT"]
assert os.path.realpath(os.getcwd()) == os.path.realpath(cwd)
for line in sys.stdin:
    message = json.loads(line)
    method = message["method"]
    if method == "initialize":
        result = {"userAgent": "test"}
    elif method == "initialized":
        continue
    else:
        assert method == "hooks/list" and message["params"] == {"cwds": [cwd]}
        status = os.environ["TEST_CODEX_STATUS"]
        if Path(os.environ["TEST_CODEX_LOG"] + ".reviewed").exists():
            status = "trusted"
        hook = {
            "enabled": True,
            "source": "plugin",
            "pluginId": "agent-turn@tixology",
            "trustStatus": status,
            "eventName": "postToolUse",
            "sourcePath": os.environ.get("TEST_CODEX_HOOK_SOURCE", os.path.join(os.environ["TEST_CODEX_PLUGIN"], "hooks", "hooks.json")),
        }
        hooks = [
            dict(hook, pluginId="unrelated@other", trustStatus="modified"),
            dict(hook, enabled=False, trustStatus="modified"),
        ]
        if status != "absent":
            definitions = json.loads(Path(hook["sourcePath"]).read_text())["hooks"]
            enabled = [
                dict(hook, eventName=event[:1].lower() + event[1:])
                for event, groups in definitions.items()
                for group in groups
                for _ in group["hooks"]
            ]
            if os.environ.get("TEST_CODEX_INCOMPLETE") == "yes":
                enabled.pop()
            hooks.extend(enabled)
        errors = [{"path": "/hooks.json", "message": "fixture load error"}] if status == "load-error" else []
        result = {"data": [{"cwd": cwd, "hooks": hooks, "errors": errors, "warnings": []}]}
    print(json.dumps({"id": message["id"], "result": result}), flush=True)
CODEX
chmod +x "$sandbox/tools/codex"
cat > "$sandbox/tools/lsof" <<'LSOF'
#!/usr/bin/env bash
activity=${TEST_CODEX_ACTIVITY:-idle}
[[ ! -e "$TEST_CODEX_LOG.active" ]] || activity=active
case "$activity" in
    active) printf 'p123\0\nfcwd\0n%s\0\nf10\0n%s/logs.sqlite\0\n' "$PWD" "$CODEX_HOME" ;;
    uncertain) printf 'Cannot inspect open files.\n' >&2; exit 1 ;;
    idle) exit 1 ;;
esac
LSOF
chmod +x "$sandbox/tools/lsof"
cp "$TIX_INSTALL_DIR/tix" "$sandbox/before-deferral"
rm "$TEST_CATALOG_LOG"
for activity in active uncertain; do
    if TEST_CODEX_ACTIVITY="$activity" install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
        fail "Plugin setup succeeded with activity status $activity"
    fi
    grep -q 'Codex plugin upgrade deferred' "$sandbox/output" ||
        fail "Installer did not report deferral with activity status $activity"
    [[ ! -e "$TEST_CODEX_LOG" && ! -e "$TEST_CATALOG_LOG" ]] ||
        fail "Deferral invoked Codex or the installed CLI"
    cmp -s "$TIX_INSTALL_DIR/tix" "$sandbox/before-deferral" ||
        fail "Deferral replaced the installed CLI"
done
TEST_FAILURE=session_starts_during_attestation
if install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Plugin setup missed a session that started during attestation'
fi
grep -q 'Exit Codex sessions' "$sandbox/output" ||
    fail 'Plugin setup did not defer when a session started during attestation'
[[ ! -e "$TEST_CODEX_LOG" && ! -e "$TEST_CATALOG_LOG" ]] ||
    fail 'Late deferral invoked Codex or the installed CLI'
cmp -s "$TIX_INSTALL_DIR/tix" "$sandbox/before-deferral" ||
    fail 'Late deferral replaced the installed CLI'
rm "$TEST_CODEX_LOG.active"
TEST_FAILURE=
: > "$TEST_CATALOG_LOG"
printf 'dirty checkout
' >> "$TEST_CODEX_CHECKOUT/.agents/plugins/marketplace.json"
if install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Explicit plugin installation accepted a dirty marketplace manifest'
fi
grep -q 'does not match the attested release' "$sandbox/output" ||
    fail 'Installer did not identify the dirty marketplace manifest'
[[ ! -e "$TEST_CODEX_LOG" ]] || fail 'Installer touched Codex with unverified marketplace bytes'
git -C "$TEST_CODEX_CHECKOUT" restore .agents/plugins/marketplace.json
marketplace="$TEST_CODEX_CHECKOUT/.agents/plugins/marketplace.json"
cp "$marketplace" "$sandbox/marketplace copy"
rm "$marketplace"
ln -s "$sandbox/marketplace copy" "$marketplace"
if install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Explicit plugin installation accepted a symlink to matching marketplace bytes'
fi
[[ ! -e "$TEST_CODEX_LOG" ]] || fail 'Installer touched Codex with a symlinked marketplace'
rm "$marketplace"
git -C "$TEST_CODEX_CHECKOUT" restore .agents/plugins/marketplace.json
TEST_FAILURE=missing_attestation
if install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Installation succeeded without attestation when installing the plugin'
fi
[[ ! -e "$TEST_CODEX_LOG" ]] || fail 'Installer touched Codex before CLI verification'
TEST_FAILURE=
install_script || fail 'CLI upgrade with a configured Codex plugin failed'
grep -q 'postToolUse (modified)' "$sandbox/output" || fail 'CLI upgrade omitted the changed hook'
grep -q '/hooks' "$sandbox/output" || fail 'CLI upgrade omitted native hook review instructions'
! grep -q 'plugin.*add' "$TEST_CODEX_LOG" || fail 'CLI-only upgrade changed the installed plugin'
cmp -s "$CODEX_HOME/config.toml" "$TEST_CODEX_HOME_CONTENT" || fail 'Installer wrote Codex trust'
cached_market="$CODEX_HOME/.tmp/marketplaces/tixology"
mkdir -p "$cached_market/.agents/plugins"
cp "$marketplace" "$cached_market/.agents/plugins/marketplace.json"
cat >> "$CODEX_HOME/config.toml" <<'TOML'
[marketplaces.tixology]
source_type = "git"
source = "https://github.com/Epiphytic/tixology.git"
TOML
install_script --check-codex-hooks || :
python3 - "$TEST_CODEX_LOG" "$cached_market" <<'PY'
import json
import sys
from pathlib import Path

args = json.loads(Path(sys.argv[1]).read_text().splitlines()[-1])
assert args == [
    "-c", 'marketplaces.tixology.source_type="local"',
    "-c", "marketplaces.tixology.source=" + json.dumps(str(Path(sys.argv[2]).resolve())),
    "app-server", "--listen", "stdio://",
], args
PY
cp "$TEST_CODEX_HOME_CONTENT" "$CODEX_HOME/config.toml"
for TEST_CODEX_STATUS in trusted absent; do
    install_script || fail "CLI upgrade with Codex status $TEST_CODEX_STATUS failed"
    ! grep -q '/hooks' "$sandbox/output" || fail "CLI upgrade prompted for $TEST_CODEX_STATUS"
done
TEST_CODEX_STATUS=unsupported
install_script || fail 'Unsupported Codex stopped the CLI-only upgrade'
grep -q 'Codex hook readiness is unknown' "$sandbox/output" ||
    fail 'Unsupported Codex did not report unknown hook readiness'
if install_script --check-codex-hooks; then
    fail 'Unsupported Codex reported trusted hooks'
fi
TEST_CODEX_STATUS=untrusted
if install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Unattended plugin installation reported readiness with untrusted hooks'
fi
[[ $("$TIX_INSTALL_DIR/tix") == verified ]] || fail 'Pending review lost the verified CLI'
grep -q -- '--check-codex-hooks' "$sandbox/output" || fail 'Installer omitted the status retry command'
grep -q 'postToolUse (untrusted)' "$sandbox/output" || fail 'Plugin installation omitted the new hook'
grep -qF 'preToolUse (untrusted)' "$sandbox/output" || fail 'Plugin installation omitted the path policy hook'
expected_session_starts=$(jq '[.hooks.SessionStart[].hooks[]] | length'     "$TEST_CODEX_PLUGIN/hooks/hooks.json")
[[ $(grep -cF 'sessionStart (untrusted)' "$sandbox/output") == "$expected_session_starts" ]] ||
    fail 'Plugin installation did not report all manifest session start hooks'
grep -q 'plugin.*marketplace.*add' "$TEST_CODEX_LOG" || fail 'Explicit installation omitted marketplace registration'
grep -q 'plugin.*add.*agent-turn@tixology' "$TEST_CODEX_LOG" || fail 'Explicit installation omitted the Tixology plugin'
if install_script --check-codex-hooks; then
    fail 'Explicit check reported untrusted hooks ready'
fi
for TEST_CODEX_STATUS in absent unknown load-error; do
    if install_script --check-codex-hooks; then
        fail "Explicit check reported $TEST_CODEX_STATUS hooks ready"
    fi
done
TEST_CODEX_STATUS=untrusted
if TEST_CODEX_MARKETPLACE="$sandbox" install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Explicit plugin installation accepted a different marketplace'
fi
grep -q 'did not select the requested Tixology marketplace' "$sandbox/output" ||
    fail 'Installer did not identify the marketplace mismatch'
touch "$TEST_CODEX_PLUGIN/stale"
if install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Explicit plugin installation accepted a stale cache'
fi
grep -q 'installed Codex plugin differs from the attested release' "$sandbox/output" ||
    fail 'Installer did not identify the stale cache'
rm "$TEST_CODEX_PLUGIN/stale"
export TEST_SETUP_SCRIPT="$repo_root/setup.sh"
review_in_terminal() {
    python3 - <<'PTY' > "$sandbox/output" 2>&1
import os
import pty
import sys

status = pty.spawn(["bash", os.environ["TEST_SETUP_SCRIPT"], "--review-codex-hooks"])
sys.exit(os.waitstatus_to_exitcode(status))
PTY
}
if TEST_CODEX_DECLINE=yes review_in_terminal; then
    fail 'Leaving Codex without consent reported hooks ready'
fi
if TEST_CODEX_SWAP=yes python3 - <<'PTY' > "$sandbox/output" 2>&1
import os
import pty
import sys

status = pty.spawn([
    "bash", os.environ["TEST_SETUP_SCRIPT"], "--codex-plugin", os.environ["TEST_CODEX_CHECKOUT"],
    "--review-codex-hooks",
])
sys.exit(os.waitstatus_to_exitcode(status))
PTY
then
    fail 'Explicit plugin installation reported ready after a consent-time cache change'
fi
grep -q 'differs from the attested release' "$sandbox/output" ||
    fail 'Installer did not identify the consent-time cache change'
rm "$TEST_CODEX_LOG.reviewed"
cp "$TEST_CODEX_CHECKOUT/integrations/agent-turn/plugin.json" "$TEST_CODEX_PLUGIN/plugin.json"
review_in_terminal || fail 'Opt-in Codex review did not recheck trust'
[[ -f "$TEST_CODEX_LOG.reviewed" ]] || fail 'Explicit review did not open Codex'
install_script --check-codex-hooks || fail 'Trusted plugin hooks did not pass the check'
if TEST_CODEX_INCOMPLETE=yes install_script --check-codex-hooks; then
    fail 'Explicit check reported an incomplete trusted hook list ready'
fi
cmp -s "$CODEX_HOME/config.toml" "$TEST_CODEX_HOME_CONTENT" || fail 'Installer trusted new hooks'

(
    unset CODEX_HOME
    TEST_REAL_HOME="$HOME"
    TEST_HOME_ALIAS="$sandbox/home alias"
    ln -s "$TEST_REAL_HOME" "$TEST_HOME_ALIAS"
    export HOME="$TEST_HOME_ALIAS"
    cache_suffix="plugins/cache/tixology/agent-turn/$plugin_version"
    real_plugin="$TEST_REAL_HOME/.codex/$cache_suffix"
    alias_plugin="$TEST_HOME_ALIAS/.codex/$cache_suffix"
    mkdir -p "$(dirname "$real_plugin")"
    cp -R "$TEST_CODEX_PLUGIN" "$real_plugin"

    for installed_path in "$alias_plugin" "$real_plugin"; do
        for hook_root in "$alias_plugin" "$real_plugin"; do
            TEST_CODEX_PLUGIN="$installed_path" TEST_CODEX_HOOK_SOURCE="$hook_root/hooks/hooks.json" \
                install_script --codex-plugin "$TEST_CODEX_CHECKOUT" ||
                fail "Plugin install rejected HOME alias with install path $installed_path and hook source $hook_root"
            TEST_CODEX_HOOK_SOURCE="$hook_root/hooks/hooks.json" install_script --check-codex-hooks ||
                fail "Standalone check rejected HOME alias with hook source $hook_root"
        done
    done

    mv "$real_plugin" "$sandbox/redirected version"
    ln -s "$sandbox/redirected version" "$real_plugin"
    for plugin_path in "$alias_plugin" "$real_plugin"; do
        if TEST_CODEX_PLUGIN="$plugin_path" install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
            fail "Plugin install accepted a linked cache version at $plugin_path"
        fi
        if TEST_CODEX_HOOK_SOURCE="$plugin_path/hooks/hooks.json" install_script --check-codex-hooks; then
            fail "Standalone check accepted a linked cache version at $plugin_path"
        fi
    done
)

for metadata_field in name version; do
    python3 - "$TEST_CODEX_PLUGIN/plugin.json" "$metadata_field" <<'METADATA'
import json
from pathlib import Path
import sys

path = Path(sys.argv[1])
metadata = json.loads(path.read_text())
metadata[sys.argv[2]] = "mismatch"
path.write_text(json.dumps(metadata))
METADATA
    if install_script --check-codex-hooks; then
        fail "Standalone check accepted mismatched plugin metadata $metadata_field"
    fi
    cp "$TEST_CODEX_CHECKOUT/integrations/agent-turn/plugin.json" "$TEST_CODEX_PLUGIN/plugin.json"
done

for invalid_path in '' $'\n'; do
    if TEST_CODEX_HOOK_SOURCE="$TEST_CODEX_PLUGIN/hooks/hooks.json" TEST_CODEX_PLUGIN="$invalid_path" \
        install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
        fail 'Plugin install reported readiness without a usable installed path'
    fi
done

cp -R "$TEST_CODEX_PLUGIN" "$sandbox/copied plugin"
if TEST_CODEX_PLUGIN="$sandbox/copied plugin" install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Plugin install reported readiness for a cache outside CODEX_HOME'
fi
ln -s "$TEST_CODEX_PLUGIN" "$sandbox/plugin alias"
if TEST_CODEX_PLUGIN="$sandbox/plugin alias" install_script --codex-plugin "$TEST_CODEX_CHECKOUT"; then
    fail 'Plugin install reported readiness for a symlinked cache path'
fi
if TEST_CODEX_HOOK_SOURCE="$sandbox/plugin alias/hooks/hooks.json" install_script --check-codex-hooks; then
    fail 'Standalone check reported readiness for a symlinked manifest path'
fi
mv "$TEST_CODEX_PLUGIN/scripts/turn-update.py" "$sandbox/turn-update.py"
if install_script --check-codex-hooks; then
    fail 'Standalone check reported readiness after the hook script disappeared'
fi
ln -s "$sandbox/turn-update.py" "$TEST_CODEX_PLUGIN/scripts/turn-update.py"
if install_script --check-codex-hooks; then
    fail 'Standalone check reported readiness with a symlinked hook script'
fi

PATH="${PATH#"$sandbox/tools:"}" PYTHONDONTWRITEBYTECODE=1 \
    python3 -B -m unittest discover -s "$repo_root/qa" -p test_codex_release_installer.py

PATH="${PATH#"$sandbox/tools:"}" PYTHONPATH="$repo_root/qa" \
    python3 -B -m unittest test_update_schedule test_live_updates test_codex_release_launch test_hook_marketplace

printf 'Installer checks passed\n'
