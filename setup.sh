#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'tix setup: %s\n' "$*" >&2
    exit 1
}

codex_path_check() {
    {
        cat <<'PYTHON'
import os
from pathlib import Path


def cache_path(path, home, real_home):
    # Codex can report the configured home or its resolved path.
    if home in path.parents:
        path = real_home / path.relative_to(home)
    if real_home not in path.parents or path != path.resolve(strict=True):
        raise ValueError("Redirected Codex cache path")
    return path


def codex_homes():
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").absolute()
    return home, home.resolve(strict=True)


PYTHON
        cat
    } | python3 - "$@"
}

codex_hook_status() {
    codex_path_check "$@" 3<&0 <<'PYTHON'
from collections import Counter
import json
import select
import shlex
import subprocess
import sys
import time


def marketplace_options():
    configured = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    try:
        text = (configured / "config.toml").read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    import tomllib

    source = tomllib.loads(text).get("marketplaces", {}).get("tixology", {})
    if source.get("source_type") != "git":
        return []
    checkout = configured.resolve(strict=True) / ".tmp/marketplaces/tixology"
    manifest = checkout / ".agents/plugins/marketplace.json"
    if manifest.resolve(strict=True) != manifest or json.loads(manifest.read_bytes())["name"] != "tixology":
        raise ValueError("Cannot verify the existing Codex marketplace checkout")
    return ["-c", 'marketplaces.tixology.source_type="local"',
            "-c", "marketplaces.tixology.source=" + json.dumps(str(checkout))]


def list_hooks(cwd, options):
    with subprocess.Popen(
        ["codex", *options, "app-server", "--listen", "stdio://"],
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


strict, installed, *operation = sys.argv[1:]
try:
    options = marketplace_options()
    if operation == ["review"]:
        args = ["codex", *options]
        if options:
            args.append("--no-daemon")
        sys.exit(subprocess.call(args, stdin=3, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}))
    cwd = os.getcwd()
    entries = list_hooks(cwd, options)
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
        home, real_home = codex_homes()
        sources = {cache_path(Path(hook["sourcePath"]), home, real_home) for hook in hooks}
        if len(sources) != 1:
            raise ValueError("Unexpected plugin hook sources")
        manifest = sources.pop()
        root = manifest.parent.parent
        if (root.parent != real_home / "plugins/cache/tixology/agent-turn"
                or manifest != root / "hooks/hooks.json"
                or (installed and root != cache_path(Path(installed), home, real_home))):
            raise ValueError("Unexpected installed plugin path")
        metadata = root / "plugin.json"
        if metadata != metadata.resolve(strict=True) or not metadata.is_file():
            raise ValueError("Unexpected plugin metadata path")
        plugin = json.loads(metadata.read_text())
        if plugin["name"] != "agent-turn" or plugin["version"] != root.name:
            raise ValueError("Unexpected installed plugin version")
        definitions = json.loads(manifest.read_text())["hooks"]
        for groups in definitions.values():
            for group in groups:
                for handler in group["hooks"]:
                    interpreter, script, *_ = shlex.split(handler["command"])
                    prefix = "${CLAUDE_PLUGIN_ROOT}/scripts/"
                    if interpreter != "python3" or not script.startswith(prefix):
                        raise ValueError("Unexpected plugin hook command")
                    script = root / "scripts" / script[len(prefix):]
                    if (script.parent != root / "scripts"
                            or not script.is_file() or script != script.resolve(strict=True)):
                        raise ValueError("Missing or redirected plugin hook script")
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
except (OSError, ValueError, KeyError, TypeError, AttributeError, ImportError, TimeoutError, RuntimeError):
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
    if command -v codex >/dev/null 2>&1; then
        if command -v python3 >/dev/null 2>&1; then
            codex_hook_status "$strict" "$installed" || status=$?
        else
            status=1
        fi
        if [[ "$strict" == no && "$status" == 1 ]]; then
            printf 'tix setup: Codex hook readiness is unknown. Open /hooks in Codex to check.\n' >&2
        fi
    else
        status=1
    fi
    if [[ "$status" == 2 && "$review" == yes ]]; then
        if [[ -t 0 && -t 1 ]]; then
            printf 'Opening Codex. Open /hooks to review agent-turn@tixology. Exit Codex to check the result.\n'
            if codex_hook_status "$strict" "$installed" review; then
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

verify_codex_release() {
    codex_path_check "$@" <<'PYTHON'
import json
import stat
import subprocess
import sys

checkout, revision, cache = sys.argv[1:]
checkout = Path(checkout)
marketplace = checkout / ".agents/plugins/marketplace.json"
plugin = checkout / "integrations/agent-turn"


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(checkout), *args],
        stderr=subprocess.DEVNULL,
    )


def require_real_path(path):
    if path != path.resolve(strict=True):
        raise ValueError("Symlink in a release path")


def verify_plugin(root, expected):
    require_real_path(root)
    found = set()
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(directory) / name
            if path.is_symlink():
                raise ValueError("Symlink in the plugin")
        for name in files:
            path = Path(directory) / name
            key = path.relative_to(root)
            if key not in expected or not stat.S_ISREG(path.stat().st_mode):
                raise ValueError("Unexpected plugin file")
            if path.read_bytes() != expected[key]:
                raise ValueError("Changed plugin file")
            found.add(key)
    if found != expected.keys():
        raise ValueError("Missing plugin files")


try:
    require_real_path(marketplace)
    expected = {}
    entries = git(
        "ls-tree", "-rz", revision, "--", ".agents/plugins/marketplace.json",
        "integrations/agent-turn",
    ).split(b"\0")
    marketplace_found = False
    for entry in filter(None, entries):
        metadata, filename = entry.split(b"\t", 1)
        mode, kind, oid = metadata.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError("Unsupported file in the release tree")
        path = checkout / os.fsdecode(filename)
        content = git("cat-file", "blob", oid.decode())
        if path == marketplace:
            marketplace_found = True
            if marketplace.read_bytes() != content:
                raise ValueError("Changed marketplace")
        else:
            expected[path.relative_to(plugin)] = content
    if not marketplace_found or Path("hooks/hooks.json") not in expected:
        raise ValueError("Missing marketplace or hook manifest")
    verify_plugin(plugin, expected)
    if cache:
        home, real_home = codex_homes()
        version = json.loads(expected[Path("plugin.json")])["version"]
        if not version or Path(version).name != version or version in (".", ".."):
            raise ValueError("Invalid plugin version")
        cache = cache_path(Path(cache), home, real_home)
        if cache != real_home / "plugins/cache/tixology/agent-turn" / version:
            raise ValueError("Unexpected Codex cache path")
        verify_plugin(cache, expected)
except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
    sys.exit(1)
PYTHON
}

codex_upgrade_preflight() {
    local status=0
    command -v python3 >/dev/null 2>&1 ||
        fail "Install Python 3 to check for active Codex sessions."
    python3 - <<'PYTHON' || status=$?
import os
from pathlib import Path
import subprocess
import sys

try:
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").resolve()
    cache = home / "plugins/cache/tixology/agent-turn"
    try:
        cache.lstat()
    except FileNotFoundError:
        sys.exit(0)

    # Native Codex hosts keep files open in their home for the session.
    # Read only open-file names. Use NUL fields to preserve spaces and newlines.
    scan = subprocess.run(
        ["lsof", "-nP", "-a", "-u", str(os.getuid()), "-c", "/^codex/i", "-F0n"],
        capture_output=True, timeout=5,
    )
    if scan.stderr or scan.returncode not in (0, 1):
        sys.exit(1)
    prefix = b"n" + os.fsencode(home).rstrip(b"/") + b"/"
    if any(field.startswith(prefix) for field in scan.stdout.split(b"\0")):
        sys.exit(2)
    # lsof returns 1 with no output if it found no matching process.
    if scan.returncode == 1 and scan.stdout:
        sys.exit(1)
except (OSError, RuntimeError, subprocess.SubprocessError):
    sys.exit(1)
PYTHON
    case "$status" in
        0) ;;
        2) fail "Codex plugin upgrade deferred. Exit Codex sessions that use this Codex home, then run setup again." ;;
        *) fail "Codex plugin upgrade deferred. Cannot check for active Codex sessions. Make sure lsof is available, then run setup again." ;;
    esac
}

lock_codex_home() {
    local home=${CODEX_HOME:-"${HOME:?Set HOME or CODEX_HOME}/.codex"} status=0
    mkdir -p -- "$home" || fail "Cannot create the Codex home."
    # Keep the directory descriptor open in this shell through the update.
    exec 9<"$home" || fail "Cannot open the Codex home."
    python3 - <<'PYTHON' || status=$?
import fcntl
import sys

try:
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(2)
PYTHON
    case "$status" in
        0) ;;
        2) fail "Codex plugin upgrade deferred. Wait for another setup process for this Codex home to finish, then run setup again." ;;
        *) fail "Codex plugin upgrade deferred. Cannot lock the Codex home." ;;
    esac
}

install_codex_plugin() {
    local checkout=$1 revision=$2 result installed
    command -v codex >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 &&
        command -v git >/dev/null 2>&1 ||
        fail "Install Codex, Git and Python 3 to install the agent-turn plugin."
    verify_codex_release "$checkout" "$revision" "" ||
        fail "The marketplace or plugin checkout does not match the attested release. Use a checkout of $revision."
    # Native Codex does not take the setup lock. Check after verification,
    # immediately before the first marketplace or cache write.
    codex_upgrade_preflight
    result=$(codex plugin marketplace add "$checkout" --json 9<&-) ||
        fail "The Codex marketplace registration failed."
    python3 -c '
import json, sys
from pathlib import Path
value = json.load(sys.stdin)
root = Path(value["installedRoot"])
sys.exit(0 if value["marketplaceName"] == "tixology" and root == Path(sys.argv[1]) else 1)
' "$checkout" <<< "$result" ||
        fail "Codex did not select the requested Tixology marketplace."
    result=$(codex plugin add agent-turn@tixology --json 9<&-) ||
        fail "The Codex plugin install failed."
    installed=$(python3 -c '
import json, sys
value = json.load(sys.stdin)
path = value.get("installedPath")
if (value["pluginId"] != "agent-turn@tixology" or not isinstance(path, str)
        or not path or "\n" in path or "\0" in path):
    sys.exit(1)
print(path)
' <<< "$result") || fail "Codex did not return the Tixology plugin location."
    verify_codex_release "$checkout" "$revision" "$installed" ||
        fail "The installed Codex plugin differs from the attested release. Refresh the plugin in Codex and rerun setup."
    printf '%s\n' "$installed"
}

verify_release_attestation() {
    local artifact=$1 result
    result=$(gh attestation verify "$artifact" \
        --hostname "$host" \
        --repo "$repo" \
        --cert-identity "https://$host/$repo/.github/workflows/release.yml@$source_ref" \
        --cert-oidc-issuer https://token.actions.githubusercontent.com \
        --source-ref "$source_ref" \
        --source-digest "$object_sha" \
        --format json \
        --jq 'any(.[]; .verificationResult.signature.certificate.runnerEnvironment == "self-hosted")') ||
        return 1
    [[ "$result" == true ]]
}

codex_release_enrollment() {
    python3 -I - "$enroll_codex" <<'PYTHON'
import os
from pathlib import Path
import sys

home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
if not home.is_dir():
    print("hold:Codex home is unavailable" if sys.argv[1] == "yes" else "skip")
    raise SystemExit
try:
    home = home.resolve(strict=True)
    state = home / "tixology-releases"
    config = home / "config.toml"
    text = config.read_text(encoding="utf-8") if config.exists() else ""
    try:
        import tomllib
    except ImportError:
        # Without a TOML parser, only establish absence. Never infer consent
        # or disregard a possible pin from an unparsed configuration.
        text = text.casefold()
        possible_enrollment = (
            sys.argv[1] == "yes" or os.path.lexists(state)
            or os.path.lexists(home / "plugins/cache/tixology/agent-turn")
            or "tixology" in text or "\\u" in text
        )
        print("hold:use Python 3.11+ on PATH to verify Codex enrollment and marketplace"
              if possible_enrollment else "skip")
        raise SystemExit
    data = tomllib.loads(text)
    enabled = data.get("plugins", {}).get("agent-turn@tixology", {}).get("enabled") is True
    if not (enabled or state.exists() or sys.argv[1] == "yes"):
        print("skip")
        raise SystemExit
    source = data.get("marketplaces", {}).get("tixology", {})
    # A local hook marketplace preserves native paths. Only the exact reserved
    # source can stage updates. The launcher also verifies its complete inventory.
    managed = False
    if enabled and source.get("source_type") == "local" and set(source) == {"source_type", "source"}:
        import hashlib
        import json
        import re
        root = Path(source["source"])
        match = re.fullmatch(r"hook-marketplace-([a-f0-9]{40})", root.name)
        if match and source["source"] == str(state / root.name) and root.resolve(strict=True) == root:
            sha = match[1]
            anchor = json.loads((state / f"release-{sha}.json").read_bytes())
            managed = (anchor.get("commit") == sha and anchor.get("tag", "").startswith("v")
                       and hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest()
                       == anchor.get("manifest_sha256"))
    if not managed and (source.get("ref") or source.get("source_type") == "local"
            or source.get("source") not in (None, "https://github.com/Epiphytic/tixology.git",
                                            "https://github.com/Epiphytic/tixology")):
        print("hold:operator marketplace pin or customized source")
    elif "\n" in str(state) or "\r" in str(state):
        print("hold:invalid Codex home path")
    else:
        print("stage:" + str(state))
except (OSError, ValueError, TypeError, AttributeError, RuntimeError):
    print("hold:cannot read the Codex enrollment or marketplace")
PYTHON
}

stage_codex_release() {
    local enrollment state codex_version bundle="$download_stage/tix-agent-turn.zip"
    if ! command -v python3 >/dev/null 2>&1; then
        [[ "$enroll_codex" != yes ]] ||
            printf 'tix setup: Hold %s plugin: Python 3.11+ is unavailable.\n' "$tag" >&2
        return 0
    fi
    enrollment=$(codex_release_enrollment) || enrollment='hold:cannot inspect Codex enrollment'
    case "$enrollment" in
        skip) return 1 ;;
        hold:*) printf 'tix setup: Hold %s plugin: %s.\n' "$tag" "${enrollment#hold:}" >&2; return 0 ;;
        stage:*) state=${enrollment#stage:} ;;
        *) printf 'tix setup: Hold %s plugin: invalid enrollment.\n' "$tag" >&2; return 0 ;;
    esac
    if ! codex_version=$(codex --version 2>/dev/null) ||
        [[ ! "$codex_version" =~ ^codex-cli[[:space:]]([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
        printf 'tix setup: Hold %s plugin: cannot determine a stable Codex version.\n' "$tag" >&2
        return 0
    fi
    codex_version=${BASH_REMATCH[1]}
    if ! gh release download "$tag" --repo "$host/$repo" --pattern tix-agent-turn.zip --output "$bundle"; then
        printf 'tix setup: Hold %s plugin: bundled release asset unavailable.\n' "$tag" >&2
        return 0
    fi
    if ! verify_release_attestation "$bundle"; then
        printf 'tix setup: Hold %s plugin: release attestation did not verify.\n' "$tag" >&2
        return 0
    fi
    if [[ $(codex_release_enrollment) != "$enrollment" ]]; then
        printf 'tix setup: Hold %s plugin: enrollment or marketplace changed during download.\n' "$tag" >&2
        return 0
    fi
    if ! python3 -I -B - "$bundle" "$download_stage/stage.py" <<'PYTHON'
from pathlib import Path
import sys
from zipfile import ZipFile

asset, helper = map(Path, sys.argv[1:])
if asset.stat().st_size > 16 * 1024 * 1024:
    raise SystemExit("Codex release archive exceeds size limit")
with ZipFile(asset) as archive:
    entries = [entry for entry in archive.infolist() if entry.filename == "stage.py"]
    if len(entries) != 1 or entries[0].file_size > 65536:
        raise SystemExit("Codex release archive is missing its staging helper")
    with helper.open("xb") as output:
        output.write(archive.read(entries[0]))
PYTHON
    then
        printf 'tix setup: Hold %s plugin: cannot prepare the attested bundle.\n' "$tag" >&2
        return 0
    fi
    # Older stable bundles do not know about the local override.
    local prior_local=
    if [[ -f "$state/local.json" ]]; then
        prior_local=$(python3 -I -c 'import os,sys; print(os.lstat(sys.argv[1]).st_ino)' "$state/local.json") || return 0
    fi
    python3 -I -B "$download_stage/stage.py" "$state" "$bundle" "$tag" "$object_sha" "$codex_version" || return 0
    if [[ -n "$prior_local" && -f "$state/local.json" ]]; then
        python3 -I - "$state" "$prior_local" "$object_sha" <<'PYTHON'
import fcntl
import json
from pathlib import Path
import sys

state = Path(sys.argv[1])
local = state / "local.json"
with (state / "stage.lock").open("rb") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    if (local.exists() and local.lstat().st_ino == int(sys.argv[2])
            and json.loads((state / "pending.json").read_bytes())["commit"] == sys.argv[3]):
        local.unlink()
PYTHON
    fi
}

local_signature() {
    python3 -I -B - "$1" "$2" "$local_identity" <<'PYTHON'
import subprocess
import sys

operation, asset, fingerprint = sys.argv[1:]
identifier = "org.epiphytic.tix"
requirement = (
    f'anchor apple generic and identifier "{identifier}"'
    ' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
    ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
    f' and certificate leaf = H"{fingerprint}"'
)
tool = "/usr/bin/codesign"
verify = [tool, "--verify", "--strict", "-R=" + requirement, asset]
try:
    if subprocess.run(verify, timeout=30, stderr=subprocess.DEVNULL).returncode:
        if operation != "sign-download":
            sys.exit(1)
        subprocess.run([tool, "--force", "--sign", fingerprint, "--identifier", identifier,
                        "--timestamp", "--options", "runtime", asset], timeout=90, check=True)
        subprocess.run(verify, timeout=30, check=True)
except (OSError, subprocess.SubprocessError) as error:
    sys.exit(f"Local Developer ID signing failed: {error}")
PYTHON
}

install_binary() {
    mkdir -p "$install_dir" || fail "Cannot create $install_dir. Choose a writable TIX_INSTALL_DIR."
    # Stage the verified binary on the destination filesystem for replacement.
    stage=$(mktemp -d "$install_dir/.tix-install.XXXXXXXX") ||
        fail "Cannot create a staging directory in $install_dir. Choose a writable TIX_INSTALL_DIR."
    cp "$download_stage/$asset" "$stage/$asset" || fail "Cannot stage the verified binary."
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
}

install_local() {
    local revision version enrollment state codex_version
    [[ -z "${TIX_EXPECTED_RELEASE_TAG:-}${TIX_EXPECTED_RELEASE_COMMIT:-}" ]] ||
        fail "A local checkout cannot satisfy an expected GitHub release."
    revision=$(git -C "$local_repo" rev-parse --verify 'HEAD^{commit}') ||
        fail "Cannot read local HEAD."
    [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || fail "Invalid local commit."
    tag="local-$revision"
    version="0.0.0+local.$revision"
    enrollment=$(codex_release_enrollment)
    if [[ -x "$install_dir/tix" && "$("$install_dir/tix" --version)" == "tix $version" ]]; then
        if [[ "$enrollment" != stage:* ]] || python3 -I -c '
import json, sys
from pathlib import Path
path = Path(sys.argv[1]) / "local.json"
sys.exit(0 if path.exists() and json.loads(path.read_bytes())["tag"] == sys.argv[2] else 1)
' "${enrollment#stage:}" "$tag"; then
            printf 'Already installed local commit %s.\n' "$revision"
            return
        fi
    fi
    [[ ! -d "$install_dir/tix" && ! -d "$install_dir/tixology" ]] || fail "Invalid installation paths."
    download_stage=$(mktemp -d "${TMPDIR:-/tmp}/.tix-local.XXXXXXXX")
    download_stage=$(cd "$download_stage" && pwd -P)
    stage=
    trap 'rm -rf -- "$download_stage"; if [[ -n "$stage" ]]; then rm -rf -- "$stage"; fi' EXIT
    trap 'exit 1' HUP INT TERM
    mkdir "$download_stage/src"
    git -C "$local_repo" archive "$revision" | tar -xf - -C "$download_stage/src"
    printf 'Building trusted local commit %s without GitHub attestation.\n' "$revision"
    (cd "$download_stage/src" && TIX_RELEASE_VERSION="$version" CARGO_TARGET_DIR="$download_stage/build" \
        cargo build --locked --release --manifest-path crates/cli/Cargo.toml --bin tix) ||
        fail "Local CLI build failed."
    mv "$download_stage/build/release/tix" "$download_stage/$asset"
    [[ "$("$download_stage/$asset" --version)" == "tix $version" ]] || fail "Local CLI version differs."
    [[ $(git -C "$local_repo" rev-parse HEAD) == "$revision" ]] || fail "Local HEAD changed during build."
    [[ $(codex_release_enrollment) == "$enrollment" ]] || fail "Codex enrollment changed during build."
    case "$enrollment" in
        stage:*)
            state=${enrollment#stage:}
            codex_version=$(codex --version)
            [[ "$codex_version" == "codex-cli "* ]] || fail "Cannot identify Codex."
            (cd "$local_repo" && python3 -I -B - "$download_stage" "$revision" "$state" "${codex_version#codex-cli }" <<'PYTHON'
from pathlib import Path
import sys

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "src/.github/scripts"))
from bundle_codex_release import bundle
from stage_codex_release import stage

revision, state, codex = sys.argv[2:]
asset = root / "local.zip"
bundle("v0.0.0", revision, asset)
stage(Path(state), asset, "v0.0.0", revision, codex, local=True)
PYTHON
            ) || fail "Cannot stage the local plugin. Check the checkout and Codex version."
            ;;
        hold:*) printf 'tix setup: Hold plugin: %s.\n' "${enrollment#hold:}" >&2 ;;
    esac
    install_binary
}

main() {
    local repo=Epiphytic/tixology
    local host=github.com
    local source_ref=refs/heads/main
    local install_dir="${TIX_INSTALL_DIR:-${HOME:?Set HOME or TIX_INSTALL_DIR}/.local/bin}"
    local os arch platform asset tag object_type object_sha tag_depth=0
    local codex_checkout= review_codex=no installed_plugin= enroll_codex=no

    local polling=no local_repo=
    if [[ "${1:-}" == --enable-auto-updates || "${1:-}" == --update-if-newer ]]; then
        if [[ "$#" -ge 3 && "${@: -2:1}" == --local-repo ]]; then
            [[ -n "${!#}" ]] || fail "Specify a trusted local Tix repository."
            local_repo=$(cd -- "${!#}" && pwd -P) || fail "Cannot open the local repository."
            [[ "$(git -C "$local_repo" rev-parse --show-toplevel)" == "$local_repo" ]] ||
                fail "Specify the root of a trusted local Git checkout."
            git -C "$local_repo" cat-file -e HEAD:crates/cli/Cargo.toml ||
                fail "The local repository has no committed Tix CLI."
            set -- "${@:1:$#-2}"
        fi
    fi
    local local_identity="${TIX_LOCAL_DEVELOPER_ID_SHA1:-}"
    if [[ -n "$local_identity" && "${1:-}" != --disable-auto-updates ]]; then
        [[ "$(uname -s)" == Darwin && -z "$local_repo" ]] ||
            fail "Local Developer ID signing requires a macOS GitHub release."
        [[ "$local_identity" =~ ^[0-9A-Fa-f]{40}$ ]] ||
            fail "Expected a 40-digit hexadecimal Developer ID Application fingerprint."
        local_identity=$(printf '%s' "$local_identity" | tr 'a-f' 'A-F')
        export TIX_LOCAL_DEVELOPER_ID_SHA1="$local_identity"
    fi
    case "${1:-}" in
        --enable-auto-updates|--disable-auto-updates)
            [[ "$#" == 1 || ( "$1" == --enable-auto-updates && "$#" == 2 ) ]] ||
                fail "Usage: bash setup.sh --enable-auto-updates [MINUTES] [--local-repo DIR] | --disable-auto-updates"
            [[ -f "$0" ]] || fail "Save setup.sh to a file before you configure automatic updates."
            python3 -I -B - "$(uname -s)" "$0" "$install_dir" "$local_repo" "$@" <<'PYTHON'
"""Install or remove one user timer. Keep a private copy of the reviewed installer."""

import os
from pathlib import Path
import plistlib
import shlex
import subprocess
import sys
import tempfile


def publish(path, data, mode=0o600):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def configure(platform, installer, destination, local_repo, operation, minutes="60"):
    if not minutes.isascii() or not minutes.isdecimal() or not 1 <= int(minutes) <= 525600:
        raise SystemExit("Specify an interval of 1 through 525600 minutes.")
    seconds = int(minutes) * 60
    enable = operation == "--enable-auto-updates"
    home = Path.home()
    state = home / ".local/share/tixology/updates"
    script = state / "setup.sh"
    runner = state / "check"
    if platform not in ("Darwin", "Linux"):
        raise SystemExit("Automatic updates require launchd or systemd.")
    if enable:
        # Do not persist tokens, the caller's working directory or session variables.
        paths = [p for p in os.get_exec_path() if os.path.isabs(p)]
        env = {"PATH": os.pathsep.join(paths), "TIX_INSTALL_DIR": os.path.abspath(destination),
               "CODEX_HOME": os.path.abspath(os.environ.get("CODEX_HOME") or home / ".codex"),
               "GH_PROMPT_DISABLED": "1"}
        if os.environ.get("TIX_LOCAL_DEVELOPER_ID_SHA1"):
            env["TIX_LOCAL_DEVELOPER_ID_SHA1"] = os.environ["TIX_LOCAL_DEVELOPER_ID_SHA1"]
        exports = "".join(f"export {k}={shlex.quote(v)}\n" for k, v in env.items())
        publish(script, Path(installer).read_bytes())
        source = " --local-repo " + shlex.quote(local_repo) if local_repo else ""
        command = f'exec /bin/bash {shlex.quote(str(script))} --update-if-newer{source} </dev/null\n'
        publish(runner, ("#!/bin/sh\ncd / || exit 1\n" + exports + command).encode(), 0o700)

    if platform == "Darwin":
        label = "org.epiphytic.tix-update"
        domain = f"gui/{os.getuid()}"
        job = home / "Library/LaunchAgents" / (label + ".plist")
        if subprocess.run(["launchctl", "print", domain + "/" + label],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            subprocess.run(["launchctl", "bootout", domain + "/" + label], check=True)
        if enable:
            publish(job, plistlib.dumps(dict(Label=label, StartInterval=seconds,
                                             ProgramArguments=[str(runner)])))
            subprocess.run(["launchctl", "bootstrap", domain, job], check=True)
        else:
            job.unlink(missing_ok=True)
    else:
        units = home / ".config/systemd/user"
        job = units / "tix-update.timer"
        service = units / "tix-update.service"
        ctl = ["systemctl", "--user"]
        if enable:
            publish(service, b"[Service]\nType=oneshot\nExecStart=%h/.local/share/tixology/updates/check\n")
            publish(job, (f"[Timer]\nOnActiveSec={seconds}s\nOnUnitActiveSec={seconds}s\n"
                          "AccuracySec=1s\n[Install]\nWantedBy=timers.target\n").encode())
            subprocess.run([*ctl, "daemon-reload"], check=True)
            subprocess.run([*ctl, "enable", job.name], check=True)
            subprocess.run([*ctl, "restart", job.name], check=True)
        elif job.exists():
            subprocess.run([*ctl, "disable", "--now", job.name], check=True)
            job.unlink()
            service.unlink(missing_ok=True)
            subprocess.run([*ctl, "daemon-reload"], check=True)
    if not enable:
        runner.unlink(missing_ok=True)
        script.unlink(missing_ok=True)
    print(f"Automatic Tix updates every {minutes} minutes." if enable else "Automatic Tix updates disabled.")


if __name__ == "__main__":
    configure(*sys.argv[1:])
PYTHON
            return
            ;;
        --update-if-newer)
            [[ "$#" == 1 ]] || fail "Specify one update operation."
            polling=yes
            ;;
        --protect-codex-hooks)
            [[ "$#" == 1 ]] || fail "Specify one Codex hook operation."
            local scripts
            scripts=$(cd "$(dirname "$0")/integrations/agent-turn/scripts" && pwd -P) ||
                fail "Run --protect-codex-hooks from a verified release checkout."
            python3 -I -B - "$scripts" enable <<'PYTHON'
import runpy
import sys
if sys.version_info < (3, 11):
    sys.exit("Codex hook protection requires Python 3.11 or later.")
sys.path.insert(0, sys.argv.pop(1))
runpy.run_module("codex_hook_marketplace", run_name="__main__", alter_sys=True)
PYTHON
            return
            ;;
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
        --enroll-codex-updates)
            [[ "$#" == 1 ]] || fail "Specify one Codex enrollment operation."
            enroll_codex=yes
            ;;
        '') ;;
        *) fail "Usage: bash setup.sh [--enroll-codex-updates | --protect-codex-hooks | --codex-plugin TIXOLOGY_CHECKOUT [--review-codex-hooks]]" ;;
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

    # Serialize manual and scheduled installs on the destination directory.
    if command -v python3 >/dev/null 2>&1; then
        mkdir -p "$install_dir"
        exec 8<"$install_dir"
        python3 -c 'import fcntl; fcntl.flock(8, fcntl.LOCK_EX | fcntl.LOCK_NB)' ||
            fail "Another installation is running or the directory cannot be locked."
    elif [[ "$polling" == yes ]]; then
        fail "Automatic updates require Python 3."
    fi
    if [[ -n "$local_repo" ]]; then
        install_local
        return
    fi
    command -v gh >/dev/null 2>&1 ||
        fail "Install the current GitHub CLI from https://cli.github.com and run 'gh auth login --hostname $host'."
    tag=$(gh api --hostname "$host" "repos/$repo/releases/latest" --jq .tag_name) ||
        fail "Cannot read the latest release. Check that a release exists and your GitHub CLI credentials can read $repo."
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
        fail "Expected a release tag in vMAJOR.MINOR.PATCH format. Received '$tag'."

    if [[ "$polling" == yes && -x "$install_dir/tix" ]]; then
        local installed decision
        installed=$("$install_dir/tix" --version) || fail "Cannot read the installed version."
        decision=$(python3 -I - "$installed" "$tag" "${CODEX_HOME:-$HOME/.codex}" <<'PYTHON'
import json
from pathlib import Path
import re
import sys

current, tag, home = sys.argv[1:]
if re.fullmatch(r"tix 0[.]0[.]0[+]local[.][a-f0-9]{40}", current):
    print("upgrade")
    sys.exit()
if not re.fullmatch(r"tix [0-9]+[.][0-9]+[.][0-9]+", current):
    sys.exit("Cannot compare the installed version.")
old = tuple(map(int, current[4:].split(".")))
new = tuple(map(int, tag[1:].split(".")))
pending = Path(home) / "tixology-releases/pending.json"
if new < old:
    print("skip")
elif new == old:
    try:
        staged = json.loads(pending.read_bytes()).get("tag") == tag and not pending.with_name("local.json").exists()
    except FileNotFoundError:
        staged = False
    print("skip" if staged else "check-plugin")
else:
    print("upgrade")
PYTHON
        ) || fail "Cannot determine update status."
        # Repair only from a fresh attested download. Never sign the existing file.
        if [[ -n "$local_identity" && "$installed" == "tix ${tag#v}" ]] &&
            ! local_signature check "$install_dir/tix"; then
            decision=upgrade
        fi
        if [[ "$decision" == skip ]] ||
            [[ "$decision" == check-plugin && "$(codex_release_enrollment)" != stage:* ]]; then
            printf 'No newer Tix release available (%s).\n' "$installed"
            return
        fi
    fi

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

    if [[ -n "${TIX_EXPECTED_RELEASE_TAG:-}${TIX_EXPECTED_RELEASE_COMMIT:-}" &&
        ( "${TIX_EXPECTED_RELEASE_TAG:-}" != "$tag" || "${TIX_EXPECTED_RELEASE_COMMIT:-}" != "$object_sha" ) ]]; then
        fail "Latest release $tag ($object_sha) does not match the requested stable publication."
    fi

    if [[ -n "$codex_checkout" ]]; then
        codex_upgrade_preflight
        lock_codex_home
    fi

    [[ ! -d "$install_dir/tix" && ! -d "$install_dir/tixology" ]] ||
        fail "An installation path in $install_dir is a directory. Choose another TIX_INSTALL_DIR."
    # Keep downloads outside the final installation until the plugin guard passes.
    download_stage=$(mktemp -d "${TMPDIR:-/tmp}/.tix-download.XXXXXXXX") ||
        fail "Cannot create a download directory."
    stage=
    trap 'rm -rf -- "$download_stage"; if [[ -n "$stage" ]]; then rm -rf -- "$stage"; fi' EXIT
    trap 'exit 1' HUP INT TERM

    gh release download "$tag" --repo "$host/$repo" --pattern "$asset" --output "$download_stage/$asset" ||
        fail "Cannot download $asset from $tag. Check that the release includes the asset and your credentials can read it."
    # Require the runner environment from a verified signing certificate.
    verify_release_attestation "$download_stage/$asset" ||
        fail "Attestation verification failed for $asset at $tag ($object_sha). Require the release workflow and a verified self-hosted runner."

    if [[ -n "$local_identity" ]]; then
        local_signature sign-download "$download_stage/$asset" ||
            fail "Cannot verify the local signature. Kept the existing installation."
    fi

    if [[ -n "$codex_checkout" ]]; then
        installed_plugin=$(install_codex_plugin "$codex_checkout" "$object_sha") || exit 1
    fi

    install_binary
    if [[ -n "$codex_checkout" ]]; then
        local readiness=0
        codex_readiness yes "$installed_plugin" "$review_codex" 9<&- || readiness=$?
        verify_codex_release "$codex_checkout" "$object_sha" "$installed_plugin" ||
            fail "The CLI is installed, but the marketplace checkout or installed Codex plugin differs from the attested release."
        if [[ "$readiness" != 0 ]]; then
            printf 'tix setup: rerun "bash setup.sh --codex-plugin CHECKOUT" to verify the release again after review.\n' >&2
            return "$readiness"
        fi
    else
        if ! stage_codex_release; then
            codex_readiness no "" no
        fi
    fi
    case ":${PATH:-}:" in
        *":$install_dir:"*) ;;
        *) printf 'Add %s to your PATH to run tix and tixology by name.\n' "$install_dir" ;;
    esac
}

main "$@"
