"""Tix CI release build, native provenance, publication, and verification (MCI-09).

Replaces GitHub Actions release.yml orchestration while keeping GitHub Releases
as the public distribution endpoint. Builds all four CLI targets and the
deterministic agent-turn bundle, verifies signed Tix CI receipts against exact
asset digests, retains an immutable private Tix original even when public export
is withheld, exports a minimal canonical tix-release-approval-v1 statement,
signs annotated Git tags with SSH, and publishes immutably with single-publisher
and partial-failure recovery guarantees.
"""
import argparse
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode, urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from release import RELEASE_TAG  # noqa: E402
from tix_event import unique  # noqa: E402
from tix_shadow import Refused, private, require  # noqa: E402

REPO_RE = re.compile(r"[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*")
OID_RE = re.compile(r"[0-9a-f]{40}")
SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
SHA256_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
ID_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}")
ASSET_DIGEST_LINE_RE = re.compile(
    rb"^ASSET_DIGEST ([A-Za-z0-9_.-]+) (sha256:[0-9a-f]{64}) ([1-9][0-9]*)$",
    re.MULTILINE,
)

PRODUCTION_REPOSITORIES = frozenset({"epiphytic/tixology"})
PRODUCTION_REPOSITORY_ID = 1481722192
TARGETS = (
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-gnu",
)
BUILD_ASSETS = (
    "tix-agent-turn.zip",
    "tix-aarch64-apple-darwin",
    "tix-aarch64-unknown-linux-gnu",
    "tix-x86_64-apple-darwin",
    "tix-x86_64-unknown-linux-gnu",
)
STATEMENT_ASSET = "statement.json"
ALL_PUBLISHED_ASSETS = tuple(sorted((*BUILD_ASSETS, STATEMENT_ASSET)))
APPLE_ARCHIVE = "tix-macos-developer-id.zip"
APPLE_PUBLISHER_ID = 62965078
APPLE_MARKER = "<!-- tixology-apple-attachment-v1 -->"
INTENT_MARKER = "tixology-release-intent-v1"
MAX_ASSET_BYTES = 256 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024

POST_ALLOWLIST = frozenset({"git/tags", "git/refs", "releases"})
UPLOAD_POST_RE = re.compile(r"^releases/[1-9][0-9]*/assets$")
PATCH_RELEASE_RE = re.compile(r"^releases/[1-9][0-9]*$")


def _tix_bin():
    candidate = os.environ.get("TIX_BIN")
    if not candidate:
        raise Refused("native tix binary required (set explicit absolute TIX_BIN)")
    path = Path(candidate)
    if not path.is_absolute():
        raise Refused("TIX_BIN must be an explicit absolute path")
    _trusted_parents(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not (info.st_mode & 0o111):
        raise Refused("TIX_BIN must be a regular executable file")
    if info.st_mode & 0o022:
        raise Refused("TIX_BIN must not be group- or world-writable")
    return str(path)


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _load_json_strict(raw_bytes):
    return json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=unique)


def _sha256_file(path):
    with path.open("rb") as stream:
        return hashlib_file_digest(stream)


def hashlib_file_digest(stream):
    h = sha256()
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


def _trusted_parents(path):
    uid = os.getuid()
    for index, parent in enumerate(path.absolute().parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, uid))
        if info.st_mode & 0o022:
            require(index > 0 and info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX))


def _read_regular(path, limit, *, private_file=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
        if private_file:
            require(info.st_uid == os.getuid() and not (info.st_mode & 0o077))
        data = stream.read(limit + 1)
        require(len(data) == info.st_size)
        after = os.fstat(fd)
        require((after.st_size, after.st_ctime_ns) == (info.st_size, info.st_ctime_ns))
        return data


def _fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def _locked_private_dir(directory):
    directory = Path(directory).absolute()
    private(directory, directory=True)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield directory
    except BlockingIOError as exc:
        raise Refused("state directory is locked by another publisher") from exc
    finally:
        os.close(fd)


def _write_new_synced(path, data, mode=0o600):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)


def _reserve_marker(state_dir, name, payload_bytes):
    marker = state_dir / name
    if marker.exists() or marker.is_symlink():
        existing = _read_regular(marker, 65536, private_file=True)
        require(existing == payload_bytes)
        return False
    fd, tmp_name = tempfile.mkstemp(prefix=f".{name}.tmp-", dir=state_dir)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload_bytes)
            stream.flush()
            os.fsync(fd)
        try:
            os.link(tmp_path, marker)
        except FileExistsError:
            existing = _read_regular(marker, 65536, private_file=True)
            require(existing == payload_bytes)
            return False
        return True
    finally:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass
        _fsync_dir(state_dir)


def _validate_tag(tag):
    require(isinstance(tag, str) and RELEASE_TAG.fullmatch(tag) is not None)


def _validate_oid(value):
    require(isinstance(value, str) and OID_RE.fullmatch(value) is not None)


def _validate_repo(repository, repository_id):
    require(isinstance(repository, str) and REPO_RE.fullmatch(repository) is not None)
    require(type(repository_id) is int and repository_id > 0)


def assert_publication_target(repository, repository_id, *, mode="shadow"):
    """Enforce positive production allowlist and block production targets in shadow mode."""
    _validate_repo(repository, repository_id)
    require(mode in ("shadow", "production"))
    if mode == "production":
        if repository.lower() not in PRODUCTION_REPOSITORIES or repository_id != PRODUCTION_REPOSITORY_ID:
            raise Refused("production mode only allows epiphytic/tixology (id 1481722192)")
    else:
        if repository.lower() in PRODUCTION_REPOSITORIES or repository_id == PRODUCTION_REPOSITORY_ID:
            raise Refused("production publication is forbidden in shadow mode")


def build_target(target, tag, repo_dir, out_dir, *, target_dir=None):
    """Build one locked CLI release binary and verify architecture and version."""
    require(target in TARGETS)
    _validate_tag(tag)
    repo_dir = Path(repo_dir).resolve()
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    version = tag[1:]
    env = dict(os.environ)
    env["TIX_RELEASE_VERSION"] = version
    cmd = [
        "cargo", "build", "--locked", "--release",
        "--manifest-path", str(repo_dir / "crates/cli/Cargo.toml"),
        "--bin", "tix",
        "--target", target,
    ]
    if target_dir is not None:
        cmd.extend(["--target-dir", str(target_dir)])
    else:
        target_dir = repo_dir / "target"
    subprocess.run(cmd, cwd=repo_dir, env=env, check=True)
    built = Path(target_dir) / target / "release/tix"
    asset_name = f"tix-{target}"
    asset_path = out_dir / asset_name
    shutil.copy2(built, asset_path)
    asset_path.chmod(0o755)
    run_version = True
    if target.endswith("-apple-darwin"):
        mac_arch = "arm64" if target.startswith("aarch64-") else "x86_64"
        subprocess.run(["xcrun", "lipo", "-verify_arch", mac_arch, str(asset_path)], check=True)
        if target == "x86_64-apple-darwin":
            probe = subprocess.run(
                ["arch", "-x86_64", "/usr/bin/true"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            run_version = probe.returncode == 0
    if run_version:
        out = subprocess.check_output([str(asset_path), "--version"], text=True).strip()
        require(out == f"tix {version}")
    data_digest = _sha256_file(asset_path)
    return {"name": asset_name, "size": asset_path.stat().st_size, "sha256": f"sha256:{data_digest}"}


def bundle_plugin(tag, commit, repo_dir, out_dir):
    """Build deterministic tix-agent-turn.zip via native `tix ci release bundle-plugin`."""
    _validate_tag(tag)
    _validate_oid(commit)
    repo_dir = Path(repo_dir).resolve()
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "tix-agent-turn.zip"
    if target.exists() or target.is_symlink():
        raise Refused("refusing to overwrite existing plugin archive")
    proc = subprocess.run(
        [
            _tix_bin(), "ci", "release", "bundle-plugin",
            "--tag", tag, "--commit", commit,
            "--repo-dir", str(repo_dir), "--out-dir", str(out_dir),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise Refused("native bundle-plugin failed")
    return {"name": "tix-agent-turn.zip", "size": target.stat().st_size, "sha256": f"sha256:{_sha256_file(target)}"}


def inventory_assets(assets_dir, *, include_statement=False):
    """Return sorted exact inventory for release assets (no symlinks or extras)."""
    assets_dir = Path(assets_dir)
    require(assets_dir.is_dir() and not assets_dir.is_symlink())
    expected_names = set(ALL_PUBLISHED_ASSETS if include_statement else BUILD_ASSETS)
    present = {entry.name: entry for entry in assets_dir.iterdir()}
    require(set(present) == expected_names)
    rows = []
    for name in sorted(expected_names):
        path = present[name]
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        require(0 < info.st_size <= MAX_ASSET_BYTES)
        digest = _sha256_file(path)
        after = path.lstat()
        require((after.st_size, after.st_ctime_ns) == (info.st_size, info.st_ctime_ns))
        rows.append({"name": name, "digest": f"sha256:{digest}", "size": info.st_size})
    return rows


def build_tag_payload(tag, commit, tagger_name, tagger_email, timestamp, message):
    """Build canonical Git annotated tag object payload (without signature)."""
    _validate_tag(tag)
    _validate_oid(commit)
    require(isinstance(tagger_name, str) and tagger_name and "\n" not in tagger_name and "<" not in tagger_name and ">" not in tagger_name)
    require(isinstance(tagger_email, str) and tagger_email and "\n" not in tagger_email and "<" not in tagger_email and ">" not in tagger_email)
    require(type(timestamp) is int and timestamp >= 0)
    require(isinstance(message, str) and message.strip())
    msg = message if message.endswith("\n") else message + "\n"
    text = (
        f"object {commit}\n"
        f"type commit\n"
        f"tag {tag}\n"
        f"tagger {tagger_name} <{tagger_email}> {timestamp} +0000\n"
        f"\n"
        f"{msg}"
    )
    return text.encode("utf-8")


def parse_tag_payload(payload_bytes):
    """Strictly parse object, type, and tag headers from a Git tag payload."""
    require(isinstance(payload_bytes, (bytes, bytearray)))
    raw = bytes(payload_bytes)
    require(b"\n\n" in raw)
    header_bytes, body_bytes = raw.split(b"\n\n", 1)
    require(body_bytes)
    headers = {}
    for line in header_bytes.decode("utf-8").splitlines():
        require(" " in line)
        key, value = line.split(" ", 1)
        require(key not in headers)
        headers[key] = value
    require({"object", "type", "tag", "tagger"} <= set(headers))
    _validate_oid(headers["object"])
    require(headers["type"] == "commit")
    _validate_tag(headers["tag"])
    return headers


def sign_tag_payload(payload_bytes, key_path):
    """Sign canonical Git tag payload bytes with an SSH private key (namespace git)."""
    key_path = Path(key_path).absolute()
    _trusted_parents(key_path)
    private(key_path)
    info = key_path.lstat()
    require(info.st_nlink == 1)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        payload_file = tmp_dir / "tag.payload"
        payload_file.write_bytes(payload_bytes)
        proc = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(key_path), "-n", "git", str(payload_file)],
            capture_output=True,
            timeout=30,
        )
        require(proc.returncode == 0)
        sig_file = tmp_dir / "tag.payload.sig"
        sig_text = sig_file.read_text("ascii")
        require("-----BEGIN SSH SIGNATURE-----" in sig_text and "-----END SSH SIGNATURE-----" in sig_text)
        return sig_text


def verify_tag_signature(payload_bytes, signature_text, allowed_signers_text, expected_tag, expected_commit, principal):
    """Verify SSH signature over exact tag payload and check object/type/tag headers."""
    _validate_tag(expected_tag)
    _validate_oid(expected_commit)
    require(isinstance(principal, str) and principal and "\n" not in principal and "\x00" not in principal)
    require(isinstance(signature_text, str) and "-----BEGIN SSH SIGNATURE-----" in signature_text)
    require(isinstance(allowed_signers_text, str) and allowed_signers_text.strip())
    headers = parse_tag_payload(payload_bytes)
    require(headers["object"] == expected_commit)
    require(headers["type"] == "commit")
    require(headers["tag"] == expected_tag)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        sig_file = tmp_dir / "tag.sig"
        signers_file = tmp_dir / "allowed_signers"
        sig_file.write_text(signature_text, "ascii")
        signers_file.write_text(allowed_signers_text, "utf-8")
        proc = subprocess.run(
            [
                "ssh-keygen", "-Y", "verify",
                "-f", str(signers_file),
                "-I", principal,
                "-n", "git",
                "-s", str(sig_file),
            ],
            input=bytes(payload_bytes),
            capture_output=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise Refused("annotated tag SSH signature verification failed")
    return headers


def _extract_asset_digests_from_log(log_bytes):
    found = {}
    for match in ASSET_DIGEST_LINE_RE.finditer(log_bytes):
        name = match.group(1).decode("ascii")
        digest = match.group(2).decode("ascii")
        size = int(match.group(3).decode("ascii"))
        if name in found:
            require(found[name] == {"name": name, "digest": digest, "size": size})
        found[name] = {"name": name, "digest": digest, "size": size}
    return found


def verify_tix_evidence(evidence_path, assets_dir, tix_cli, origin, profile, *, env=None):
    """Independently verify all required Tix CI runs and build asset digests."""
    evidence_path = Path(evidence_path).absolute()
    private(evidence_path)
    spec = _load_json_strict(_read_regular(evidence_path, MAX_JSON_BYTES, private_file=True))
    require(isinstance(spec, dict))
    required_keys = {"project", "ticket", "revision", "repository", "commit", "tree", "tag", "required_runs"}
    require(set(spec) == required_keys)
    require(ID_RE.fullmatch(spec["project"]) and ID_RE.fullmatch(spec["ticket"]))
    require(type(spec["revision"]) is int and spec["revision"] > 0)
    require(REPO_RE.fullmatch(spec["repository"]))
    _validate_oid(spec["commit"])
    _validate_oid(spec["tree"])
    _validate_tag(spec["tag"])
    runs = spec["required_runs"]
    require(isinstance(runs, list) and runs)

    tix_cli = Path(tix_cli)
    require(tix_cli.is_absolute())
    require(isinstance(origin, str) and origin.startswith(("https://", "http://127.0.0.1:", "http://[::1]:")))
    prefix = [str(tix_cli), "--origin", origin, "--project", spec["project"]]
    if profile:
        prefix.extend(["--profile", profile])
    prefix.append("ci")
    call_env = dict(os.environ if env is None else env)

    asset_inv = {row["name"]: row for row in inventory_assets(assets_dir, include_statement=False)}
    observed_build_assets = {}
    verified_runs = []
    seen_run_ids = set()

    def invoke(*args, raw=False):
        proc = subprocess.run(
            [*prefix, *args],
            env=call_env,
            capture_output=True,
            timeout=120,
        )
        require(proc.returncode == 0)
        if raw:
            require(b"archive is incomplete" not in proc.stderr)
            return proc.stdout
        return _load_json_strict(proc.stdout)

    for entry in runs:
        require(isinstance(entry, dict))
        require(set(entry) <= {"request_id", "run_id", "check_id", "trust", "expected_asset"})
        require({"request_id", "run_id", "check_id", "trust"} <= set(entry))
        for key in ("request_id", "run_id", "check_id"):
            require(ID_RE.fullmatch(entry[key]))
        require(entry["run_id"] not in seen_run_ids)
        seen_run_ids.add(entry["run_id"])
        trust = entry["trust"]
        require(isinstance(trust, dict) and type(trust.get("admitted_at_ms")) is int)
        require(trust["admitted_at_ms"] <= time.time_ns() // 1_000_000)

        ids = [spec["ticket"], entry["request_id"], entry["run_id"]]
        with tempfile.TemporaryDirectory() as tmp:
            trust_file = Path(tmp) / "assignment.json"
            _write_new_synced(trust_file, _encode(trust), 0o600)
            verified = invoke("verify", *ids, "--trust", str(trust_file))
        require(verified["verification"] == "signature_and_assignment")
        run = verified["run"]
        require(run["project"] == spec["project"])
        require(run["ticket"] == spec["ticket"])
        require(run["revision"] == spec["revision"])
        require(run["repository"] == spec["repository"])
        require(run["head"] == spec["commit"])
        require(run["tree"] == spec["tree"])
        require(run["request_id"] == entry["request_id"])
        require(run["run_id"] == entry["run_id"])
        require(run["check"]["kind"] == "command" and run["check"]["check_id"] == entry["check_id"])
        require(run["result_code"] == "passed" and run["archive"]["complete"] is True)
        require(type(run["exit_code"]) is int and run["exit_code"] == 0 and run["signal"] is None)

        server = invoke("inspect", *ids)
        require(server["run"] == run and server["verified_outcome"] == "passed" and server["archive_key_version"] > 0)
        dispatch = invoke("inspect", *ids[:2])["dispatch"]
        require(dispatch["state"] == "passed")
        require(dispatch.get("superseded_at") in (None, 0) and dispatch["state"] != "superseded")
        matched = [row for row in dispatch["checks"] if row["check_id"] == entry["check_id"]]
        require(len(matched) == 1 and matched[0]["state"] == "passed")
        require(matched[0]["run_id"] == entry["run_id"] and matched[0]["attempt"] == run["attempt"])
        require(not matched[0].get("retry_authorized"))

        envelope = invoke("export", *ids)
        raw_log = invoke("logs", *ids, "--raw", raw=True)
        expected_asset = entry.get("expected_asset")
        if expected_asset is not None:
            require(expected_asset in asset_inv)
            digests = _extract_asset_digests_from_log(raw_log)
            require(expected_asset in digests)
            require(digests[expected_asset] == asset_inv[expected_asset])
            require(expected_asset not in observed_build_assets)
            observed_build_assets[expected_asset] = entry["run_id"]

        verified_runs.append({
            "request_id": entry["request_id"],
            "run_id": entry["run_id"],
            "check_id": entry["check_id"],
            "attempt": run["attempt"],
            "expected_asset": expected_asset,
            "envelope": envelope,
            "log_sha256": sha256(raw_log).hexdigest(),
            "archive_key_version": server["archive_key_version"],
        })

    require(set(observed_build_assets) == set(BUILD_ASSETS))
    verified_runs.sort(key=lambda r: (r["request_id"], r["check_id"], r["run_id"]))
    return {
        "format": 1,
        "type": "tix-release-original-v1",
        "project": spec["project"],
        "ticket": spec["ticket"],
        "revision": spec["revision"],
        "repository": spec["repository"],
        "tag": spec["tag"],
        "commit": spec["commit"],
        "tree": spec["tree"],
        "assets": {name: row["digest"].removeprefix("sha256:") for name, row in sorted(asset_inv.items())},
        "asset_sizes": {name: row["size"] for name, row in sorted(asset_inv.items())},
        "runs": verified_runs,
    }


def archive_private_original(archive_dir, original_obj):
    """Write immutable private archive/original atomically before any public export."""
    archive_dir = Path(archive_dir).absolute()
    archive_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _locked_private_dir(archive_dir) as locked:
        payload = _encode(original_obj)
        original_path = locked / "original"
        if original_path.exists() or original_path.is_symlink():
            existing = _read_regular(original_path, MAX_ASSET_BYTES, private_file=True)
            require(existing == payload)
        else:
            with tempfile.TemporaryDirectory(dir=locked) as tmp:
                staged = Path(tmp) / "original"
                _write_new_synced(staged, payload, 0o600)
                os.replace(staged, original_path)
            _fsync_dir(locked)
        return sha256(payload).hexdigest()


def export_public_statement(
    tag, commit, repository, assets_dir, pin_path, out_dir,
    archive_dir, issuer_path, key_path, *, repo_dir=None, withhold=False,
):
    """Export canonical statement.json via native `tix ci release export-statement` and verify."""
    del repo_dir
    _validate_tag(tag)
    _validate_oid(commit)
    require(REPO_RE.fullmatch(repository))
    if withhold:
        raise Refused("public export withheld by operator policy")
    tix = _tix_bin()
    export_cmd = [
        tix, "ci", "release", "export-statement",
        "--tag", tag, "--commit", commit, "--repository", repository,
        "--assets-dir", str(assets_dir), "--pin", str(pin_path),
        "--out-dir", str(out_dir), "--archive-dir", str(archive_dir),
        "--issuer", str(issuer_path), "--key", str(key_path),
    ]
    proc = subprocess.run(export_cmd, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise Refused("release statement export withheld")
    _verify_statement_dir(tag, commit, repository, assets_dir, pin_path, out_dir)
    statement_path = Path(out_dir) / STATEMENT_ASSET
    return {
        "statement_path": str(statement_path),
        "statement_sha256": _sha256_file(statement_path),
        "size": statement_path.stat().st_size,
    }


def _verify_statement_dir(tag, commit, repository, assets_dir, pin_path, statement_dir, *, repo_dir=None):
    del repo_dir
    proc = subprocess.run(
        [
            _tix_bin(), "ci", "release", "verify-statement",
            "--tag", tag, "--commit", commit, "--repository", repository,
            "--assets-dir", str(assets_dir), "--pin", str(pin_path),
            "--statement-dir", str(statement_dir),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise Refused("statement.json failed independent verification")


def _parse_next_link(link_header):
    if not link_header:
        return None
    for part in link_header.split(","):
        segments = [seg.strip() for seg in part.split(";")]
        if len(segments) >= 2 and segments[0].startswith("<") and segments[0].endswith(">"):
            if any(seg == 'rel="next"' for seg in segments[1:]):
                return segments[0][1:-1]
    return None


def _validate_api_base(url):
    parsed = urlparse(url)
    require(parsed.scheme in ("https", "http"))
    require(parsed.hostname is not None)
    if parsed.scheme == "http":
        require(parsed.hostname in ("127.0.0.1", "::1"))
    return parsed


class GitHubReleaseClient:
    """Strict GitHub Releases REST client allowing HTTPS or loopback HTTP only."""

    def __init__(self, repository, token, *, api_base="https://api.github.com", upload_base="https://uploads.github.com"):
        require(REPO_RE.fullmatch(repository))
        require(token is None or (isinstance(token, str) and token and token.isascii() and token.isprintable()))
        self.repository = repository
        self.token = token
        self.api_base = api_base.rstrip("/")
        self.upload_base = upload_base.rstrip("/")
        self._api_parsed = _validate_api_base(self.api_base)
        self._upload_parsed = _validate_api_base(self.upload_base)

    def _connect(self, parsed):
        if parsed.scheme == "https":
            return http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=30)
        return http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=30)

    def _headers(self, content_type="application/json"):
        headers = {
            "User-Agent": "tix-release-publish",
            "Accept": "application/vnd.github+json",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def _request_raw(self, method, parsed_base, path, body=None, content_type="application/json", expected_statuses=(200,)):
        conn = self._connect(parsed_base)
        try:
            conn.request(method, path, body=body, headers=self._headers(content_type))
            resp = conn.getresponse()
            raw = resp.read(MAX_ASSET_BYTES + 1 if method == "GET" else MAX_RESPONSE_BYTES + 1)
            require(resp.status in expected_statuses)
            return resp.status, dict(resp.getheaders()), raw
        finally:
            conn.close()

    def _full_api_path(self, rel_path):
        base_path = self._api_parsed.path.rstrip("/")
        if rel_path == "":
            return f"{base_path}/repos/{self.repository}"
        return f"{base_path}/repos/{self.repository}/{rel_path.lstrip('/')}"

    def get_repo(self):
        _, _, raw = self._request_raw("GET", self._api_parsed, self._full_api_path(""), expected_statuses=(200,))
        return _load_json_strict(raw)

    def get_json(self, rel_path, *, allow_404=False):
        expected = (200, 404) if allow_404 else (200,)
        status, _, raw = self._request_raw("GET", self._api_parsed, self._full_api_path(rel_path), expected_statuses=expected)
        if status == 404:
            return None
        return _load_json_strict(raw)

    def get_paginated(self, rel_path):
        sep = "&" if "?" in rel_path else "?"
        next_path = f"{self._full_api_path(rel_path)}{sep}per_page=100"
        items = []
        seen_pages = set()
        for _ in range(100):
            require(next_path not in seen_pages)
            seen_pages.add(next_path)
            _, headers, raw = self._request_raw("GET", self._api_parsed, next_path, expected_statuses=(200,))
            page = _load_json_strict(raw)
            require(isinstance(page, list))
            items.extend(page)
            link = None
            for k, v in headers.items():
                if k.lower() == "link":
                    link = v
                    break
            next_url = _parse_next_link(link)
            if not next_url:
                return items
            parsed = urlparse(next_url)
            require(parsed.scheme == self._api_parsed.scheme and parsed.netloc == self._api_parsed.netloc)
            next_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        raise Refused("pagination limit exceeded")

    def post_json(self, rel_path, body):
        clean = rel_path.lstrip("/")
        if clean not in POST_ALLOWLIST:
            raise Refused(f"POST path not allowlisted: {clean}")
        _, _, raw = self._request_raw(
            "POST", self._api_parsed, self._full_api_path(clean),
            body=_encode(body), content_type="application/json",
            expected_statuses=(200, 201),
        )
        return _load_json_strict(raw)

    def patch_release(self, release_id, body):
        require(type(release_id) is int and release_id > 0)
        clean = f"releases/{release_id}"
        require(PATCH_RELEASE_RE.fullmatch(clean) is not None)
        require(body == {"draft": False, "make_latest": "legacy"})
        _, _, raw = self._request_raw(
            "PATCH", self._api_parsed, self._full_api_path(clean),
            body=_encode(body), content_type="application/json",
            expected_statuses=(200,),
        )
        return _load_json_strict(raw)

    def upload_asset(self, release_id, asset_name, asset_path):
        require(type(release_id) is int and release_id > 0)
        clean = f"releases/{release_id}/assets"
        require(UPLOAD_POST_RE.fullmatch(clean) is not None)
        require(asset_name in ALL_PUBLISHED_ASSETS)
        data = _read_regular(Path(asset_path), MAX_ASSET_BYTES)
        base_path = self._upload_parsed.path.rstrip("/")
        query = urlencode({"name": asset_name})
        path = f"{base_path}/repos/{self.repository}/{clean}?{query}"
        content_type = "application/json" if asset_name == STATEMENT_ASSET else "application/octet-stream"
        _, _, raw = self._request_raw(
            "POST", self._upload_parsed, path,
            body=data, content_type=content_type,
            expected_statuses=(201,),
        )
        return _load_json_strict(raw)

    def _stream_asset_to_file(self, resp, dest_path):
        total = 0
        with Path(dest_path).open("xb") as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                require(total <= MAX_ASSET_BYTES)
                out.write(chunk)
        require(total > 0)

    def _validate_asset_redirect(self, location):
        require(isinstance(location, str) and location and "\r" not in location and "\n" not in location)
        parsed = urlparse(location)
        require(parsed.hostname is not None and not parsed.username and not parsed.password)
        if parsed.scheme == "https":
            return parsed
        if parsed.scheme == "http" and self._api_parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1"):
            return parsed
        raise Refused(f"refusing asset redirect to {parsed.scheme}://{parsed.hostname}")

    def download_asset(self, asset_id, dest_path):
        require(type(asset_id) is int and asset_id > 0)
        redirect_location = None
        conn = self._connect(self._api_parsed)
        try:
            headers = {
                "User-Agent": "tix-release-publish",
                "Accept": "application/octet-stream",
            }
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            conn.request("GET", self._full_api_path(f"releases/assets/{asset_id}"), headers=headers)
            resp = conn.getresponse()
            if resp.status == 200:
                self._stream_asset_to_file(resp, dest_path)
                return
            require(resp.status == 302)
            redirect_location = resp.getheader("Location")
        finally:
            conn.close()

        target = self._validate_asset_redirect(redirect_location)
        target_path = (target.path or "/") + (f"?{target.query}" if target.query else "")
        conn2 = self._connect(target)
        try:
            # Never forward the GitHub API Authorization header to the asset host.
            conn2.request("GET", target_path, headers={
                "User-Agent": "tix-release-publish",
                "Accept": "application/octet-stream",
            })
            resp2 = conn2.getresponse()
            require(resp2.status == 200)
            self._stream_asset_to_file(resp2, dest_path)
        finally:
            conn2.close()


def _build_release_body(notes_text, pull, statement_sha256, expected_inventory):
    intent_json = json.dumps(expected_inventory, sort_keys=True, separators=(",", ":"))
    parts = [
        notes_text.rstrip("\n"),
        f"Release PR #{pull} · Native Tix statement sha256:{statement_sha256}",
        APPLE_MARKER,
        f"<!-- {INTENT_MARKER}\n{intent_json}\n-->",
    ]
    return "\n\n".join(parts)


def _check_matching_assets(observed, expected_inventory, *, complete, allow_apple=False):
    require(isinstance(observed, list))
    names = [item.get("name") for item in observed]
    require(len(names) == len(set(names)))
    filtered = []
    apple_seen = 0
    for item in observed:
        require(isinstance(item, dict))
        if allow_apple and item.get("name") == APPLE_ARCHIVE:
            apple_seen += 1
            require(apple_seen <= 1)
            uploader = item.get("uploader") or {}
            require(uploader.get("id") == APPLE_PUBLISHER_ID)
            require(item.get("state") == "uploaded")
            require(type(item.get("size")) is int and item["size"] > 0)
            require(isinstance(item.get("digest"), str) and SHA256_DIGEST_RE.fullmatch(item["digest"]))
            continue
        filtered.append(item)
    expected_map = {row["name"]: row for row in expected_inventory}
    for item in filtered:
        name = item.get("name")
        require(name in expected_map)
        exp = expected_map[name]
        require(item.get("state") == "uploaded")
        require(item.get("digest") == exp["digest"])
        require(item.get("size") == exp["size"])
    if complete:
        require(len(filtered) == len(expected_map))
    return filtered


def _read_exact_tag_ref(client, tag):
    ref_name = f"refs/tags/{tag}"
    matches = client.get_json(f"git/matching-refs/tags/{tag}")
    require(isinstance(matches, list))
    exact = [row for row in matches if row.get("ref") == ref_name]
    require(len(exact) <= 1)
    return exact[0] if exact else None


def _verify_tag_object(tag_obj, tag, commit, allowed_signers_text, principal):
    require(isinstance(tag_obj, dict))
    if "tag" in tag_obj:
        require(tag_obj.get("tag") == tag)
    target = tag_obj.get("object") or {}
    require(target.get("type") == "commit" and target.get("sha") == commit)
    verification = tag_obj.get("verification") or {}
    payload = verification.get("payload")
    signature = verification.get("signature")
    require(isinstance(payload, str) and isinstance(signature, str))
    verify_tag_signature(
        payload.encode("utf-8"),
        signature,
        allowed_signers_text,
        tag,
        commit,
        principal,
    )
    tag_sha = tag_obj.get("sha")
    _validate_oid(tag_sha)
    return tag_sha


def _verify_remote_signed_tag(client, ref_obj, tag, commit, allowed_signers_text, principal):
    require(isinstance(ref_obj, dict))
    obj = ref_obj.get("object") or {}
    if obj.get("type") != "tag":
        raise Refused("release tag must be a signed annotated tag object")
    tag_sha = obj.get("sha")
    _validate_oid(tag_sha)
    tag_obj = client.get_json(f"git/tags/{tag_sha}")
    returned_sha = _verify_tag_object(tag_obj, tag, commit, allowed_signers_text, principal)
    require(returned_sha == tag_sha)
    return tag_sha


def _check_release_identity(release, tag, commit, release_id, draft, expected_publisher_id, expected_publisher_login, intent_body):
    require(isinstance(release, dict))
    require(release.get("id") == release_id)
    require(release.get("tag_name") == tag and release.get("name") == tag)
    require(release.get("target_commitish") == commit)
    author = release.get("author") or {}
    require(author.get("id") == expected_publisher_id and author.get("login") == expected_publisher_login)
    require(release.get("draft") is draft and release.get("prerelease") is False)
    require(release.get("body") == intent_body)


def publish_release(
    *,
    repository,
    repository_id,
    tag,
    commit,
    pull,
    notes_path,
    assets_dir,
    statement_dir,
    pin_path,
    state_dir,
    client,
    expected_publisher_id,
    expected_publisher_login,
    tag_key_path,
    allowed_signers_path,
    tag_principal,
    tagger_name="Tix Release Bot",
    tagger_email="release@tixology.invalid",
    tag_timestamp=None,
    mode="shadow",
    repo_dir=None,
    interrupt_after=None,
):
    """Publish one immutable signed release with retry and single-publisher enforcement."""
    assert_publication_target(repository, repository_id, mode=mode)
    _validate_tag(tag)
    _validate_oid(commit)
    require(type(pull) is int and pull > 0)
    require(type(expected_publisher_id) is int and expected_publisher_id > 0)
    require(isinstance(expected_publisher_login, str) and expected_publisher_login)

    with _locked_private_dir(state_dir) as locked:
        # Independently verify statement.json against the 5 build assets BEFORE any network call.
        _verify_statement_dir(tag, commit, repository, assets_dir, pin_path, statement_dir, repo_dir=repo_dir)
        build_inv = inventory_assets(assets_dir, include_statement=False)
        stmt_path = Path(statement_dir) / STATEMENT_ASSET
        stmt_sha = _sha256_file(stmt_path)
        stmt_size = stmt_path.stat().st_size
        expected_inventory = sorted(
            [*build_inv, {"name": STATEMENT_ASSET, "digest": f"sha256:{stmt_sha}", "size": stmt_size}],
            key=lambda row: row["name"],
        )
        asset_paths = {row["name"]: Path(assets_dir) / row["name"] for row in build_inv}
        asset_paths[STATEMENT_ASSET] = stmt_path

        notes_text = _read_regular(Path(notes_path), MAX_JSON_BYTES).decode("utf-8")
        intent_body = _build_release_body(notes_text, pull, stmt_sha, expected_inventory)
        allowed_signers_text = Path(allowed_signers_path).read_text("utf-8")

        repo_meta = client.get_repo()
        require(repo_meta.get("id") == repository_id and repo_meta.get("full_name") == repository)

        # Step 1: Signed annotated tag.
        tag_marker_data = _encode({"tag": tag, "commit": commit, "repository": repository})
        tag_marker_name = "tag-" + sha256(tag_marker_data).hexdigest()[:24]
        ref_obj = _read_exact_tag_ref(client, tag)
        if ref_obj is None:
            if not _reserve_marker(locked, tag_marker_name, tag_marker_data):
                raise Refused("tag creation reservation already exists; reconcile remote refs before retrying")
            ts = int(time.time()) if tag_timestamp is None else tag_timestamp
            message = f"Release {tag}"
            payload = build_tag_payload(tag, commit, tagger_name, tagger_email, ts, message)
            signature = sign_tag_payload(payload, tag_key_path)
            created_tag = client.post_json("git/tags", {
                "tag": tag,
                "message": f"{message}\n{signature}",
                "object": commit,
                "type": "commit",
                "tagger": {
                    "name": tagger_name,
                    "email": tagger_email,
                    "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)),
                },
            })
            # Verify the returned tag object signature BEFORE creating refs/tags/<tag>.
            tag_sha = _verify_tag_object(created_tag, tag, commit, allowed_signers_text, tag_principal)
            client.post_json("git/refs", {"ref": f"refs/tags/{tag}", "sha": tag_sha})
            if interrupt_after == "tag":
                raise Refused("injected interruption after tag")
            ref_obj = _read_exact_tag_ref(client, tag)
        require(ref_obj is not None)
        tag_sha = _verify_remote_signed_tag(client, ref_obj, tag, commit, allowed_signers_text, tag_principal)

        # Step 2: Draft release creation or lookup.
        all_releases = client.get_paginated("releases")
        matching = [rel for rel in all_releases if rel.get("tag_name") == tag]
        require(len(matching) <= 1)
        if not matching:
            draft_marker_data = _encode({"tag": tag, "commit": commit, "intent_sha256": sha256(intent_body.encode("utf-8")).hexdigest()})
            draft_marker_name = "draft-" + sha256(draft_marker_data).hexdigest()[:24]
            if not _reserve_marker(locked, draft_marker_name, draft_marker_data):
                raise Refused("draft release reservation already exists; reconcile remote releases before retrying")
            release = client.post_json("releases", {
                "tag_name": tag,
                "name": tag,
                "target_commitish": commit,
                "draft": True,
                "prerelease": False,
                "body": intent_body,
            })
            if interrupt_after == "draft":
                raise Refused("injected interruption after draft")
        else:
            release = matching[0]

        release_id = release.get("id")
        require(type(release_id) is int and release_id > 0)

        # Step 3: Already-published idempotency check.
        if release.get("draft") is False:
            _check_release_identity(
                release, tag, commit, release_id, False,
                expected_publisher_id, expected_publisher_login, intent_body,
            )
            observed = client.get_paginated(f"releases/{release_id}/assets")
            _check_matching_assets(observed, expected_inventory, complete=True, allow_apple=True)
            return {
                "status": "already_published",
                "tag": tag,
                "tag_sha": tag_sha,
                "commit": commit,
                "release_id": release_id,
                "html_url": release.get("html_url"),
                "statement_sha256": stmt_sha,
            }

        # Step 4: Draft verification & partial-recovery asset uploads.
        _check_release_identity(
            release, tag, commit, release_id, True,
            expected_publisher_id, expected_publisher_login, intent_body,
        )
        observed = client.get_paginated(f"releases/{release_id}/assets")
        _check_matching_assets(observed, expected_inventory, complete=False, allow_apple=False)
        existing_names = {item["name"] for item in observed}
        uploaded_count = 0
        for row in expected_inventory:
            name = row["name"]
            if name in existing_names:
                continue
            client.upload_asset(release_id, name, asset_paths[name])
            uploaded_count += 1
            if isinstance(interrupt_after, str) and interrupt_after == f"upload:{uploaded_count}":
                raise Refused(f"injected interruption after upload {uploaded_count}")

        observed = client.get_paginated(f"releases/{release_id}/assets")
        _check_matching_assets(observed, expected_inventory, complete=True, allow_apple=False)
        ref_obj = _read_exact_tag_ref(client, tag)
        require(ref_obj is not None)
        _verify_remote_signed_tag(client, ref_obj, tag, commit, allowed_signers_text, tag_principal)
        draft_check = client.get_json(f"releases/{release_id}")
        _check_release_identity(
            draft_check, tag, commit, release_id, True,
            expected_publisher_id, expected_publisher_login, intent_body,
        )

        # Step 5: Publish transition & readback.
        pub_marker_data = _encode({"tag": tag, "commit": commit, "release_id": release_id, "statement_sha256": stmt_sha})
        pub_marker_name = "publish-" + sha256(pub_marker_data).hexdigest()[:24]
        if not _reserve_marker(locked, pub_marker_name, pub_marker_data):
            raise Refused("publish reservation already exists; reconcile remote release state before retrying")
        client.patch_release(release_id, {"draft": False, "make_latest": "legacy"})
        if interrupt_after == "publish":
            raise Refused("injected interruption after publish")

        published = client.get_json(f"releases/{release_id}")
        _check_release_identity(
            published, tag, commit, release_id, False,
            expected_publisher_id, expected_publisher_login, intent_body,
        )
        observed = client.get_paginated(f"releases/{release_id}/assets")
        _check_matching_assets(observed, expected_inventory, complete=True, allow_apple=False)
        ref_obj = _read_exact_tag_ref(client, tag)
        require(ref_obj is not None)
        tag_sha = _verify_remote_signed_tag(client, ref_obj, tag, commit, allowed_signers_text, tag_principal)
        return {
            "status": "published",
            "tag": tag,
            "tag_sha": tag_sha,
            "commit": commit,
            "release_id": release_id,
            "html_url": published.get("html_url"),
            "statement_sha256": stmt_sha,
            "assets": expected_inventory,
        }


def verify_release(
    *,
    repository,
    repository_id,
    tag,
    commit,
    pin_path,
    allowed_signers_path,
    tag_principal,
    expected_publisher_id,
    expected_publisher_login,
    client,
    tix_archive_dir=None,
    repo_dir=None,
):
    """Independently verify published release publicly and optionally cross-check private Tix archive."""
    _validate_repo(repository, repository_id)
    _validate_tag(tag)
    _validate_oid(commit)
    repo_meta = client.get_repo()
    require(repo_meta.get("id") == repository_id and repo_meta.get("full_name") == repository)

    allowed_signers_text = Path(allowed_signers_path).read_text("utf-8")
    ref_obj = _read_exact_tag_ref(client, tag)
    require(ref_obj is not None)
    tag_sha = _verify_remote_signed_tag(client, ref_obj, tag, commit, allowed_signers_text, tag_principal)

    all_releases = client.get_paginated("releases")
    matching = [rel for rel in all_releases if rel.get("tag_name") == tag]
    require(len(matching) == 1)
    release = matching[0]
    require(release.get("draft") is False and release.get("prerelease") is False)
    require(release.get("target_commitish") == commit and release.get("name") == tag)
    author = release.get("author") or {}
    require(author.get("id") == expected_publisher_id and author.get("login") == expected_publisher_login)

    assets = client.get_paginated(f"releases/{release['id']}/assets")
    by_name = {item.get("name"): item for item in assets}
    require(len(by_name) == len(assets))
    allowed_set = set(ALL_PUBLISHED_ASSETS)
    require(set(by_name) - {APPLE_ARCHIVE} == allowed_set)
    if APPLE_ARCHIVE in by_name:
        apple = by_name[APPLE_ARCHIVE]
        require((apple.get("uploader") or {}).get("id") == APPLE_PUBLISHER_ID)
        require(apple.get("state") == "uploaded" and type(apple.get("size")) is int and apple["size"] > 0)
        require(isinstance(apple.get("digest"), str) and SHA256_DIGEST_RE.fullmatch(apple["digest"]))

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        dl_assets = tmp_dir / "assets"
        dl_stmt = tmp_dir / "statement"
        dl_assets.mkdir()
        dl_stmt.mkdir()
        downloaded_digests = {}
        for name in ALL_PUBLISHED_ASSETS:
            item = by_name[name]
            require(item.get("state") == "uploaded")
            dest = (dl_stmt / name) if name == STATEMENT_ASSET else (dl_assets / name)
            client.download_asset(item["id"], dest)
            actual_size = dest.stat().st_size
            actual_digest = f"sha256:{_sha256_file(dest)}"
            require(actual_size == item.get("size"))
            require(actual_digest == item.get("digest"))
            downloaded_digests[name] = actual_digest

        _verify_statement_dir(tag, commit, repository, dl_assets, pin_path, dl_stmt, repo_dir=repo_dir)
        stmt_bytes = (dl_stmt / STATEMENT_ASSET).read_bytes()
        stmt_env = _load_json_strict(stmt_bytes)
        stmt_obj = stmt_env["statement"]
        require(stmt_obj["repository"] == repository and stmt_obj["tag"] == tag and stmt_obj["commit"] == commit)
        for name in BUILD_ASSETS:
            require(f"sha256:{stmt_obj['sha256'][name]}" == downloaded_digests[name])

        cross_checked = False
        if tix_archive_dir is not None:
            archive = Path(tix_archive_dir).absolute()
            private(archive, directory=True)
            original_raw = _read_regular(archive / "original", MAX_ASSET_BYTES, private_file=True)
            audit_raw = _read_regular(archive / f"{tag}.audit", 4096, private_file=True)
            original_sha = sha256(original_raw).hexdigest()
            stmt_sha = sha256(stmt_bytes).hexdigest()
            audit = _load_json_strict(audit_raw)
            require(audit["authorization"]["original_sha256"] == original_sha)
            require(audit["public_sha256"] == stmt_sha)
            require(audit["authorization"]["statement"] == stmt_obj)
            original = _load_json_strict(original_raw)
            require(original["repository"] == repository and original["tag"] == tag and original["commit"] == commit)
            for name in BUILD_ASSETS:
                require(f"sha256:{original['assets'][name]}" == downloaded_digests[name])
            cross_checked = True

    return {
        "status": "verified",
        "repository": repository,
        "tag": tag,
        "tag_sha": tag_sha,
        "commit": commit,
        "digests": downloaded_digests,
        "cross_checked_private_archive": cross_checked,
    }


def _self_check(mode):
    base = SCRIPT_DIR.parents[1]
    if mode == "select":
        bundle = base / ".github/scripts/fixtures/phase-v1.36.0.bundle"
        evidence_path = base / ".github/scripts/fixtures/phase-v1.36.0.json"
        head_path = base / ".github/scripts/fixtures/phase-v1.36.0-head.txt"
        require(bundle.is_file() and evidence_path.is_file() and head_path.is_file())
        evidence = _load_json_strict(evidence_path.read_bytes())
        expected_prev_tag = evidence["previous"]["tag"]
        expected_prev_commit = evidence["previous"]["commit"]
        head_text = head_path.read_text("utf-8")
        require(evidence["pull"]["head"]["tree"] in head_text)
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp) / "repo"
            subprocess.run(
                ["git", "clone", "--quiet", str(bundle), str(clone_dir)],
                check=True,
                capture_output=True,
                timeout=60,
            )
            resolved = subprocess.check_output(
                ["git", "-C", str(clone_dir), "rev-parse", f"refs/tags/{expected_prev_tag}^{{commit}}"],
                text=True,
            ).strip()
            require(resolved == expected_prev_commit)
            return {
                "mode": "select",
                "status": "passed",
                "previous_tag": expected_prev_tag,
                "previous_commit": expected_prev_commit,
            }
    if mode == "publish":
        blocked = False
        try:
            assert_publication_target("Epiphytic/tixology", PRODUCTION_REPOSITORY_ID, mode="shadow")
        except Refused:
            blocked = True
        require(blocked)
        commit = "a" * 40
        tag = "v1.52.0"
        payload = build_tag_payload(tag, commit, "Self Check", "self@example.invalid", 1798000000, f"Release {tag}")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp).resolve()
            tmp_dir.chmod(0o700)
            key = tmp_dir / "tag_key"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "self-check", "-f", str(key)],
                check=True,
                capture_output=True,
                timeout=30,
            )
            key.chmod(0o600)
            pub = (tmp_dir / "tag_key.pub").read_text("utf-8").strip()
            allowed = f"self-check {pub}\n"
            sig = sign_tag_payload(payload, key)
            verify_tag_signature(payload, sig, allowed, tag, commit, "self-check")
            tampered = False
            try:
                verify_tag_signature(payload, sig, allowed, tag, "b" * 40, "self-check")
            except Refused:
                tampered = True
            require(tampered)
        expected_inv = [{"digest": "sha256:" + "0" * 64, "name": name, "size": 1} for name in ALL_PUBLISHED_ASSETS]
        body = _build_release_body("# Notes\n", 1, "1" * 64, expected_inv)
        require(APPLE_MARKER in body and INTENT_MARKER in body)
        return {"mode": "publish", "status": "passed", "production_guard": True, "ssh_tag_roundtrip": True}
    raise Refused("unknown self-check mode")


def _build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build-target")
    p_build.add_argument("--target", required=True, choices=TARGETS)
    p_build.add_argument("--tag", required=True)
    p_build.add_argument("--repo-dir", type=Path, required=True)
    p_build.add_argument("--out-dir", type=Path, required=True)
    p_build.add_argument("--target-dir", type=Path)

    p_bundle = sub.add_parser("bundle-plugin")
    p_bundle.add_argument("--tag", required=True)
    p_bundle.add_argument("--commit", required=True)
    p_bundle.add_argument("--repo-dir", type=Path, required=True)
    p_bundle.add_argument("--out-dir", type=Path, required=True)

    p_arch = sub.add_parser("archive-evidence")
    p_arch.add_argument("--evidence", type=Path, required=True)
    p_arch.add_argument("--assets-dir", type=Path, required=True)
    p_arch.add_argument("--archive-dir", type=Path, required=True)
    p_arch.add_argument("--tix", type=Path, required=True)
    p_arch.add_argument("--origin", required=True)
    p_arch.add_argument("--profile")

    p_exp = sub.add_parser("export-statement")
    p_exp.add_argument("--tag", required=True)
    p_exp.add_argument("--commit", required=True)
    p_exp.add_argument("--repository", required=True)
    p_exp.add_argument("--assets-dir", type=Path, required=True)
    p_exp.add_argument("--pin", type=Path, required=True)
    p_exp.add_argument("--out-dir", type=Path, required=True)
    p_exp.add_argument("--archive-dir", type=Path, required=True)
    p_exp.add_argument("--issuer", type=Path, required=True)
    p_exp.add_argument("--key", type=Path, required=True)
    p_exp.add_argument("--withhold-public-export", action="store_true")

    p_pub = sub.add_parser("publish")
    p_pub.add_argument("--repository", required=True)
    p_pub.add_argument("--repository-id", type=int, required=True)
    p_pub.add_argument("--tag", required=True)
    p_pub.add_argument("--commit", required=True)
    p_pub.add_argument("--pull", type=int, required=True)
    p_pub.add_argument("--notes", type=Path, required=True)
    p_pub.add_argument("--assets-dir", type=Path, required=True)
    p_pub.add_argument("--statement-dir", type=Path, required=True)
    p_pub.add_argument("--pin", type=Path, required=True)
    p_pub.add_argument("--state-dir", type=Path, required=True)
    p_pub.add_argument("--token-file", type=Path, required=True)
    p_pub.add_argument("--api-base", default="https://api.github.com")
    p_pub.add_argument("--upload-base", default="https://uploads.github.com")
    p_pub.add_argument("--publisher-id", type=int, required=True)
    p_pub.add_argument("--publisher-login", required=True)
    p_pub.add_argument("--tag-key", type=Path, required=True)
    p_pub.add_argument("--allowed-signers", type=Path, required=True)
    p_pub.add_argument("--tag-principal", required=True)
    p_pub.add_argument("--mode", default="shadow", choices=("shadow", "production"))

    p_ver = sub.add_parser("verify-release")
    p_ver.add_argument("--repository", required=True)
    p_ver.add_argument("--repository-id", type=int, required=True)
    p_ver.add_argument("--tag", required=True)
    p_ver.add_argument("--commit", required=True)
    p_ver.add_argument("--pin", type=Path, required=True)
    p_ver.add_argument("--allowed-signers", type=Path, required=True)
    p_ver.add_argument("--tag-principal", required=True)
    p_ver.add_argument("--publisher-id", type=int, required=True)
    p_ver.add_argument("--publisher-login", required=True)
    p_ver.add_argument("--token-file", type=Path)
    p_ver.add_argument("--api-base", default="https://api.github.com")
    p_ver.add_argument("--tix-archive", type=Path)

    p_sc = sub.add_parser("self-check")
    p_sc.add_argument("--mode", required=True, choices=("select", "publish"))
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    if args.command == "build-target":
        result = build_target(args.target, args.tag, args.repo_dir, args.out_dir, target_dir=args.target_dir)
    elif args.command == "bundle-plugin":
        result = bundle_plugin(args.tag, args.commit, args.repo_dir, args.out_dir)
    elif args.command == "archive-evidence":
        original = verify_tix_evidence(args.evidence, args.assets_dir, args.tix, args.origin, args.profile)
        digest = archive_private_original(args.archive_dir, original)
        result = {"status": "archived", "original_sha256": digest, "runs": len(original["runs"])}
    elif args.command == "export-statement":
        result = export_public_statement(
            args.tag, args.commit, args.repository, args.assets_dir, args.pin, args.out_dir,
            args.archive_dir, args.issuer, args.key, withhold=args.withhold_public_export,
        )
    elif args.command == "publish":
        assert_publication_target(args.repository, args.repository_id, mode=args.mode)
        token = _read_regular(args.token_file.absolute(), 4096, private_file=True).decode("utf-8").strip()
        client = GitHubReleaseClient(args.repository, token, api_base=args.api_base, upload_base=args.upload_base)
        result = publish_release(
            repository=args.repository,
            repository_id=args.repository_id,
            tag=args.tag,
            commit=args.commit,
            pull=args.pull,
            notes_path=args.notes,
            assets_dir=args.assets_dir,
            statement_dir=args.statement_dir,
            pin_path=args.pin,
            state_dir=args.state_dir,
            client=client,
            expected_publisher_id=args.publisher_id,
            expected_publisher_login=args.publisher_login,
            tag_key_path=args.tag_key,
            allowed_signers_path=args.allowed_signers,
            tag_principal=args.tag_principal,
            mode=args.mode,
        )
    elif args.command == "verify-release":
        token = None
        if args.token_file is not None:
            token = _read_regular(args.token_file.absolute(), 4096, private_file=True).decode("utf-8").strip()
        client = GitHubReleaseClient(args.repository, token, api_base=args.api_base)
        result = verify_release(
            repository=args.repository,
            repository_id=args.repository_id,
            tag=args.tag,
            commit=args.commit,
            pin_path=args.pin,
            allowed_signers_path=args.allowed_signers,
            tag_principal=args.tag_principal,
            expected_publisher_id=args.publisher_id,
            expected_publisher_login=args.publisher_login,
            client=client,
            tix_archive_dir=args.tix_archive,
        )
    elif args.command == "self-check":
        result = _self_check(args.mode)
    else:
        raise Refused("unknown command")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (Refused, ValueError, KeyError, TypeError, OSError, http.client.HTTPException, subprocess.SubprocessError):
        sys.exit("Tix release publication or verification refused.")
