"""Unit, conversion, loopback GitHub, and setup.sh trust tests for MCI-09."""
import base64
import calendar
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs, urlparse

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    HAS_CRYPTOGRAPHY = True
except ImportError:
    Ed25519PrivateKey = None
    HAS_CRYPTOGRAPHY = False

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
GH_SCRIPTS = REPO_ROOT / ".github/scripts"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(GH_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(GH_SCRIPTS))

import tix_release_publish as pub  # noqa: E402
from tix_shadow import Refused  # noqa: E402

WORKFLOW_PATH = ".github/workflows/release.yml"


def _resolve_tix_bin():
    candidates = []
    if os.environ.get("TIXOLOGY_TEST_TIX_BIN"):
        candidates.append(Path(os.environ["TIXOLOGY_TEST_TIX_BIN"]))
    if os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(os.environ["CARGO_TARGET_DIR"]) / "debug" / "tix")
    candidates.append(REPO_ROOT / "crates" / "cli" / "target" / "debug" / "tix")
    for cand in candidates:
        resolved = cand.resolve()
        if resolved.is_file() and os.access(resolved, os.X_OK):
            return resolved
    raise RuntimeError(f"Could not find executable tix binary in: {[str(c) for c in candidates]}")


def setUpModule():
    if not os.environ.get("TIX_BIN"):
        os.environ["TIX_BIN"] = str(_resolve_tix_bin())

DISP_REPO = "disposable-org/tixology-rehearsal"
DISP_REPO_ID = 999001
BOT_ID = 777001
BOT_LOGIN = "tix-release[bot]"
TAG = "v1.52.0"
COMMIT = "a" * 40


def _enc(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def _write_private(path, data, mode=0o600):
    path = Path(path)
    path.write_bytes(data)
    path.chmod(mode)


def _gen_ssh_key(directory, name="tag_key", principal="release-signer"):
    key = Path(directory) / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", principal, "-f", str(key)],
        check=True,
        capture_output=True,
        timeout=30,
    )
    key.chmod(0o600)
    pub_line = (Path(directory) / f"{name}.pub").read_text("utf-8").strip()
    signers = Path(directory) / f"{name}.allowed_signers"
    signers.write_text(f"{principal} {pub_line}\n", "utf-8")
    signers.chmod(0o600)
    return key, signers, principal, f"{principal} {pub_line}"


class LoopbackGitHubState:
    """In-memory disposable GitHub Releases state served over 127.0.0.1."""

    def __init__(self, repository=DISP_REPO, repository_id=DISP_REPO_ID,
                 author_id=BOT_ID, author_login=BOT_LOGIN):
        self.lock = threading.Lock()
        self.repository = repository
        self.repository_id = repository_id
        self.author_id = author_id
        self.author_login = author_login
        self.tags = {}        # tag_sha -> tag_obj
        self.refs = {}        # refs/tags/<tag> -> {"ref": ..., "object": {"type": ..., "sha": ...}}
        self.releases = []    # list of release dicts (without embedded assets)
        self.assets = {}      # release_id -> list of asset dicts
        self.blobs = {}       # asset_id -> bytes
        self.next_release_id = 10
        self.next_asset_id = 100
        self.request_count = 0
        self.writes = []
        self.tag_post_bodies = []
        self.download_auth_headers = []
        self.drop_verification_in_tag_response = False

    def add_lightweight_tag(self, tag, commit):
        with self.lock:
            self.refs[f"refs/tags/{tag}"] = {
                "ref": f"refs/tags/{tag}",
                "object": {"type": "commit", "sha": commit},
            }

    def set_author(self, author_id, author_login):
        with self.lock:
            self.author_id = author_id
            self.author_login = author_login
            for rel in self.releases:
                rel["author"] = {"id": author_id, "login": author_login}

    def attach_apple(self, release_id, uploader_id=pub.APPLE_PUBLISHER_ID, data=b"apple-zip"):
        with self.lock:
            aid = self.next_asset_id
            self.next_asset_id += 1
            self.blobs[aid] = data
            self.assets.setdefault(release_id, []).append({
                "id": aid,
                "name": pub.APPLE_ARCHIVE,
                "state": "uploaded",
                "size": len(data),
                "digest": f"sha256:{sha256(data).hexdigest()}",
                "uploader": {"id": uploader_id},
            })


def start_loopback_github(state):
    """Start a ThreadingHTTPServer bound to 127.0.0.1:0 and return (server, base_url)."""
    prefix = f"/repos/{state.repository}"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send_json(self, status, obj, headers=None):
            data = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _read_body(self):
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            with state.lock:
                state.request_count += 1
                if path == prefix:
                    return self._send_json(200, {
                        "id": state.repository_id,
                        "full_name": state.repository,
                    })
                if path.startswith(prefix + "/git/matching-refs/tags/"):
                    tag = path[len(prefix + "/git/matching-refs/tags/"):]
                    ref = f"refs/tags/{tag}"
                    rows = [state.refs[ref]] if ref in state.refs else []
                    return self._send_json(200, rows)
                if path.startswith(prefix + "/git/ref/tags/"):
                    tag = path[len(prefix + "/git/ref/tags/"):]
                    ref = f"refs/tags/{tag}"
                    if ref not in state.refs:
                        return self._send_json(404, {"message": "not found"})
                    return self._send_json(200, state.refs[ref])
                if path.startswith(prefix + "/git/tags/"):
                    tag_sha = path[len(prefix + "/git/tags/"):]
                    if tag_sha not in state.tags:
                        return self._send_json(404, {"message": "not found"})
                    return self._send_json(200, state.tags[tag_sha])
                if path == prefix + "/releases/latest":
                    published = [r for r in state.releases if not r["draft"] and not r["prerelease"]]
                    if not published:
                        return self._send_json(404, {"message": "not found"})
                    rel = dict(published[-1])
                    rel["assets"] = list(state.assets.get(rel["id"], []))
                    return self._send_json(200, rel)
                if path == prefix + "/releases":
                    return self._send_json(200, list(state.releases))
                if path.startswith(prefix + "/releases/assets/"):
                    aid = int(path[len(prefix + "/releases/assets/"):])
                    if aid not in state.blobs:
                        return self._send_json(404, {"message": "not found"})
                    port = self.server.server_address[1]
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{port}/download-assets/{aid}?sig=rehearsal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path.startswith("/download-assets/"):
                    aid = int(path[len("/download-assets/"):])
                    state.download_auth_headers.append(self.headers.get("Authorization"))
                    if aid not in state.blobs:
                        return self._send_json(404, {"message": "not found"})
                    data = state.blobs[aid]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if path.startswith(prefix + "/releases/") and path.endswith("/assets"):
                    rid = int(path[len(prefix + "/releases/"):-len("/assets")])
                    return self._send_json(200, list(state.assets.get(rid, [])))
                if path.startswith(prefix + "/releases/"):
                    rid = int(path[len(prefix + "/releases/"):])
                    for rel in state.releases:
                        if rel["id"] == rid:
                            return self._send_json(200, dict(rel))
                    return self._send_json(404, {"message": "not found"})
                return self._send_json(404, {"message": "unknown path"})

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path
            raw = self._read_body()
            with state.lock:
                state.request_count += 1
                if path == prefix + "/git/tags":
                    body = json.loads(raw.decode("utf-8"))
                    state.tag_post_bodies.append(dict(body))
                    # Match GitHub OpenAPI schema: accept only tag, message, object, type, tagger.
                    tag_name = body["tag"]
                    message = body["message"]
                    obj_sha = body["object"]
                    obj_type = body["type"]
                    tagger = body["tagger"]
                    ts = calendar.timegm(time.strptime(tagger["date"], "%Y-%m-%dT%H:%M:%SZ"))
                    tag_bytes = (
                        f"object {obj_sha}\n"
                        f"type {obj_type}\n"
                        f"tag {tag_name}\n"
                        f"tagger {tagger['name']} <{tagger['email']}> {ts} +0000\n"
                        f"\n"
                        f"{message}"
                    ).encode("utf-8")
                    tag_sha = sha256(tag_bytes).hexdigest()[:40]
                    marker = "-----BEGIN SSH SIGNATURE-----"
                    end_marker = "-----END SSH SIGNATURE-----"
                    if (
                        not state.drop_verification_in_tag_response
                        and marker in message
                        and end_marker in message
                    ):
                        msg_prefix, sig_rest = message.split(marker, 1)
                        signature = marker + sig_rest
                        payload = pub.build_tag_payload(
                            tag_name, obj_sha, tagger["name"], tagger["email"], ts, msg_prefix
                        )
                        verification = {
                            "verified": True,
                            "reason": "valid",
                            "payload": payload.decode("utf-8"),
                            "signature": signature,
                        }
                    else:
                        verification = {
                            "verified": False,
                            "reason": "unsigned",
                            "payload": None,
                            "signature": None,
                        }
                    tag_obj = {
                        "sha": tag_sha,
                        "tag": tag_name,
                        "message": message,
                        "object": {"type": obj_type, "sha": obj_sha},
                        "tagger": tagger,
                        "verification": verification,
                    }
                    state.tags[tag_sha] = tag_obj
                    state.writes.append(("tag", tag_name))
                    return self._send_json(201, tag_obj)
                if path == prefix + "/git/refs":
                    body = json.loads(raw.decode("utf-8"))
                    ref = body["ref"]
                    if ref in state.refs:
                        return self._send_json(422, {"message": "reference exists"})
                    obj_type = "tag" if body["sha"] in state.tags else "commit"
                    rec = {"ref": ref, "object": {"type": obj_type, "sha": body["sha"]}}
                    state.refs[ref] = rec
                    state.writes.append(("ref", ref))
                    return self._send_json(201, rec)
                if path == prefix + "/releases":
                    body = json.loads(raw.decode("utf-8"))
                    rid = state.next_release_id
                    state.next_release_id += 1
                    rel = {
                        "id": rid,
                        "tag_name": body["tag_name"],
                        "name": body["name"],
                        "target_commitish": body["target_commitish"],
                        "draft": bool(body["draft"]),
                        "prerelease": bool(body["prerelease"]),
                        "body": body["body"],
                        "html_url": f"http://127.0.0.1/releases/{body['tag_name']}",
                        "author": {"id": state.author_id, "login": state.author_login},
                    }
                    state.releases.append(rel)
                    state.assets[rid] = []
                    state.writes.append(("draft", body["tag_name"]))
                    return self._send_json(201, rel)
                if path.startswith(prefix + "/releases/") and path.endswith("/assets"):
                    rid = int(path[len(prefix + "/releases/"):-len("/assets")])
                    qs = parse_qs(parsed.query)
                    name = qs["name"][0]
                    if any(a["name"] == name for a in state.assets.get(rid, [])):
                        return self._send_json(422, {"message": "duplicate asset"})
                    aid = state.next_asset_id
                    state.next_asset_id += 1
                    state.blobs[aid] = raw
                    asset = {
                        "id": aid,
                        "name": name,
                        "state": "uploaded",
                        "size": len(raw),
                        "digest": f"sha256:{sha256(raw).hexdigest()}",
                        "uploader": {"id": state.author_id},
                    }
                    state.assets.setdefault(rid, []).append(asset)
                    state.writes.append(("upload", name))
                    return self._send_json(201, asset)
                return self._send_json(404, {"message": "unknown post"})

        def do_PATCH(self):
            parsed = urlparse(self.path)
            path = parsed.path
            raw = self._read_body()
            with state.lock:
                state.request_count += 1
                if path.startswith(prefix + "/releases/"):
                    rid = int(path[len(prefix + "/releases/"):])
                    body = json.loads(raw.decode("utf-8"))
                    for rel in state.releases:
                        if rel["id"] == rid:
                            rel["draft"] = body["draft"]
                            state.writes.append(("publish", rel["tag_name"]))
                            return self._send_json(200, dict(rel))
                return self._send_json(404, {"message": "unknown patch"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    return server, f"http://127.0.0.1:{port}"


def _prepare_release_fixture(root, *, repository=DISP_REPO, tag=TAG, commit=COMMIT):
    root = Path(root).resolve()
    root.chmod(0o700)
    assets_dir = root / "assets"
    archive_dir = root / "archive"
    stmt_dir = root / "statement_out"
    state_dir = root / "pub_state"
    assets_dir.mkdir(mode=0o700)
    archive_dir.mkdir(mode=0o700)
    state_dir.mkdir(mode=0o700)
    for name in pub.BUILD_ASSETS:
        _write_private(assets_dir / name, f"fixture-binary-{name}-{tag}".encode("utf-8"), 0o755 if name != "tix-agent-turn.zip" else 0o644)
    issuer_key = Ed25519PrivateKey.generate()
    release_key = Ed25519PrivateKey.generate()
    issuer_pub = root / "issuer.pub"
    release_priv = root / "release.key"
    pin_path = root / "release.pin"
    _write_private(issuer_pub, issuer_key.public_key().public_bytes_raw())
    _write_private(release_priv, release_key.private_bytes_raw())
    _write_private(pin_path, release_key.public_key().public_bytes_raw())

    notes_path = root / f"{tag}.md"
    _write_private(notes_path, f"# Release {tag}\n\nDisposable rehearsal notes.\n".encode("utf-8"))

    token_path = root / "gh.token"
    _write_private(token_path, b"disposable-token-only\n")

    tag_key, allowed_signers, principal, signer_line = _gen_ssh_key(root)
    return {
        "root": root,
        "assets_dir": assets_dir,
        "archive_dir": archive_dir,
        "stmt_dir": stmt_dir,
        "state_dir": state_dir,
        "issuer_key": issuer_key,
        "release_key": release_key,
        "issuer_pub": issuer_pub,
        "release_priv": release_priv,
        "pin_path": pin_path,
        "notes_path": notes_path,
        "token_path": token_path,
        "tag_key": tag_key,
        "allowed_signers": allowed_signers,
        "principal": principal,
        "signer_line": signer_line,
        "repository": repository,
        "tag": tag,
        "commit": commit,
    }


def _sign_approval(fx, original_obj):
    orig_sha = pub.archive_private_original(fx["archive_dir"], original_obj)
    stmt_obj = {
        "type": "tix-release-approval-v1",
        "repository": fx["repository"],
        "tag": fx["tag"],
        "commit": fx["commit"],
        "sha256": {
            name: sha256((fx["assets_dir"] / name).read_bytes()).hexdigest()
            for name in pub.BUILD_ASSETS
        },
    }
    attested = {
        "type": "tix-private-export-v1",
        "role": "organization-release",
        "original_sha256": orig_sha,
        "release_key_sha256": sha256(fx["pin_path"].read_bytes()).hexdigest(),
        "statement": stmt_obj,
    }
    sig = fx["issuer_key"].sign(_enc(attested))
    _write_private(fx["archive_dir"] / "approval.sig", sig)
    return orig_sha, stmt_obj


class PublishProfileTests(unittest.TestCase):
    def test_catalog_and_source_drift(self):
        tix = _resolve_tix_bin()
        catalog = json.loads(
            subprocess.check_output(
                [str(tix), "ci", "migration", "publish-profile", "catalog", "--repo-root", str(REPO_ROOT)],
                text=True,
            )
        )
        self.assertEqual(catalog["workflow"], WORKFLOW_PATH)
        self.assertEqual(len(catalog["jobs"]["build"]["rows"]), 4)
        self.assertEqual(len(catalog["rendered_rows"]), 2)
        self.assertEqual(catalog["jobs"]["checks"]["conversion_status"], "delegated_to_mci07")
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp)
            wf = fake / ".github/workflows"
            wf.mkdir(parents=True)
            (wf / "release.yml").write_text("name: drifted\n")
            proc = subprocess.run(
                [str(tix), "ci", "migration", "publish-profile", "catalog", "--repo-root", str(fake)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)

    def test_convert_validate_idempotent_and_tamper_rejected(self):
        tix = _resolve_tix_bin()
        catalog = json.loads(
            subprocess.check_output(
                [str(tix), "ci", "migration", "publish-profile", "catalog", "--repo-root", str(REPO_ROOT)],
                text=True,
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            result = json.loads(
                subprocess.check_output(
                    [
                        str(tix), "ci", "migration", "publish-profile", "convert",
                        "--repo-root", str(REPO_ROOT),
                        "--work-dir", str(work),
                    ],
                    text=True,
                )
            )
            self.assertFalse(result["active"])
            self.assertEqual(set(result["rendered_rows"]), set(catalog["rendered_rows"]))
            for row in catalog["missing_build_rows"]:
                self.assertIn(row, result["missing"])
            # Tamper with generated workflow.ttl and verify refusal.
            ttl = work / "bundle/workflow.ttl"
            ttl.write_text(ttl.read_text("utf-8") + "\n# tamper\n", "utf-8")
            proc = subprocess.run(
                [
                    str(tix), "ci", "convert",
                    str(REPO_ROOT), "--workflow", WORKFLOW_PATH,
                    "--policy", str(work / "policy.json"),
                    "--out", str(work / "bundle"),
                    "--verify", result["digest"],
                ],
                capture_output=True,
            )
            self.assertNotEqual(proc.returncode, 0)

    def test_tar_staged_offline_profiles_execute_without_git(self):
        tix = _resolve_tix_bin()
        tix_ci_dir = REPO_ROOT / ".devcontainer/tix-ci"
        if str(tix_ci_dir) not in sys.path:
            sys.path.insert(0, str(tix_ci_dir))
        import runner as ci_runner  # noqa: E402
        ci_lock = ci_runner.lock

        with tempfile.TemporaryDirectory() as policy_tmp:
            subprocess.check_output(
                [
                    str(tix), "ci", "migration", "publish-profile", "convert",
                    "--repo-root", str(REPO_ROOT),
                    "--work-dir", policy_tmp,
                ],
                text=True,
            )
            policy = json.loads((Path(policy_tmp) / "policy.json").read_text("utf-8"))
        for row_id, profile in policy["profiles"].items():
            with self.subTest(row_id=row_id):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp).resolve()
                    bundle = tmp_path / "bundle"
                    stage = tmp_path / "stage"
                    stage.mkdir()
                    files, digest = ci_lock.render(REPO_ROOT, profile)
                    ci_lock.publish(bundle, files)
                    doc = json.loads(files["ci.lock.json"])
                    plan = doc["plan"]
                    check = plan["checks"][0]
                    binding = {
                        "approval": digest,
                        "execution_sha256": doc["plan_sha256"],
                        "policy_sha256": doc["policy_sha256"],
                        "platform": plan["platform"],
                        "tools": plan["tools"],
                        "image": plan["image"].split("@")[1],
                        "run": f"test-{row_id}",
                        "check": check["check_id"],
                        "request_check": {
                            "kind": "command",
                            "check_id": check["check_id"],
                            "version": check["version"],
                            "argv": check["argv"],
                        },
                        "remaining": check["timeout"] + 30,
                    }
                    prepared, tar_bytes = ci_runner.prepare(REPO_ROOT, bundle, binding)
                    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
                        for member in tar.getmembers():
                            target = (stage / member.name).resolve()
                            self.assertTrue(str(target).startswith(str(stage) + os.sep))
                        tar.extractall(path=stage, filter="data") if hasattr(tarfile, "data_filter") else tar.extractall(path=stage)
                    self.assertFalse((stage / ".git").exists())
                    argv = prepared["argv"]
                    cmd = [sys.executable if argv[0] == "python3" else argv[0], *argv[1:]]
                    proc = subprocess.run(cmd, cwd=stage, capture_output=True, text=True, timeout=60)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    out = json.loads(proc.stdout)
                    self.assertEqual(out["status"], "passed")


class ReleasePublishTests(unittest.TestCase):
    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography==46.0.7")
    def test_shadow_mode_blocks_production_target_with_zero_requests(self):
        state = LoopbackGitHubState(repository="Epiphytic/tixology", repository_id=pub.PRODUCTION_REPOSITORY_ID)
        server, base = start_loopback_github(state)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        client = pub.GitHubReleaseClient("Epiphytic/tixology", "tok", api_base=base, upload_base=base)
        with tempfile.TemporaryDirectory() as tmp:
            fx = _prepare_release_fixture(tmp, repository="Epiphytic/tixology")
            _sign_approval(fx, {"canary": "private"})
            pub.export_public_statement(
                fx["tag"], fx["commit"], fx["repository"], fx["assets_dir"],
                fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], fx["issuer_pub"], fx["release_priv"],
            )
            for repo_name in ("Epiphytic/tixology", "epiphytic/tixology"):
                with self.assertRaises(Refused):
                    pub.assert_publication_target(repo_name, 123, mode="shadow")
            with self.assertRaises(Refused):
                pub.publish_release(
                    repository="Epiphytic/tixology", repository_id=pub.PRODUCTION_REPOSITORY_ID,
                    tag=fx["tag"], commit=fx["commit"], pull=1, notes_path=fx["notes_path"],
                    assets_dir=fx["assets_dir"], statement_dir=fx["stmt_dir"], pin_path=fx["pin_path"],
                    state_dir=fx["state_dir"], client=client,
                    expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                    tag_key_path=fx["tag_key"], allowed_signers_path=fx["allowed_signers"],
                    tag_principal=fx["principal"], mode="shadow",
                )
        self.assertEqual(state.request_count, 0)

    def test_ssh_annotated_tag_sign_verify_and_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            root.chmod(0o700)
            key, signers, principal, _ = _gen_ssh_key(root, "k1", "signer-1")
            _, other_signers, _, _ = _gen_ssh_key(root, "k2", "signer-1")
            payload = pub.build_tag_payload(TAG, COMMIT, "Bot", "bot@example.invalid", 1798000000, f"Release {TAG}")
            sig = pub.sign_tag_payload(payload, key)
            headers = pub.verify_tag_signature(payload, sig, signers.read_text("utf-8"), TAG, COMMIT, principal)
            self.assertEqual(headers["object"], COMMIT)
            with self.assertRaises(Refused):
                pub.verify_tag_signature(payload, sig, signers.read_text("utf-8"), TAG, "b" * 40, principal)
            with self.assertRaises(Refused):
                pub.verify_tag_signature(payload, sig, signers.read_text("utf-8"), "v1.52.1", COMMIT, principal)
            with self.assertRaises(Refused):
                pub.verify_tag_signature(payload, sig, other_signers.read_text("utf-8"), TAG, COMMIT, principal)

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography==46.0.7")
    def test_single_publisher_retry_partial_recovery_and_apple_attachment(self):
        state = LoopbackGitHubState()
        server, base = start_loopback_github(state)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        client = pub.GitHubReleaseClient(DISP_REPO, "tok", api_base=base, upload_base=base)
        with tempfile.TemporaryDirectory() as tmp:
            fx = _prepare_release_fixture(tmp)
            _sign_approval(fx, {"format": 1, "repository": DISP_REPO, "tag": TAG, "commit": COMMIT})
            pub.export_public_statement(
                fx["tag"], fx["commit"], fx["repository"], fx["assets_dir"],
                fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], fx["issuer_pub"], fx["release_priv"],
            )
            common = dict(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=COMMIT,
                pull=42, notes_path=fx["notes_path"], assets_dir=fx["assets_dir"],
                statement_dir=fx["stmt_dir"], pin_path=fx["pin_path"], state_dir=fx["state_dir"],
                client=client, expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                tag_key_path=fx["tag_key"], allowed_signers_path=fx["allowed_signers"],
                tag_principal=fx["principal"], tag_timestamp=1798000000, mode="shadow",
            )
            for stop in ("tag", "draft", "upload:2", "publish"):
                with self.assertRaises(Refused):
                    pub.publish_release(**common, interrupt_after=stop)
            # Retry after lost reply to publish confirms already_published without duplicate writes.
            result = pub.publish_release(**common)
            self.assertEqual(result["status"], "already_published")
            upload_names = [name for kind, name in state.writes if kind == "upload"]
            self.assertEqual(len(upload_names), 6)
            self.assertEqual(set(upload_names), set(pub.ALL_PUBLISHED_ASSETS))
            publish_writes = [tag for kind, tag in state.writes if kind == "publish"]
            self.assertEqual(publish_writes, [TAG])
            # Already-published retry is idempotent.
            again = pub.publish_release(**common)
            self.assertEqual(again["status"], "already_published")
            # Optional Apple Developer ID attachment accepted.
            state.attach_apple(result["release_id"], uploader_id=pub.APPLE_PUBLISHER_ID)
            self.assertEqual(pub.publish_release(**common)["status"], "already_published")
            # Wrong publisher rejected.
            state.set_author(12345, "impostor")
            with self.assertRaises(Refused):
                pub.publish_release(**common)
            state.set_author(BOT_ID, BOT_LOGIN)
            # Mutated local asset rejected on retry.
            _write_private(fx["assets_dir"] / "tix-aarch64-apple-darwin", b"mutated", 0o755)
            with self.assertRaises(Refused):
                pub.publish_release(**common)

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography==46.0.7")
    def test_withheld_export_retains_private_original_with_zero_github_writes(self):
        state = LoopbackGitHubState()
        server, base = start_loopback_github(state)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        with tempfile.TemporaryDirectory() as tmp:
            fx = _prepare_release_fixture(tmp)
            original_obj = {"private_canary": "secret-internal-value", "tag": TAG}
            orig_sha, _ = _sign_approval(fx, original_obj)
            with self.assertRaises(Refused):
                pub.export_public_statement(
                    fx["tag"], fx["commit"], fx["repository"], fx["assets_dir"],
                    fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], fx["issuer_pub"],
                    fx["release_priv"], withhold=True,
                )
            # Wrong issuer key also withholds export while preserving original.
            wrong_key = Ed25519PrivateKey.generate()
            wrong_pub = fx["root"] / "wrong.pub"
            _write_private(wrong_pub, wrong_key.public_key().public_bytes_raw())
            with self.assertRaises(Refused):
                pub.export_public_statement(
                    fx["tag"], fx["commit"], fx["repository"], fx["assets_dir"],
                    fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], wrong_pub, fx["release_priv"],
                )
            retained = (fx["archive_dir"] / "original").read_bytes()
            self.assertEqual(sha256(retained).hexdigest(), orig_sha)
            self.assertFalse((fx["stmt_dir"] / "statement.json").exists())
            self.assertEqual(state.request_count, 0)

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography==46.0.7")
    def test_verify_release_public_and_archive_crosscheck(self):
        state = LoopbackGitHubState()
        server, base = start_loopback_github(state)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        client = pub.GitHubReleaseClient(DISP_REPO, "tok", api_base=base, upload_base=base)
        with tempfile.TemporaryDirectory() as tmp:
            fx = _prepare_release_fixture(tmp)
            original_obj = {
                "format": 1, "repository": DISP_REPO, "tag": TAG, "commit": COMMIT,
                "assets": {name: sha256((fx["assets_dir"] / name).read_bytes()).hexdigest() for name in pub.BUILD_ASSETS},
            }
            _sign_approval(fx, original_obj)
            pub.export_public_statement(
                fx["tag"], fx["commit"], fx["repository"], fx["assets_dir"],
                fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], fx["issuer_pub"], fx["release_priv"],
            )
            pub.publish_release(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=COMMIT,
                pull=42, notes_path=fx["notes_path"], assets_dir=fx["assets_dir"],
                statement_dir=fx["stmt_dir"], pin_path=fx["pin_path"], state_dir=fx["state_dir"],
                client=client, expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                tag_key_path=fx["tag_key"], allowed_signers_path=fx["allowed_signers"],
                tag_principal=fx["principal"], tag_timestamp=1798000000, mode="shadow",
            )
            # Operator cross-check with private archive succeeds.
            verified_op = pub.verify_release(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=COMMIT,
                pin_path=fx["pin_path"], allowed_signers_path=fx["allowed_signers"],
                tag_principal=fx["principal"], expected_publisher_id=BOT_ID,
                expected_publisher_login=BOT_LOGIN, client=client,
                tix_archive_dir=fx["archive_dir"],
            )
            self.assertTrue(verified_op["cross_checked_private_archive"])
            # Move private archive and keys away; public verify still succeeds.
            shutil.rmtree(fx["archive_dir"])
            fx["release_priv"].unlink()
            fx["tag_key"].unlink()
            verified_pub = pub.verify_release(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=COMMIT,
                pin_path=fx["pin_path"], allowed_signers_path=fx["allowed_signers"],
                tag_principal=fx["principal"], expected_publisher_id=BOT_ID,
                expected_publisher_login=BOT_LOGIN, client=client,
            )
            self.assertFalse(verified_pub["cross_checked_private_archive"])
            self.assertEqual(verified_pub["digests"], verified_op["digests"])
            # Ensure redirect target never received Authorization header.
            self.assertEqual(len(state.download_auth_headers), 12)
            self.assertTrue(all(h is None for h in state.download_auth_headers))

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography==46.0.7")
    def test_signed_tag_uses_message_and_refuses_unsigned_tag_before_ref_post(self):
        state = LoopbackGitHubState()
        state.drop_verification_in_tag_response = True
        server, base = start_loopback_github(state)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        client = pub.GitHubReleaseClient(DISP_REPO, "tok", api_base=base, upload_base=base)
        with tempfile.TemporaryDirectory() as tmp:
            fx = _prepare_release_fixture(tmp)
            _sign_approval(fx, {"format": 1, "repository": DISP_REPO, "tag": TAG, "commit": COMMIT})
            pub.export_public_statement(
                fx["tag"], fx["commit"], fx["repository"], fx["assets_dir"],
                fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], fx["issuer_pub"], fx["release_priv"],
            )
            with self.assertRaises(Refused):
                pub.publish_release(
                    repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=COMMIT,
                    pull=42, notes_path=fx["notes_path"], assets_dir=fx["assets_dir"],
                    statement_dir=fx["stmt_dir"], pin_path=fx["pin_path"], state_dir=fx["state_dir"],
                    client=client, expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                    tag_key_path=fx["tag_key"], allowed_signers_path=fx["allowed_signers"],
                    tag_principal=fx["principal"], tag_timestamp=1798000000, mode="shadow",
                )
            self.assertEqual(len(state.tag_post_bodies), 1)
            posted = state.tag_post_bodies[0]
            self.assertEqual(set(posted), {"tag", "message", "object", "type", "tagger"})
            self.assertNotIn("verification", posted)
            self.assertIn("-----BEGIN SSH SIGNATURE-----", posted["message"])
            self.assertEqual(state.refs, {})
            self.assertEqual([w for w in state.writes if w[0] == "ref"], [])

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography==46.0.7")
    def test_download_asset_302_security_and_stale_draft_marker(self):
        # Verify HTTPS API base refuses HTTP redirect downgrade.
        https_client = pub.GitHubReleaseClient(DISP_REPO, "secret-token")
        with self.assertRaises(Refused):
            https_client._validate_asset_redirect("http://release-assets.githubusercontent.com/123")
        with self.assertRaises(Refused):
            https_client._validate_asset_redirect("https://user:pass@release-assets.githubusercontent.com/123")
        # Verify chained 302 redirect is refused.
        class ChainHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return
            def do_GET(self):
                port = self.server.server_address[1]
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{port}/hop2")
                self.send_header("Content-Length", "0")
                self.end_headers()
        chain_srv = ThreadingHTTPServer(("127.0.0.1", 0), ChainHandler)
        threading.Thread(target=chain_srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (chain_srv.shutdown(), chain_srv.server_close()))
        chain_base = f"http://127.0.0.1:{chain_srv.server_address[1]}"
        chain_client = pub.GitHubReleaseClient(DISP_REPO, "secret-token", api_base=chain_base, upload_base=chain_base)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(Refused):
                chain_client.download_asset(1, Path(tmp) / "out.bin")
        # Verify stale release listing with existing draft marker stops a second draft.
        state = LoopbackGitHubState()
        server, base = start_loopback_github(state)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        client = pub.GitHubReleaseClient(DISP_REPO, "tok", api_base=base, upload_base=base)
        with tempfile.TemporaryDirectory() as tmp:
            fx = _prepare_release_fixture(tmp)
            _sign_approval(fx, {"format": 1, "repository": DISP_REPO, "tag": TAG, "commit": COMMIT})
            pub.export_public_statement(
                fx["tag"], fx["commit"], fx["repository"], fx["assets_dir"],
                fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], fx["issuer_pub"], fx["release_priv"],
            )
            common = dict(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=COMMIT,
                pull=42, notes_path=fx["notes_path"], assets_dir=fx["assets_dir"],
                statement_dir=fx["stmt_dir"], pin_path=fx["pin_path"], state_dir=fx["state_dir"],
                client=client, expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                tag_key_path=fx["tag_key"], allowed_signers_path=fx["allowed_signers"],
                tag_principal=fx["principal"], tag_timestamp=1798000000, mode="shadow",
            )
            with self.assertRaises(Refused):
                pub.publish_release(**common, interrupt_after="draft")
            self.assertEqual(len(state.releases), 1)
            # Simulate stale listing hiding the already-created draft release.
            saved_releases = list(state.releases)
            state.releases.clear()
            with self.assertRaises(Refused):
                pub.publish_release(**common)
            self.assertEqual(state.releases, [])
            self.assertEqual([w[1] for w in state.writes if w[0] == "draft"], [TAG])
            state.releases.extend(saved_releases)

    def test_bundle_codex_release_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
            git("init", "-q")
            git("config", "user.email", "fx@example.invalid")
            git("config", "user.name", "Fixture")
            git("config", "commit.gpgsign", "false")
            for rel in (
                "integrations/agent-turn/plugin.json",
                "integrations/agent-turn/hooks/hooks.json",
                ".github/scripts/stage_codex_release.py",
            ):
                dst = repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / rel, dst)
            git("add", ".")
            git("commit", "-qm", "release tree")
            commit = git("rev-parse", "HEAD")
            out1 = Path(tmp).resolve() / "out1"
            out2 = Path(tmp).resolve() / "out2"
            r1 = pub.bundle_plugin(TAG, commit, repo, out1)
            r2 = pub.bundle_plugin(TAG, commit, repo, out2)
            self.assertEqual(r1["sha256"], r2["sha256"])


def _write_fake_gh_for_setup(path, base_url):
    script = f"""#!/usr/bin/env python3
import json, os, sys, urllib.request, urllib.error
from pathlib import Path

BASE = {base_url!r}
args = sys.argv[1:]
log = Path(os.environ["GH_CALL_LOG"])
with log.open("a") as f:
    print(json.dumps(args), file=f)

def fetch(url):
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read()

if args[0] == "api":
    path = [a for a in args[1:] if not a.startswith("-") and a != os.environ.get("GH_HOST_SKIP", "github.com") and not a.startswith(".")]
    # Remove hostname arg value
    clean = []
    i = 1
    while i < len(args):
        if args[i] in ("--hostname", "--jq"):
            i += 2
            continue
        clean.append(args[i])
        i += 1
    api_path = clean[0]
    jq_expr = args[args.index("--jq") + 1] if "--jq" in args else None
    raw = fetch(BASE + "/" + api_path)
    data = json.loads(raw.decode("utf-8"))
    if jq_expr == ".tag_name":
        print(data["tag_name"])
    elif jq_expr == ".object | [.type, .sha] | @tsv":
        print(f"{{data['object']['type']}}\\t{{data['object']['sha']}}")
    else:
        sys.stdout.buffer.write(raw)
elif args[:2] == ["release", "download"]:
    tag = args[2]
    repo = args[args.index("--repo") + 1].split("/", 1)[1]
    pattern = args[args.index("--pattern") + 1]
    output = Path(args[args.index("--output") + 1])
    rel = json.loads(fetch(f"{{BASE}}/repos/{{repo}}/releases/latest").decode("utf-8"))
    if os.environ.get("HIDE_ASSET") == pattern:
        sys.exit(1)
    matches = [a for a in rel["assets"] if a["name"] == pattern]
    if not matches:
        sys.exit(1)
    data = fetch(f"{{BASE}}/repos/{{repo}}/releases/assets/{{matches[0]['id']}}")
    if os.environ.get("MUTATE_STATEMENT") == "tampered_signature" and pattern == "statement.json":
        obj = json.loads(data.decode("ascii"))
        sig = obj["signature"]
        obj["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")
    elif os.environ.get("MUTATE_STATEMENT") == "extra_field" and pattern == "statement.json":
        obj = json.loads(data.decode("ascii"))
        obj["extra"] = "unexpected"
        data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")
    elif os.environ.get("MUTATE_STATEMENT") == "wrong_commit" and pattern == "statement.json":
        obj = json.loads(data.decode("ascii"))
        obj["statement"]["commit"] = "b" * 40
        data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")
    if os.environ.get("TAMPER_ASSET") == pattern:
        data = data + b"TAMPER"
    output.write_bytes(data)
elif args[:2] == ["attestation", "verify"]:
    if os.environ.get("GHA_MODE", "reject") == "accept":
        print("true")
        sys.exit(0)
    sys.exit(1)
else:
    sys.exit(1)
"""
    path = Path(path)
    path.write_text(script, "utf-8")
    path.chmod(0o755)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "requires cryptography==46.0.7")
class SetupNativeTrustTests(unittest.TestCase):
    def _build_env_and_release(self, root, *, native_min="v1.52.0", gha_max="v1.51.99",
                               revoked=False, tag_required=True, extra_policy=None,
                               tag=TAG, include_statement=True):
        fx = _prepare_release_fixture(root, tag=tag)
        # Make host-arch binary executable that prints `tix <version>`.
        import platform
        os_name = "apple-darwin" if sys.platform == "darwin" else "unknown-linux-gnu"
        arch = "aarch64" if platform.machine() in ("arm64", "aarch64") else "x86_64"
        host_asset = f"tix-{arch}-{os_name}"
        ver = tag[1:]
        _write_private(fx["assets_dir"] / host_asset, f"#!/bin/sh\necho 'tix {ver}'\n".encode("utf-8"), 0o755)
        if include_statement:
            orig = {"format": 1, "repository": DISP_REPO, "tag": tag, "commit": fx["commit"]}
            _sign_approval(fx, orig)
            pub.export_public_statement(
                tag, fx["commit"], DISP_REPO, fx["assets_dir"],
                fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], fx["issuer_pub"], fx["release_priv"],
            )
        state = LoopbackGitHubState()
        server, base = start_loopback_github(state)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        if include_statement:
            client = pub.GitHubReleaseClient(DISP_REPO, "tok", api_base=base, upload_base=base)
            pub.publish_release(
                repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=tag, commit=fx["commit"],
                pull=42, notes_path=fx["notes_path"], assets_dir=fx["assets_dir"],
                statement_dir=fx["stmt_dir"], pin_path=fx["pin_path"], state_dir=fx["state_dir"],
                client=client, expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                tag_key_path=fx["tag_key"], allowed_signers_path=fx["allowed_signers"],
                tag_principal=fx["principal"], tag_timestamp=1798000000, mode="shadow",
            )
        else:
            state.add_lightweight_tag(tag, fx["commit"])
            rel_id = state.next_release_id
            state.next_release_id += 1
            state.releases.append({
                "id": rel_id, "tag_name": tag, "name": tag, "target_commitish": fx["commit"],
                "draft": False, "prerelease": False, "body": "no statement",
                "html_url": "http://127.0.0.1/r", "author": {"id": BOT_ID, "login": BOT_LOGIN},
            })
            data = (fx["assets_dir"] / host_asset).read_bytes()
            aid = state.next_asset_id
            state.next_asset_id += 1
            state.blobs[aid] = data
            state.assets[rel_id] = [{
                "id": aid, "name": host_asset, "state": "uploaded", "size": len(data),
                "digest": f"sha256:{sha256(data).hexdigest()}", "uploader": {"id": BOT_ID},
            }]
        tools = fx["root"] / "tools"
        tools.mkdir(mode=0o700)
        _write_fake_gh_for_setup(tools / "gh", base)
        # Stub codex so setup.sh skips interactive checks.
        _write_private(tools / "codex", b"#!/bin/sh\nexit 1\n", 0o755)
        gh_log = fx["root"] / "gh.log"
        gh_log.write_text("", "utf-8")
        policy = {
            "format": 1,
            "repository": DISP_REPO,
            "host": "github.com",
            "source_ref": "refs/heads/main",
            "github_actions": {
                "enabled": True,
                "workflow": ".github/workflows/release.yml",
                "oidc_issuer": "https://token.actions.githubusercontent.com",
                "runner_environment": "self-hosted",
                "max_version": gha_max,
            },
            "native_tix": {
                "enabled": True,
                "min_version": native_min,
                "keys": [{
                    "id": "key-1",
                    "pubkey_hex": fx["pin_path"].read_bytes().hex(),
                    "min_version": native_min,
                    "max_version": None,
                    "revoked": revoked,
                }],
            },
            "tag_verification": {
                "required": tag_required,
                "principal": fx["principal"],
                "allowed_signers": [fx["signer_line"]],
            },
        }
        if extra_policy:
            extra_policy(policy, fx)
        policy_path = fx["root"] / "trust-policy.json"
        _write_private(policy_path, json.dumps(policy).encode("utf-8"), 0o600)
        install_dir = fx["root"] / "bin"
        env = {
            "HOME": str(fx["root"]),
            "TIX_INSTALL_DIR": str(install_dir),
            "TIX_TRUST_POLICY_FILE": str(policy_path),
            "GH_CALL_LOG": str(gh_log),
            "PATH": os.pathsep.join([str(tools), os.environ["PATH"]]),
        }
        return fx, state, env, policy_path, gh_log, install_dir, host_asset

    def test_native_release_installs_both_aliases_cryptography_and_openssl(self):
        for backend in ("cryptography", "openssl"):
            with self.subTest(backend=backend):
                with tempfile.TemporaryDirectory() as tmp:
                    fx, _, env, _, gh_log, install_dir, _ = self._build_env_and_release(tmp)
                    # Remove all private Tix records before running setup.sh!
                    shutil.rmtree(fx["archive_dir"])
                    fx["release_priv"].unlink()
                    fx["tag_key"].unlink()
                    env["TIX_NATIVE_VERIFY_BACKEND"] = backend
                    proc = subprocess.run(
                        ["bash", str(REPO_ROOT / "setup.sh")],
                        env=env, capture_output=True, text=True, timeout=60,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    for alias in ("tix", "tixology"):
                        out = subprocess.check_output([str(install_dir / alias), "--version"], cwd="/", text=True).strip()
                        self.assertEqual(out, "tix 1.52.0")
                    self.assertNotIn("attestation", gh_log.read_text("utf-8"))

    def test_native_rejections_preserve_existing_binaries(self):
        cases = (
            "wrong_key", "revoked", "tampered_binary", "unsigned_tag",
            "wrong_tag_signer", "wrong_commit_in_statement", "tampered_signature",
            "extra_field_in_statement", "bad_policy_mode", "symlink_policy",
        )
        for case in cases:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory() as tmp:
                    def mutate(policy, fx):
                        if case == "wrong_key":
                            other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
                            policy["native_tix"]["keys"][0]["pubkey_hex"] = other
                        elif case == "revoked":
                            policy["native_tix"]["keys"][0]["revoked"] = True
                        elif case == "wrong_tag_signer":
                            _, _, _, other_line = _gen_ssh_key(fx["root"], "other_tag", fx["principal"])
                            policy["tag_verification"]["allowed_signers"] = [other_line]
                    fx, state, env, policy_path, _, install_dir, host_asset = self._build_env_and_release(
                        tmp, extra_policy=mutate if case in ("wrong_key", "revoked", "wrong_tag_signer") else None,
                    )
                    install_dir.mkdir(parents=True)
                    _write_private(install_dir / "tix", b"#!/bin/sh\necho old\n", 0o755)
                    (install_dir / "tixology").symlink_to("tix")
                    if case == "tampered_binary":
                        env["TAMPER_ASSET"] = host_asset
                    elif case == "unsigned_tag":
                        state.add_lightweight_tag(TAG, fx["commit"])
                    elif case == "wrong_commit_in_statement":
                        env["MUTATE_STATEMENT"] = "wrong_commit"
                    elif case == "tampered_signature":
                        env["MUTATE_STATEMENT"] = "tampered_signature"
                    elif case == "extra_field_in_statement":
                        env["MUTATE_STATEMENT"] = "extra_field"
                    elif case == "bad_policy_mode":
                        policy_path.chmod(0o666)
                    elif case == "symlink_policy":
                        copy = fx["root"] / "policy-copy.json"
                        shutil.copy2(policy_path, copy)
                        policy_path.unlink()
                        policy_path.symlink_to(copy)
                    proc = subprocess.run(
                        ["bash", str(REPO_ROOT / "setup.sh")],
                        env=env, capture_output=True, text=True, timeout=60,
                    )
                    self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    if case in ("wrong_key", "revoked", "tampered_binary", "wrong_commit_in_statement", "tampered_signature", "extra_field_in_statement"):
                        self.assertNotIn("Require the release workflow and a verified self-hosted runner", proc.stderr)
                        self.assertIn("Native provenance verification failed", proc.stderr)
                    self.assertEqual(subprocess.check_output([str(install_dir / "tix")], text=True).strip(), "old")

    def test_native_plugin_staging_and_tampered_plugin_rejected(self):
        for tamper in (False, True):
            with self.subTest(tamper=tamper):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp).resolve()
                    # Build a real disposable git commit and deterministic plugin bundle.
                    repo = root / "src"
                    repo.mkdir()
                    def git(*args):
                        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
                    git("init", "-q")
                    git("config", "user.email", "fx@example.invalid")
                    git("config", "user.name", "Fixture")
                    git("config", "commit.gpgsign", "false")
                    for rel in (
                        "integrations/agent-turn/plugin.json",
                        "integrations/agent-turn/hooks/hooks.json",
                        ".github/scripts/stage_codex_release.py",
                    ):
                        dst = repo / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(REPO_ROOT / rel, dst)
                    git("add", ".")
                    git("commit", "-qm", "release tree")
                    commit = git("rev-parse", "HEAD")

                    fx_root = root / "fx"
                    fx_root.mkdir(mode=0o700)
                    fx = _prepare_release_fixture(fx_root, tag=TAG, commit=commit)
                    import platform
                    os_name = "apple-darwin" if sys.platform == "darwin" else "unknown-linux-gnu"
                    arch = "aarch64" if platform.machine() in ("arm64", "aarch64") else "x86_64"
                    host_asset = f"tix-{arch}-{os_name}"
                    _write_private(fx["assets_dir"] / host_asset, f"#!/bin/sh\necho 'tix {TAG[1:]}'\n".encode("utf-8"), 0o755)
                    (fx["assets_dir"] / "tix-agent-turn.zip").unlink()
                    pub.bundle_plugin(TAG, commit, repo, fx["assets_dir"])
                    _sign_approval(fx, {"format": 1, "repository": DISP_REPO, "tag": TAG, "commit": commit})
                    pub.export_public_statement(
                        TAG, commit, DISP_REPO, fx["assets_dir"],
                        fx["pin_path"], fx["stmt_dir"], fx["archive_dir"], fx["issuer_pub"], fx["release_priv"],
                    )
                    state = LoopbackGitHubState()
                    server, base = start_loopback_github(state)
                    self.addCleanup(lambda: (server.shutdown(), server.server_close()))
                    client = pub.GitHubReleaseClient(DISP_REPO, "tok", api_base=base, upload_base=base)
                    pub.publish_release(
                        repository=DISP_REPO, repository_id=DISP_REPO_ID, tag=TAG, commit=commit,
                        pull=42, notes_path=fx["notes_path"], assets_dir=fx["assets_dir"],
                        statement_dir=fx["stmt_dir"], pin_path=fx["pin_path"], state_dir=fx["state_dir"],
                        client=client, expected_publisher_id=BOT_ID, expected_publisher_login=BOT_LOGIN,
                        tag_key_path=fx["tag_key"], allowed_signers_path=fx["allowed_signers"],
                        tag_principal=fx["principal"], tag_timestamp=1798000000, mode="shadow",
                    )
                    # Remove all private Tix records before invoking setup.sh.
                    shutil.rmtree(fx["archive_dir"])
                    fx["release_priv"].unlink()
                    fx["tag_key"].unlink()

                    codex_home = fx["root"] / "codex-home"
                    codex_home.mkdir(mode=0o700)
                    (codex_home / "config.toml").write_text('[plugins."agent-turn@tixology"]\nenabled = true\n', "utf-8")
                    tools = fx["root"] / "tools"
                    tools.mkdir(mode=0o700)
                    _write_fake_gh_for_setup(tools / "gh", base)
                    _write_private(tools / "codex", b"#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'codex-cli 0.177.4'; exit 0; fi\nexit 1\n", 0o755)
                    gh_log = fx["root"] / "gh.log"
                    gh_log.write_text("", "utf-8")
                    policy = {
                        "format": 1,
                        "repository": DISP_REPO,
                        "host": "github.com",
                        "source_ref": "refs/heads/main",
                        "github_actions": {
                            "enabled": True,
                            "workflow": ".github/workflows/release.yml",
                            "oidc_issuer": "https://token.actions.githubusercontent.com",
                            "runner_environment": "self-hosted",
                            "max_version": "v1.51.99",
                        },
                        "native_tix": {
                            "enabled": True,
                            "min_version": "v1.52.0",
                            "keys": [{
                                "id": "key-1",
                                "pubkey_hex": fx["pin_path"].read_bytes().hex(),
                                "min_version": "v1.52.0",
                                "max_version": None,
                                "revoked": False,
                            }],
                        },
                        "tag_verification": {
                            "required": True,
                            "principal": fx["principal"],
                            "allowed_signers": [fx["signer_line"]],
                        },
                    }
                    policy_path = fx["root"] / "trust-policy.json"
                    _write_private(policy_path, json.dumps(policy).encode("utf-8"), 0o600)
                    install_dir = fx["root"] / "bin"
                    env = {
                        "HOME": str(fx["root"]),
                        "CODEX_HOME": str(codex_home),
                        "TIX_INSTALL_DIR": str(install_dir),
                        "TIX_TRUST_POLICY_FILE": str(policy_path),
                        "GH_CALL_LOG": str(gh_log),
                        "PATH": os.pathsep.join([str(tools), os.environ["PATH"]]),
                    }
                    if tamper:
                        env["TAMPER_ASSET"] = "tix-agent-turn.zip"
                    proc = subprocess.run(["bash", str(REPO_ROOT / "setup.sh")], env=env, capture_output=True, text=True, timeout=60)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertNotIn("attestation", gh_log.read_text("utf-8"))
                    pending = codex_home / "tixology-releases/pending.json"
                    if tamper:
                        self.assertFalse(pending.exists())
                        self.assertIn("Hold", proc.stderr)
                    else:
                        self.assertTrue(pending.exists())
                        self.assertEqual(json.loads(pending.read_text("utf-8"))["commit"], commit)

    def test_key_rotation_and_revocation_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            root.mkdir(exist_ok=True)
            k1_dir = root / "r1"
            k2_dir = root / "r2"
            k1_dir.mkdir()
            k2_dir.mkdir()
            fx1, _, env1, policy_path1, _, install_dir1, _ = self._build_env_and_release(k1_dir, tag="v1.52.0")
            fx2, _, env2, _, _, install_dir2, _ = self._build_env_and_release(k2_dir, tag="v1.53.0")
            # Rotate policy to accept key-1 for v1.52.0 and key-2 for >= v1.53.0.
            policy = json.loads(policy_path1.read_text("utf-8"))
            policy["native_tix"]["keys"] = [
                {
                    "id": "key-1",
                    "pubkey_hex": fx1["pin_path"].read_bytes().hex(),
                    "min_version": "v1.52.0",
                    "max_version": "v1.52.99",
                    "revoked": False,
                },
                {
                    "id": "key-2",
                    "pubkey_hex": fx2["pin_path"].read_bytes().hex(),
                    "min_version": "v1.53.0",
                    "max_version": None,
                    "revoked": False,
                },
            ]
            _write_private(policy_path1, json.dumps(policy).encode("utf-8"), 0o600)
            proc1 = subprocess.run(["bash", str(REPO_ROOT / "setup.sh")], env=env1, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc1.returncode, 0, proc1.stdout + proc1.stderr)
            # Revoking key-1 immediately rejects v1.52.0.
            policy["native_tix"]["keys"][0]["revoked"] = True
            _write_private(policy_path1, json.dumps(policy).encode("utf-8"), 0o600)
            proc_rev = subprocess.run(["bash", str(REPO_ROOT / "setup.sh")], env=env1, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc_rev.returncode, 0)
            # Key-2 continues to verify v1.53.0.
            env2["TIX_TRUST_POLICY_FILE"] = str(policy_path1)
            policy["tag_verification"]["allowed_signers"].append(fx2["signer_line"])
            _write_private(policy_path1, json.dumps(policy).encode("utf-8"), 0o600)
            proc2 = subprocess.run(["bash", str(REPO_ROOT / "setup.sh")], env=env2, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertEqual(subprocess.check_output([str(install_dir2 / "tixology"), "--version"], cwd="/", text=True).strip(), "tix 1.53.0")

    def test_historical_actions_release_preserved_and_no_downgrade(self):
        # Historical v1.51.0 uses GitHub Actions attestation.
        with tempfile.TemporaryDirectory() as tmp:
            _, _, env, _, gh_log, install_dir, _ = self._build_env_and_release(
                tmp, tag="v1.51.0", include_statement=False,
            )
            env["GHA_MODE"] = "accept"
            proc = subprocess.run(["bash", str(REPO_ROOT / "setup.sh")], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("attestation", gh_log.read_text("utf-8"))
        # Native v1.52.0 missing statement.json MUST NOT fall back to GitHub Actions even if GHA accepts.
        with tempfile.TemporaryDirectory() as tmp:
            _, _, env, _, gh_log, install_dir, _ = self._build_env_and_release(
                tmp, tag="v1.52.0", include_statement=False,
            )
            env["GHA_MODE"] = "accept"
            proc = subprocess.run(["bash", str(REPO_ROOT / "setup.sh")], env=env, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("attestation", gh_log.read_text("utf-8"))

    def test_tix_bin_accepts_hardlink_and_rejects_writable_or_relative(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            root.chmod(0o700)
            orig = root / "tix-orig"
            orig.write_text("#!/bin/sh\nexit 0\n", "utf-8")
            orig.chmod(0o755)
            link = root / "tix-hardlink"
            os.link(orig, link)
            prev = os.environ.get("TIX_BIN")
            try:
                # Hardlinked regular executable under trusted parents must succeed (NS3).
                os.environ["TIX_BIN"] = str(link)
                self.assertEqual(pub._tix_bin(), str(link))
                # Relative path refused.
                os.environ["TIX_BIN"] = "tix"
                with self.assertRaises(Refused):
                    pub._tix_bin()
                # World-writable executable refused.
                orig.chmod(0o777)
                os.environ["TIX_BIN"] = str(orig)
                with self.assertRaises(Refused):
                    pub._tix_bin()
                # Group/world-writable parent refused.
                bad_dir = root / "writable-dir"
                bad_dir.mkdir(mode=0o777)
                bad_dir.chmod(0o777)
                bad_bin = bad_dir / "tix"
                bad_bin.write_text("#!/bin/sh\nexit 0\n", "utf-8")
                bad_bin.chmod(0o755)
                os.environ["TIX_BIN"] = str(bad_bin)
                with self.assertRaises(Refused):
                    pub._tix_bin()
            finally:
                if prev is None:
                    os.environ.pop("TIX_BIN", None)
                else:
                    os.environ["TIX_BIN"] = prev


if __name__ == "__main__":
    unittest.main()
