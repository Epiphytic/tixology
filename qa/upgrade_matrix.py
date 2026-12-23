"""Qualify a pinned predecessor and candidate on disposable, prebuilt local hosts."""

import argparse
from contextlib import closing
from hashlib import file_digest, sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter
import tomllib
from unittest.mock import patch
from urllib.parse import urlsplit

from run import native, worker

PROJECT = "upgrade-matrix"
LEASE = "/tasks/active"
REVIEW = "/tasks/handoff/detached-review"
OPERATION = "retain-during-upgrade"


def digest_json(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def digest_file(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def worker_assets(config):
    settings = tomllib.loads(config.read_text())
    if "build" in settings or not isinstance(settings.get("main"), str):
        raise ValueError("each Worker requires a prebuilt main module and a config without [build]")
    main = (config.parent / settings["main"]).resolve(strict=True)
    entry_root = main.parent.parent if main.parent.name == "worker" else main.parent
    entries = {main}
    for directory in {entry_root, main.parent}:
        for extension in ("*.wasm", "*.js", "*.mjs"):
            entries.update(path for path in directory.glob(extension) if path.is_file())
        if (directory / "package.json").is_file():
            entries.add(directory / "package.json")
    if any(path.is_symlink() for path in entries):
        raise ValueError("prebuilt Worker assets must be regular files")
    return main.relative_to(entry_root), {str(path.relative_to(entry_root)): path for path in sorted(entries)}


def worker_input(config):
    _, entries = worker_assets(config)
    return {
        "config_sha256": digest_file(config),
        "assets": {name: digest_file(path) for name, path in entries.items()},
    }


def snapshot_worker(config, directory):
    main, entries = worker_assets(config)
    directory.mkdir(mode=0o700)
    for name, path in entries.items():
        destination = directory / "assets" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
    updated, count = re.subn(r"^[ 	]*main[ 	]*=.*$", "main = " + json.dumps("assets/" + str(main)),
                             config.read_text(), flags=re.MULTILINE)
    if count != 1:
        raise ValueError("prebuilt Worker config must set one top-level main")
    snapshot = directory / "wrangler.toml"
    snapshot.write_text(updated)
    return snapshot


def require_parity(native_result, worker_result):
    if native_result != worker_result:
        raise AssertionError("cross-host upgrade parity differs")
    return digest_json(native_result)


def require_pins(actual, expected):
    if actual != expected:
        raise ValueError("upgrade input digests differ from the pinned inventory")


def fixture_environment(root):
    paths = {"HOME": root / "home", "XDG_CONFIG_HOME": root / "config",
             "XDG_STATE_HOME": root / "state", "XDG_CACHE_HOME": root / "cache",
             "TMPDIR": root / "tmp", "CLOUDFLARE_DEV_REGISTRY_PATH": root / "registry"}
    for path in paths.values():
        path.mkdir(mode=0o700, exist_ok=True)
    return {
        **{key: str(path) for key, path in paths.items()}, "PATH": os.environ["PATH"],
        "npm_config_cache": os.environ.get("npm_config_cache", str(Path.home() / ".npm")),
        "npm_config_offline": "true", "CI": "true", "WRANGLER_SEND_METRICS": "false",
        "CLOUDFLARE_CF_FETCH_ENABLED": "false", "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
        "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost",
    }


def require_loopback(origin):
    parsed = urlsplit(origin)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.port is None
            or parsed.netloc != f"127.0.0.1:{parsed.port}" or parsed.path
            or parsed.query or parsed.fragment):
        raise ValueError("upgrade matrix requires an explicit loopback host and port")
    return origin


def cli(binary, cwd, *arguments, origin=None, actor=1, binding=None):
    env = {**os.environ, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"}
    if origin:
        env.update(TIXOLOGY_ORIGIN=require_loopback(origin), TIXOLOGY_PROJECT=PROJECT)
    if binding:
        env["TIXOLOGY_TURN_BINDING"] = str(binding)
    result = subprocess.run([binary, *arguments], cwd=cwd, env=env,
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise AssertionError(f"fixture CLI command failed ({arguments[0]}, exit {result.returncode})")
    return result.stdout


def sender(origin, signer):
    from signing import authorize

    require_loopback(origin)

    def send(method, route, body=None, *, actor=1, status=200):
        target = f"/projects/{PROJECT}{route}"
        payload = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        authorization = authorize(signer, origin, method, target, payload, f"{actor:064x}")
        with closing(HTTPConnection("127.0.0.1", urlsplit(origin).port, timeout=10)) as client:
            client.request(method, target, payload, {"Authorization": authorization,
                                                   "Content-Type": "application/json"})
            response = client.getresponse()
            data = response.read()
            if response.status != status:
                raise AssertionError(f"{method} {route}: expected HTTP {status}, got {response.status}")
        return json.loads(data) if status < 400 else None

    return send


def persisted_schema(state):
    from rdf_revision_index import project_db, schema_version

    with closing(sqlite3.connect(project_db(state))) as db:
        return schema_version(db)


def seed_previous(send, old_cli, root, origin):
    owner, holder, author = (cli(old_cli, root, "pubkey", origin=origin, actor=actor).strip()
                             for actor in (1, 2, 3))
    send("POST", "/bootstrap", {"recipient": owner}, status=201)
    for ticket, key in (("active", holder), ("handoff", author)):
        path = f"/task/{ticket}/"
        send("POST", "/nodes", {"id": ticket, "path": path, "title": ticket}, status=201)
        send("POST", "/grants", {"id": f"take-{ticket}", "parent_id": "root-task", "recipient": key,
                                "branch": path, "actions": ["read", "claim"]}, status=201)
    active = send("POST", f"{LEASE}/claim", {"lease_seconds": 900}, actor=2)
    pending = send("POST", "/tasks/handoff/claim", {"lease_seconds": 900}, actor=3)
    submission = {field: pending[field] for field in ("token", "revision", "claim_id", "generation")}
    submission.update(operation_id=OPERATION, artifact_head="a" * 40, evidence="Disposable upgrade fixture")
    sent = send("POST", REVIEW + "/submit", submission, actor=3)
    exact = send("GET", f"{REVIEW}/receipts/{OPERATION}", actor=3)
    assert sent == exact
    status = send("GET", f"{LEASE}/status", actor=2)
    assert status["status"] == "claimed" and status["generation"] == active["generation"]
    return holder, active, status, submission, exact


def retained_claim(previous, upgraded):
    # The fixture has no prerequisites. All predecessor fields must survive unchanged.
    assert upgraded == {"dependency_blocked": False} | previous
    assert upgraded["dependency_blocked"] is False
    return upgraded


def exercise(previous, current, root, options):
    from rdf_revision_index import latest_schema_version

    root.mkdir(mode=0o700)
    store = root / "upgraded"
    with previous(store, crash_on_exit=True) as origin:
        send = sender(origin, options.signer)
        holder, active, status, submission, handoff = seed_previous(send, options.old_cli, root, origin)
    # Fault boundary: the earlier process is killed after the signed submission
    # commits and before the launcher takes any follow-up step.
    assert persisted_schema(store) == options.previous_schema

    current_schema = latest_schema_version()
    with current(store) as origin:
        send = sender(origin, options.signer)
        status = retained_claim(status, send("GET", f"{LEASE}/status", actor=2))
        for executable in (options.old_cli, options.cli):
            observed = json.loads(cli(executable, root, "status", "active", origin=origin, actor=2))
            assert observed == status
        # The loopback fixture chooses a new port at restart. Only the local
        # address is moved; the task, claim, signer and generation stay exact.
        binding = root / "binding.json"
        exact = {"origin": origin, "project": PROJECT, "ticket": "active",
                 "signer": holder, "claim": active["claim_id"], "generation": active["generation"]}
        with open(binding, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
            json.dump(exact, stream)
        bound = json.loads(cli(options.cli, root, "claim-next", "--execution-brief",
                               origin=origin, actor=2, binding=binding))
        assert bound["view"] == "bound" and bound["generation"] == active["generation"]
        assert bound["claim_id"] == active["claim_id"]
        # The v1 brief projection omits the wall-clock expiry. Verify the
        # same deadline in the complete signed status before and after intake.
        assert status["expires_at"] > 0
        assert "token" not in bound and "execution_brief" in bound
        assert send("GET", f"{LEASE}/status", actor=2) == status
        assert send("GET", f"{REVIEW}/receipts/{OPERATION}", actor=3) == handoff
        assert send("POST", REVIEW + "/submit", submission, actor=3) == handoff
        assert json.loads(binding.read_bytes()) == exact

        samples = []
        for _ in range(options.sample_count):
            start = perf_counter()
            assert send("GET", f"{LEASE}/status", actor=2) == status
            samples.append((perf_counter() - start) * 1000)
    assert persisted_schema(store) == current_schema

    # An in-place server downgrade must not open or mutate migrated state.
    # The old client remains supported against the new server above.
    with previous(store) as origin:
        sender(origin, options.signer)("GET", f"{LEASE}/status", actor=2, status=500)
    assert persisted_schema(store) == current_schema
    with current(store) as origin:
        send = sender(origin, options.signer)
        assert send("GET", f"{LEASE}/status", actor=2) == status
        assert send("GET", f"{REVIEW}/receipts/{OPERATION}", actor=3) == handoff

    clean = root / "clean"
    with current(clean) as origin:
        send = sender(origin, options.signer)
        owner = cli(options.cli, root, "pubkey", origin=origin).strip()
        send("POST", "/bootstrap", {"recipient": owner}, status=201)
        send("POST", "/nodes", {"id": "fresh", "path": "/task/fresh/", "title": "Fresh install"}, status=201)
        fresh = send("GET", "/tasks/fresh/status")
        assert fresh["status"] == "open"
    assert persisted_schema(clean) == current_schema

    return {"prior_schema": options.previous_schema, "current_schema": current_schema,
            "clean_status": fresh["status"], "retained_status": status["status"],
            "detached_state": handoff["state"], "bound_view": bound["view"],
            "interruption": "after-handoff-commit", "downgrade_http": 500,
            "handoff_replay": "same receipt", "old_client": "same status"}, {
                "workload": "signed retained-lease status",
                "samples": len(samples), "median_ms": round(median(samples), 2),
                "max_ms": round(max(samples), 2),
            }


def main():
    from rdf_revision_index import latest_schema_version

    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("old-cli", "cli", "previous-native", "native", "previous-worker-config", "worker-config", "signer"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--previous-schema", type=int, required=True)
    parser.add_argument("--previous-release", default="v1.38.0")
    parser.add_argument("--previous-commit", default="14d395a2a02cf292c60337071bf94c9d01997f98")
    parser.add_argument("--sample-count", type=int, default=12)
    parser.add_argument("--expected-input-sha256", type=Path,
                        help="JSON input inventory from an earlier reviewed run")
    options = parser.parse_args()
    if not 1 <= options.previous_schema < latest_schema_version():
        parser.error("previous schema must predate this checkout")
    if not 1 <= options.sample_count <= 100 or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", options.previous_release):
        parser.error("expected a stable predecessor and 1 to 100 samples")
    if not re.fullmatch(r"[a-f0-9]{40}", options.previous_commit):
        parser.error("previous commit must be a full Git SHA")
    binaries = ("old_cli", "cli", "previous_native", "native", "signer")
    configs = ("previous_worker_config", "worker_config")
    try:
        for name in (*binaries, *configs):
            setattr(options, name, getattr(options, name).resolve(strict=True))
        artifacts = {name: digest_file(getattr(options, name)) for name in binaries}
        artifacts.update({name: worker_input(getattr(options, name)) for name in configs})
        if options.expected_input_sha256:
            require_pins(artifacts, json.loads(options.expected_input_sha256.read_bytes()))
    except (OSError, ValueError) as error:
        parser.error(str(error))

    with TemporaryDirectory(prefix="tix-upgrade-matrix-") as temporary:
        root = Path(temporary).resolve()
        worker_paths = {}
        for name in configs:
            source = getattr(options, name)
            target = snapshot_worker(source, root / name)
            require_pins(worker_input(source), artifacts[name])
            require_pins(worker_input(target)["assets"], artifacts[name]["assets"])
            worker_paths[name] = target
        with patch.dict(os.environ, fixture_environment(root), clear=True):
            versions = {name: cli(getattr(options, name), root, "--version").strip()
                        for name in ("old_cli", "cli")}
            assert versions["old_cli"] == "tix " + options.previous_release[1:], "wrong predecessor CLI version"
            assert versions["old_cli"] != versions["cli"], "candidate and predecessor CLI versions match"
            implementations = (
                ("sqlite", lambda state, **kw: native(state, executable=options.previous_native, **kw),
                 lambda state, **kw: native(state, executable=options.native, **kw)),
                ("workerd", lambda state, **kw: worker(state, config=worker_paths["previous_worker_config"], _build=lambda *_: None, **kw),
                 lambda state, **kw: worker(state, config=worker_paths["worker_config"], _build=lambda *_: None, **kw)),
            )
            results = {}
            profiles = {}
            print(json.dumps({"input_sha256": artifacts, "cli_versions": versions,
                              "previous_release": options.previous_release,
                              "previous_commit": options.previous_commit}, sort_keys=True), flush=True)
            for label, prior, candidate in implementations:
                results[label], profiles[label] = exercise(prior, candidate, root / label, options)
                print(json.dumps({"host": label, "profile": profiles[label],
                                  "contract": results[label]}, sort_keys=True), flush=True)
            parity = require_parity(results["sqlite"], results["workerd"])
    print(json.dumps({"parity_sha256": parity, "coverage": "installed prebuilt loopback hosts"},
                     sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
