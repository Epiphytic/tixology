"""Check detached release lookup and the native slot across a local host restart."""

import argparse
from functools import partial
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from run import ROOT, native, worker
from rdf_revision_index import project_db, schema_version

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
from signing import authorize
sys.path.insert(0, str(ROOT / "integrations/agent-turn/scripts"))
from detached_handoff import PROTOCOL, checkpoint, encoded

PROJECT = "tixology"
INDEX = "task_detached_release_receipts_by_claim"


def request(origin, signer, route, payload=None, *, key=1):
    target = f"/projects/{PROJECT}{route}"
    method = "GET" if payload is None else "POST"
    body = None if payload is None else json.dumps(payload).encode()
    headers = {
        "Authorization": authorize(signer, origin, method, target, body, f"{key:064x}"),
        "Content-Type": "application/json",
    }
    address = urlsplit(origin)
    connection = http.client.HTTPConnection(address.hostname, address.port, timeout=15)
    try:
        connection.request(method, target, body, headers)
        reply = connection.getresponse()
        return reply.status, reply.read()
    finally:
        connection.close()


def expect(send, route, status=200, payload=None, *, key=1):
    actual, body = send(route, payload, key=key)
    assert actual == status, (route, status, actual, body)
    return body


def git(directory, *args):
    return subprocess.check_output(["git", "-C", directory, *args], text=True).strip()


def save(path, value):
    path.write_text(json.dumps(value) + "\n")


def signed_role(fixture, key, origin):
    env = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR") if name in os.environ}
    return {
        **env, "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": PROJECT,
        "XDG_CONFIG_HOME": str(fixture / "config"), "XDG_STATE_HOME": str(fixture / "state"),
        "TIXOLOGY_SECRET_KEY": f"{key:064x}", "PYTHONDONTWRITEBYTECODE": "1",
    }


def stage_runtime(directory, source, patch):
    directory.mkdir()
    for name in ("rollover.py", "detached_release.py", "guardian.py", "recovery-common.py"):
        shutil.copyfile(source / name, directory / name)
    expiry_module = source / "expired_reassignment.py"
    if expiry_module.is_file():
        shutil.copyfile(expiry_module, directory / expiry_module.name)
    if patch:
        if not expiry_module.is_file():
            expiry_patch = patch.with_name("expired-reassignment.patch")
            subprocess.run(["git", "apply", "--check", expiry_patch], cwd=directory, check=True)
            subprocess.run(["git", "apply", expiry_patch], cwd=directory, check=True)
            shutil.copyfile(patch.with_name(expiry_module.name), directory / expiry_module.name)
        subprocess.run(["git", "apply", "--check", patch], cwd=directory, check=True)
        subprocess.run(["git", "apply", patch], cwd=directory, check=True)


def configure_fixture_origin(runtime, origin, previous_origin=None):
    # Preserve the installed module when the fixture moves between disposable hosts.
    for address in (origin, previous_origin):
        if address is None:
            continue
        parsed = urlsplit(address)
        if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("the receipt upgrade fixture requires a loopback service")
    module = runtime / "recovery-common.py"
    source = module.read_text()
    previous_pin = repr(previous_origin or "https://tix.dev.epiphytic.org")
    if source.count(previous_pin) != 1:
        raise ValueError("unexpected deployment origin pin in the operator template")
    module.write_text(source.replace(previous_pin, repr(origin)))


def checkout(runtime, index):
    slot = runtime / f"slot-{index}"
    work = slot / "work"
    work.mkdir(parents=True)
    git(work, "init", "-q", "-b", "main")
    git(work, "config", "user.name", "Rollover Fixture")
    git(work, "config", "user.email", "fixture@example.test")
    git(work, "config", "commit.gpgsign", "false")
    git(work, "commit", "-qm", "reviewed", "--allow-empty")
    base = git(work, "rev-parse", "HEAD")
    git(work, "remote", "add", "origin", str(work))
    git(work, "switch", "-q", "--detach", "main")
    git(work, "commit", "-qm", "candidate", "--allow-empty")
    return slot, work, base, git(work, "rev-parse", "HEAD")


def bind(slot, previous, successor):
    save(slot / "active.json", previous)
    binding = slot / "loop" / "claim-successor" / "binding.json"
    binding.parent.mkdir(parents=True, exist_ok=True)
    save(binding, successor)
    save(slot / "plugin-runtime.json", {"source": "reviewed"})
    save(slot / "detached-review-runtime.json", {"reviewed_deployed_source": "reviewed"})
    return binding


def rollover(runtime, slot, binding, cli, fixture, origin):
    return subprocess.run(
        [sys.executable, runtime / "rollover.py", slot],
        env={**signed_role(fixture, 2, origin), "TIXOLOGY_TURN_BINDING": str(binding),
             "TIXOLOGY_TURN_BINARY": str(cli)},
        capture_output=True, text=True, timeout=35,
    )


def claim(send, ticket):
    info = json.loads(expect(send, f"/tasks/{ticket}/claim", payload={"lease_seconds": 900}, key=2))
    return info, {"ticket": ticket, "claim": info["claim_id"], "generation": info["generation"]}


def by_claim(route, exact):
    return f"{route}/receipts/by-claim?claim={exact['claim']}&generation={exact['generation']}"


def schema(state, version, indexed):
    with sqlite3.connect(project_db(state)) as db:
        assert schema_version(db) == version
        objects = dict(db.execute(
            "SELECT name, type FROM sqlite_schema WHERE name IN (?, ?, ?, ?, ?)",
            (INDEX, "task_actions_command_history", "rdf_stages_named_transfer",
             "rdf_index_stage_gc", "workflow_build_start_transition_insert"),
        ))
        assert objects.pop(INDEX, None) == ("index" if indexed else None)
        assert objects.pop("workflow_build_start_transition_insert", None) == ("trigger" if version >= 51 else None)
        expected = {"task_actions_command_history": "index"}
        if version >= 48:
            expected["rdf_stages_named_transfer"] = "index"
        if version >= 50:
            expected["rdf_index_stage_gc"] = "index"
        assert objects == expected, (version, objects, expected)


def exercise(open_host, previous, current, signer, cli, pool, root, baseline, previous_schema):
    runtime = root / "operator"
    old_runtime = root / "old-operator"
    archive = root / "checkpoints"
    archive.mkdir(mode=0o700)
    state = root / "service"
    stage_runtime(old_runtime, pool, None)
    stage_runtime(runtime, pool, ROOT / "integrations/native-pool/rollover-receipt.patch")
    old_version = []
    examples = []
    with open_host(state, previous) as origin:
        previous_origin = origin
        configure_fixture_origin(old_runtime, origin)
        send = partial(request, origin, signer)
        owner, builder, reviewer = (
            subprocess.check_output([cli, "pubkey"], env=signed_role(root, key, origin),
                                    text=True).strip() for key in (1, 2, 3)
        )
        expect(send, "/bootstrap", 201, {"recipient": owner})
        for ticket in ("submit", "hold", "successor"):
            expect(send, "/nodes", 201, {"id": ticket, "path": f"/task/{ticket}/", "title": ticket})
            expect(send, "/grants", 201, {
                "id": f"builder-{ticket}", "parent_id": "root-task", "recipient": builder,
                "branch": f"/task/{ticket}/", "actions": ["read", "claim"],
            })
            expect(send, "/grants", 201, {
                "id": f"reviewer-{ticket}", "parent_id": "root-task", "recipient": reviewer,
                "branch": f"/task/{ticket}/", "actions": ["read", "claim", "approve", "write"],
            })
        _, successor = claim(send, "successor")
        successor.update(project=PROJECT, signer=builder)
        for index, action in enumerate(("submit", "hold"), 1):
            slot, work, base, head = checkout(runtime, index)
            info, exact = claim(send, action)
            exact["signer"] = builder
            route = f"/tasks/{action}/detached-review"
            fields = {"artifact_head": head, "evidence": "Verified local QA"}
            if action == "hold":
                fields = {"next_owner": reviewer, "evidence": checkpoint(archive, work, exact)}
            intent = {"project": PROJECT, "protocol": PROTOCOL, "action": action,
                      "ticket": action, "claim": exact["claim"], "generation": exact["generation"],
                      "revision": info["revision"], **fields}
            operation = hashlib.sha256(encoded(intent).encode()).hexdigest()
            original = expect(send, f"{route}/{action}", payload={
                "operation_id": operation, "revision": info["revision"], "token": info["token"],
                "claim_id": exact["claim"], "generation": exact["generation"], **fields,
            }, key=2)
            direct = f"{route}/receipts/{operation}"
            assert expect(send, direct, key=2) == original
            if action == "submit":
                review = json.loads(expect(send, f"{route}/acquire", payload={
                    "operation_id": "acquire-old", "handoff_operation_id": operation, "lease_seconds": 900,
                }, key=3))
                expect(send, f"{route}/decision", payload={
                    "operation_id": "changes-old", "handoff_operation_id": operation,
                    "review_generation": review["review_generation"],
                    "decision": "changes_requested", "evidence": "Change required",
                }, key=3)
            else:
                expect(send, f"{route}/resume", payload={
                    "operation_id": "resume-old", "handoff_operation_id": operation, "evidence": "Resume",
                }, key=3)
            newer, replacement = claim(send, action)
            assert replacement["generation"] != exact["generation"]
            later = expect(send, f"{route}/submit", payload={
                "operation_id": f"newer-{action}", "revision": newer["revision"], "token": newer["token"],
                "claim_id": replacement["claim"], "generation": replacement["generation"],
                "artifact_head": base, "evidence": "Newer release",
            }, key=2)
            authority = expect(send, route, key=2)
            assert json.loads(authority)["generation"] == replacement["generation"]
            old_version.append((route, exact, direct, original, authority))
            old_slot = old_runtime / slot.name
            shutil.copytree(slot, old_slot)
            git(old_slot / "work", "remote", "set-url", "origin", str(old_slot / "work"))
            old_binding = bind(old_slot, exact, {**successor, "origin": origin})
            result = rollover(old_runtime, old_slot, old_binding, cli, root, origin)
            assert result.returncode and "requires verified completion" in result.stderr, result.stderr
            assert git(old_slot / "work", "rev-parse", "HEAD") == head
            assert json.loads((old_slot / "active.json").read_text()) == exact
            assert not (old_slot / "rollovers.ndjson").exists()
            assert not (old_binding.with_suffix(".json.sqlite3")).exists()
            pinned = {**exact, "operation_id": operation, "revision": json.loads(original)["revision"]}
            bind(old_slot, pinned, {**successor, "origin": origin})
            result = rollover(old_runtime, old_slot, old_binding, cli, root, origin)
            assert result.returncode == 0, result.stderr
            assert git(old_slot / "work", "rev-parse", "HEAD") == base
            print(f"{action}: old operator preserves missing-pointer checkout and advances with exact pointer",
                  flush=True)
            examples.append((slot, work, base, head, replacement, later, operation))

    schema(state, previous_schema, False)
    if not baseline:
        database = project_db(state)
        with sqlite3.connect(database) as db:
            db.execute(f"CREATE INDEX {INDEX} ON task_detached_review_receipts(operation_id)")
        with open_host(state, current) as origin:
            expect(partial(request, origin, signer), old_version[0][2], 500, key=2)
        schema(state, previous_schema, True)
        with sqlite3.connect(database) as db:
            db.execute(f"DROP INDEX {INDEX}")
        schema(state, previous_schema, False)

    with open_host(state, previous if baseline else current) as origin:
        configure_fixture_origin(runtime, origin)
        configure_fixture_origin(old_runtime, origin, previous_origin)
        send = partial(request, origin, signer)
        unavailable = []
        for record, example in zip(old_version, examples):
            route, exact, direct, original, authority = record
            slot, work, base, head, replacement, later, operation = example
            assert expect(send, route, key=2) == authority
            assert expect(send, direct, key=2) == original
            binding = bind(slot, exact, {**successor, "origin": origin})
            status, response = send(by_claim(route, exact), key=2)
            if baseline:
                result = rollover(runtime, slot, binding, cli, root, origin)
                assert status == 404, (route, status, response)
                assert result.returncode != 0 and "requires verified completion" in result.stderr, result.stderr
                assert git(work, "rev-parse", "HEAD") == head
                assert json.loads((slot / "active.json").read_text()) == exact
                assert not (slot / "rollovers.ndjson").exists()
                unavailable.append(route)
                continue
            assert (status, response) == (200, original), (route, status, response)
            assert expect(send, by_claim(route, replacement), key=2) == later
            expect(send, by_claim(route, {**exact, "generation": replacement["generation"]}), 404, key=2)
            expect(send, by_claim(route, {**exact, "claim": replacement["claim"]}), 404, key=2)
            expect(send, by_claim(route, exact), 404, key=3)
            pin = {
                "operation_id": operation, "revision": json.loads(original)["revision"], "release_head": head,
            }
            git(work, "remote", "set-url", "origin", str(root / "missing-origin"))
            result = rollover(runtime, slot, binding, cli, root, origin)
            assert result.returncode != 0, result.stderr
            assert git(work, "rev-parse", "HEAD") == head
            assert not (slot / "rollovers.ndjson").exists()
            pinned = json.loads((slot / "active.json").read_text())
            assert pinned == {**exact, **pin}

            old_slot = old_runtime / slot.name
            git(old_slot / "work", "switch", "--detach", head)
            old_binding = bind(old_slot, pinned, {**successor, "origin": origin})
            result = rollover(old_runtime, old_slot, old_binding, cli, root, origin)
            assert result.returncode == 0, result.stderr
            assert git(old_slot / "work", "rev-parse", "HEAD") == base

            git(work, "remote", "set-url", "origin", str(work))
            result = rollover(runtime, slot, binding, cli, root, origin)
            assert result.returncode == 0, result.stderr
            assert git(work, "rev-parse", "HEAD") == base
            ref = f"refs/native-pool-releases/{slot.name}/{exact['ticket']}/{exact['generation']}"
            assert git(work, "rev-parse", ref) == head
            journal = json.loads((slot / "rollovers.ndjson").read_text())
            assert journal["prior_release"] == pin
            assert json.loads((slot / "active.json").read_text())["generation"] == successor["generation"]
            print(f"{exact['ticket']}: exact bytes, scoped misses, unchanged authority, durable pin and rollback",
                  flush=True)
    assert not unavailable, f"historical lookup returned 404 and patched operator stayed blocked for {unavailable}"
    schema(state, 52, True)

    # An older service and the current operator have separate rollback rules.
    # A service that only supports the older schema must reject the new store.
    with open_host(state, previous) as origin:
        expect(partial(request, origin, signer), old_version[0][2], 500, key=2)
    with open_host(state, current) as origin:
        for _, _, direct, original, _ in old_version:
            assert expect(partial(request, origin, signer), direct, key=2) == original

    fresh_state = root / "fresh"
    with open_host(fresh_state, current) as origin:
        expect(partial(request, origin, signer), "/bootstrap", 201, {"recipient": owner})
    schema(fresh_state, 52, True)
    print(f"Schema {previous_schema} to 52: missing index added, wrong index rejected, fresh and reopened stores verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "workerd"))
    parser.add_argument("previous", type=Path)
    parser.add_argument("current", type=Path)
    parser.add_argument("--previous-schema", choices=(47, 50, 51), type=int, required=True)
    parser.add_argument("--signer", required=True, type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--pool", required=True, type=Path)
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()

    def open_host(state, path):
        return native(state, executable=path) if args.host == "native" else worker(state, config=path)

    with tempfile.TemporaryDirectory(prefix="tix-detached-upgrade-") as state:
        exercise(open_host, args.previous.resolve(), args.current.resolve(), args.signer.resolve(),
                 args.cli.resolve(), args.pool.resolve(), Path(state).resolve(), args.baseline,
                 args.previous_schema)
