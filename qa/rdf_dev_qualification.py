"""Test interrupted staged import and legacy inline refusal with two real clients."""
import argparse
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from rdflib import Graph
from rdflib.compare import isomorphic

from rdf_revision_index import ROUTE, manifest, pack
from run import native, worker

DEV = "https://tix.dev.epiphytic.org"
PROJECT = "tixology"
DESTINATION = "/spec/qa/rdf/"
OLD = "f14b0df854097c277be1d42927697a9d03a2bccd7b5513ddc66c5c8a5cea961f"
CREATED = {"created": 1, "updated": 0, "skipped": 0}


class QualificationError(ValueError):
    """A fixed local diagnostic safe to print without child process output."""


def target(dev, origin, project, source):
    if (not dev or origin != DEV or project != PROJECT
            or not re.fullmatch("qa-rdf-[0-9a-f]{32}", source or "")):
        raise QualificationError("expected explicit dev target and unique QA source")


def begin(post, binding, envelope):
    status = post(ROUTE + "/version", binding)
    if type(status["version"]) is not int or status["version"] != 0:
        raise QualificationError("source is not absent")
    return post(ROUTE, envelope)


def accepted(row, stage, count):
    missing = row["missing"]
    offset = count - len(missing)
    if (row["id"] != stage or row["state"] != "staged" or row["version"] != 0
            or not 0 < offset < count or missing != list(range(offset, count))):
        raise QualificationError("expected same partially acknowledged stage")
    return offset


def interrupt(child, status, stage, count):
    try:
        for _ in range(12):
            if child.poll() is not None:
                raise QualificationError("import exited before interruption")
            row = status()
            if row["missing"] != list(range(count)):
                return accepted(row, stage, count)
        raise QualificationError("no accepted part within poll budget")
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=10)


def reopen(status, repeat_begin, stage, count, observed):
    retained = accepted(status(), stage, count)
    resumed = accepted(repeat_begin(), stage, count)
    # A response can still be in flight at termination. Require monotonic
    # progress and a matching post-reopen snapshot before running the importer.
    confirmed = accepted(status(), stage, count)
    if not observed <= retained <= resumed == confirmed:
        raise QualificationError("unexpected accepted part history")
    return confirmed


def conflict(code, error):
    if code != 1 or b"HTTP 409" not in error or b"import conflict" not in error:
        raise QualificationError("legacy writer did not return an import conflict")


def invoke(command, *, data=None, env=None, label):
    result = subprocess.run(command, input=data, env=env, capture_output=True, timeout=120)
    if result.returncode:
        raise QualificationError(f"{label} failed")
    return result.stdout


def exercise(old, new, root, origin, source, env):
    # Local children receive only the fixture environment. Dev children inherit
    # the existing signing session without reading or constructing its settings.
    options = ["--origin", origin, "--project", PROJECT]
    binding = dict(destination=DESTINATION, source=source)
    operation = source + "-initial"
    raw = b"".join(f'<urn:qa:{i:04}> <urn:p> "entry-{i:04}" .\n'.encode() for i in range(2560))
    parts = pack(raw.splitlines(keepends=True))
    count = len(parts)
    path = root / "fixture.ttl"
    path.write_bytes(raw)
    common = ["import", "turtle", DESTINATION, source]
    policy = ["--policy", "conflict_on_change"]
    publish = [new, *options, *common, path, *policy, "--operation", operation, "--expected-version", "0"]

    def run(*args, data=None, label):
        return invoke([new, *options, *args], data=data, env=env, label=label)

    def post(route, value):
        return json.loads(run("request", "POST", route, "--json", "-",
                              data=json.dumps(value).encode(), label="signed request"))

    def get(route):
        return json.loads(run("request", "GET", route, label="signed status"))

    preflight = json.loads(run(*common, path, "--preflight", label="preflight"))
    if preflight != dict(manifest=manifest(parts), raw_sha256=sha256(raw).hexdigest()):
        raise QualificationError("unexpected local encoding")
    if env is not None:
        run("bootstrap", label="local bootstrap")
    caps = get(ROUTE)
    if caps["protocol"] != "rdf-stage-v1" or caps["publication"]["validation"] != "generation-v1":
        raise QualificationError("missing staged validation protocol")
    envelope = dict(**binding, expected_version=0, operation=operation,
                    policy="conflict_on_change", manifest=preflight["manifest"])
    initial = begin(post, binding, envelope)
    stage = initial["id"]
    if (not re.fullmatch("[0-9a-f]{64}", stage) or initial["state"] != "staged"
            or initial["version"] != 0 or initial["missing"] != list(range(count))):
        raise QualificationError("expected a new empty stage")
    status = partial(get, ROUTE + "/" + stage)
    child = subprocess.Popen(publish, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    observed = interrupt(child, status, stage, count)
    resumed = reopen(status, partial(post, ROUTE, envelope), stage, count, observed)
    if post(ROUTE + "/version", binding)["version"] != 0:
        raise QualificationError("partial transfer changed the published head")
    receipt = json.loads(invoke(publish, env=env, label="resume"))
    committed = status()
    if (receipt != CREATED or committed["id"] != stage or committed["state"] != "committed"
            or committed["version"] != 1 or committed["missing"] or committed["active"] is not True
            or committed["active_version"] != 1 or committed["result"] != receipt):
        raise QualificationError("resumed commit did not match original stage")

    def verify_head():
        if post(ROUTE + "/version", binding)["version"] != 1:
            raise QualificationError("unexpected published version")
        selection = json.dumps(dict(**binding, mode="import")).encode()
        exported = run("export", "turtle", "-", data=selection, label="source export")
        if not isomorphic(Graph().parse(data=raw, format="turtle"), Graph().parse(data=exported, format="turtle")):
            raise QualificationError("changed exported graph")

    verify_head()
    legacy = subprocess.run([old, *options, *common, "-", *policy], env=env,
                            input=b'<urn:qa:0000> <urn:p> "divergent" .\n', capture_output=True, timeout=60)
    conflict(legacy.returncode, legacy.stderr)
    verify_head()
    if status() != committed:
        raise QualificationError("legacy request changed committed receipt")
    return dict(parts=count, statements=2560, accepted_before_resume=resumed,
                version=1, legacy_status=409, isomorphic=True, sha256=preflight["raw_sha256"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-cli", required=True, type=lambda p: Path(p).resolve())
    parser.add_argument("--new-cli", required=True, type=lambda p: Path(p).resolve())
    parser.add_argument("--host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--origin")
    parser.add_argument("--project")
    parser.add_argument("--source")
    args = parser.parse_args()
    if args.dev:
        target(args.dev, args.origin, args.project, args.source)
        if args.host or args.native or args.worker_config:
            parser.error("dev mode excludes local host options")
    elif any(v is not None for v in (args.origin, args.project, args.source)):
        parser.error("remote options require --dev")
    if sha256(args.old_cli.read_bytes()).hexdigest() != OLD:
        raise QualificationError("expected pinned tix 0.8.0")
    with TemporaryDirectory(prefix="tix-cli-proof-") as directory:
        root = Path(directory)
        proof = partial(exercise, args.old_cli, args.new_cli, root)
        if args.dev:
            print(json.dumps(dict(host="dev", **proof(DEV, args.source, None))))
            return
        env = dict(PATH=os.defpath, HOME=directory, XDG_CONFIG_HOME=str(root / "config"),
                   XDG_STATE_HOME=str(root / "state"), TIXOLOGY_SECRET_KEY=f"{1:064x}")
        hosts = {"native": partial(native, release=True, executable=args.native),
                 "workerd": partial(worker, config=args.worker_config)}
        for label in [args.host] if args.host else hosts:
            with hosts[label](root / label) as origin:
                result = proof(origin, "qa-rdf-" + "1"*32, env)
            print(json.dumps(dict(host=label, **result)), flush=True)


if __name__ == "__main__":
    try:
        main()
    except QualificationError as exc:
        raise SystemExit(str(exc)) from None
    except Exception:
        raise SystemExit("qualification failed, verify the fixture state before retrying") from None
