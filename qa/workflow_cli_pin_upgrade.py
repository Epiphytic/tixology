"""Compare two CLI versions against persisted workflow pins on disposable hosts."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
from statistics import median, quantiles
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from run import ROOT, native, worker

PROJECT = "workflow-cli-pin-upgrade"
PRIVATE_KEY = f"{1:064x}"  # The public signing fixture used by qa/run.py.
WORKFLOW = "https://tixology.dev/workflows/predetermined-tree"
ORIGINAL = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c"
SOURCE = ROOT / "crates/workflow/packages/predetermined-tree.ttl"


def cli(binary, root, *args, origin=None, stdin=None):
    env = {
        "PATH": os.environ["PATH"],
        "XDG_CONFIG_HOME": str(root),
        "TIXOLOGY_SECRET_KEY": PRIVATE_KEY,
    }
    if origin:
        env.update(TIXOLOGY_ORIGIN=origin, TIXOLOGY_PROJECT=PROJECT)
    result = subprocess.run(
        [binary, *args], input=stdin, capture_output=True, text=True,
        env=env, cwd=root, timeout=10,
    )
    assert result.returncode == 0, (binary, args, result.stderr)
    return result.stdout


@contextmanager
def native_host(root, executable):
    with native(root, executable=executable, environment={"PATH": os.environ["PATH"]}) as origin:
        yield origin


def verify_pins(label, host, old, new):
    with TemporaryDirectory(prefix=f"workflow-cli-pins-{label}-") as directory:
        root = Path(directory)

        def request(binary, *args, stdin=None):
            return json.loads(cli(binary, root, *args, origin=origin, stdin=stdin))

        def post(route, body):
            return request(old, "request", "POST", route, "--json", "-", stdin=json.dumps(body))

        def create_task(task):
            post("/nodes", {"id": task, "path": f"/task/release/{task}/", "title": task})

        def read_pins(prior, successor):
            for binary in [old, new]:
                assert request(binary, "workflow", "status", "original") == prior
                assert request(binary, "workflow", "status", "future")["workflow"]["digest"] == successor

        with host(root / "db") as origin:
            request(old, "bootstrap")
            post("/phases", {"id": "release", "path": "/task/release/"})
            create_task("original")
            original = request(old, "workflow", "accept", "original", "--digest", ORIGINAL)
            assert original["workflow"]["digest"] == ORIGINAL
            prior = request(old, "workflow", "status", "original")

            request(new, "workflow", "catalog", "install")
            candidate = root / "new-workflow.ttl"
            candidate.write_text(
                SOURCE.read_text().replace('w:version "1.0.0"', 'w:version "1.0.1+project.pin-upgrade"')
            )
            successor = request(new, "workflow", "validate", candidate)["digest"]
            assert successor != ORIGINAL
            request(new, "workflow", "packages", "admit", candidate)
            request(
                new, "workflow", "activate", WORKFLOW, "--digest", successor,
                "--expected-generation", "0", "--operation-key", "upgrade",
            )
            create_task("future")
            future = request(new, "workflow", "accept", "future", "--digest", successor)
            assert future["workflow"]["digest"] == successor
            read_pins(prior, successor)

        with host(root / "db") as origin:
            read_pins(prior, successor)

    print(f"{label}: both CLI versions agree before and after restart ({ORIGINAL}, {successor})")


def profile_catalog(binary, samples):
    with TemporaryDirectory(prefix="workflow-cli-catalog-profile-") as directory:
        root = Path(directory)
        cli(binary, root, "workflow", "catalog", "install")
        config = root / "tixology/workflow-catalog.json"
        source = SOURCE.read_text()
        for index in range(30):
            cli(
                binary, root, "workflow", "catalog", "add", "-",
                stdin=source.replace(WORKFLOW, f"urn:example:catalog-profile:{index}"),
            )
        total = len(json.loads(config.read_text())["entries"])
        print(f"Catalog: {total} entries, {config.stat().st_size} bytes")

        def measure(label):
            times = []
            for _ in range(samples):
                started = perf_counter()
                cli(binary, root, "pubkey")
                times.append((perf_counter() - started) * 1000)
            p95 = quantiles(times, n=100)[94]
            print(f"{label}: n={samples}, median={median(times):.2f} ms, p95={p95:.2f} ms")

        measure("No consent")
        cli(binary, root, "workflow", "catalog", "consent", "enable")
        measure("Consent enabled, bundle already installed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-cli", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--new-cli", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--native-bin", type=lambda path: Path(path).resolve())
    parser.add_argument("--worker-config", type=lambda path: Path(path).resolve())
    parser.add_argument("--profile-launches", type=int, default=0)
    options = parser.parse_args()
    if not (options.native_bin or options.worker_config or options.profile_launches):
        parser.error("provide --native-bin, --worker-config or --profile-launches")
    if options.profile_launches and options.profile_launches < 2:
        parser.error("--profile-launches must be at least two")
    versions = [
        subprocess.check_output([binary, "--version"], text=True, timeout=5).strip()
        for binary in (options.old_cli, options.new_cli)
    ]
    assert versions[0] != versions[1], versions
    print(f"Comparing {versions[0]} and {versions[1]}", flush=True)
    if options.native_bin:
        verify_pins(
            "native", lambda state: native_host(state, options.native_bin),
            options.old_cli, options.new_cli,
        )
    if options.worker_config:
        verify_pins(
            "workerd", lambda state: worker(state, config=options.worker_config),
            options.old_cli, options.new_cli,
        )
    if options.profile_launches:
        profile_catalog(options.new_cli, options.profile_launches)


if __name__ == "__main__":
    main()
