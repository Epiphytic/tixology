"""Qualify staged lifecycle admission on disposable SQLite and Workerd hosts."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import importlib.util
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp
from threading import Barrier
import tomllib
import unittest
from unittest.mock import patch

from rdf_revision_index import latest_schema_version, project_db, schema_version
import run
from run import ROOT

sys.path.insert(0, str(ROOT / "crates/native/scripts"))
from workflow_preview_gate import BRANCH, PROJECT, TASK, TREE, WORKFLOW, signed
from signing import OPERATOR, build_signer


PACKAGES = {
    "predetermined-tree": (
        "cc161ab704e1432894db3de8bdbc7f106c81709540fcbc82523681487313ce13",
        "0f19db30b88a900fd8de808a762e6ef271a6287b996d0d54d338b3b14fd00db7",
    ),
    "suggestion-pool": (
        "7be7a1e562b7ff7bf5b86defe14da2f40a8dbf723a2f57d94f2e4d93915a33f4",
        "040d8076639e248fc37fd98c52edc7819a27a3bcb9731e6b9387ee15dd6ac992",
    ),
}
CLAIM_DIGEST = "2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63"
CLAIM_SOURCE_HASH = "a5b4d15033d3b823bd7d4fbc347053d3cb7ca253543a753a619ad513afe28641"
CLAIM_SOURCE_FILE = "predetermined-tree-lifecycle-claim-preview.ttl"
WORKING_DIGEST = "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91"
WORKING_SOURCE_HASH = "16e1240f186c25346a048a4c3c0fa0858da0ec67e1df060d96ca4898873195c2"
WORKING_SOURCE_FILE = "predetermined-tree-lifecycle-working-preview.ttl"
ADMISSION_FIXTURES = [
    (family, f"{family}-lifecycle-preview.ttl", "0.3.0-preview", *details)
    for family, details in PACKAGES.items()
] + [
    ("predetermined-tree", CLAIM_SOURCE_FILE, "0.4.0-preview", CLAIM_DIGEST, CLAIM_SOURCE_HASH),
    ("predetermined-tree", WORKING_SOURCE_FILE, "0.5.0-preview", WORKING_DIGEST, WORKING_SOURCE_HASH),
]
WORKFLOW_IRI = "https://tixology.dev/workflows/"
PACKAGES_ROUTE = PROJECT + "/workflow/packages"
ACTIVATIONS = PROJECT + "/workflow/activations"
CANDIDATE = PROJECT + "/tasks/lifecycle-candidate"
HARNESS_INPUTS = (
    "crates/identity/Cargo.lock",
    "crates/identity/Cargo.toml",
    "crates/identity/src/jwt.rs",
    "crates/identity/src/lib.rs",
    "crates/identity/src/main.rs",
    "crates/identity/src/spiffe.rs",
    "crates/identity/src/trust.rs",
    "crates/native/scripts/signing.py",
    "crates/worker/tests/local.py",
    "crates/worker/wrangler.toml",
    "qa/fixtures/federated-auth.json",
    "qa/fixtures/jwt-config.json",
    "qa/rdf_revision_index.py",
    "qa/run.py",
    "qa/test_lifecycle_staged_admission.py",
    "qa/workflow_preview_gate.py",
)
BINDING_ENV = {
    "harness_revision": "TIXOLOGY_LIFECYCLE_HARNESS_REVISION",
    "harness_sha256": "TIXOLOGY_LIFECYCLE_HARNESS_SHA256",
    "engine_revision": "TIXOLOGY_LIFECYCLE_ENGINE_REVISION",
}


def qualification_at_head():
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    subprocess.run(["git", "diff", "--quiet", revision], cwd=ROOT, check=True)
    # SHA-256 of a versioned manifest. Each line has the lowercase SHA-256 of
    # the Git blob, two spaces, the repository-relative path, and LF.
    manifest = sha256(b"tixology-lifecycle-harness-v1\n")
    for path in sorted(HARNESS_INPUTS):
        blob = subprocess.check_output(["git", "show", f"{revision}:{path}"], cwd=ROOT)
        if (ROOT / path).read_bytes() != blob:
            raise ValueError(f"Harness input differs from {revision}: {path}")
        manifest.update(f"{sha256(blob).hexdigest()}  {path}\n".encode("ascii"))
    with (ROOT / "crates/domain/Cargo.toml").open("rb") as cargo:
        version = tomllib.load(cargo)["package"]["version"]
    return {
        "harness_revision": revision,
        "harness_sha256": manifest.hexdigest(),
        "engine_revision": revision,
        "engine_version": version,
    }


def predecessor(path, revision):
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=path, text=True).strip()
    if actual != revision:
        raise ValueError(f"expected predecessor {revision}, got {actual}")
    subprocess.run(["git", "diff", "--quiet", "HEAD"], cwd=path, check=True)
    spec = importlib.util.spec_from_file_location("predecessor_run", Path(path) / "qa/run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stored_schema_version(state):
    with closing(sqlite3.connect(project_db(state))) as db:
        return schema_version(db)


def qualification_worker_config(source, preview, directory, cache, environment, runtime_binding):
    key = (source, preview, tuple(environment.get(key) for key in BINDING_ENV.values()),
           tuple(runtime_binding.items()))
    if key in cache:
        return cache[key]
    # Each Wrangler process watches its bundled files. A private output path also
    # isolates the running server from other feature builds in the same checkout.
    work = Path(mkdtemp(prefix="worker-build-", dir=directory))
    crate = source / "crates/worker"
    output = work / "build"
    command = ["worker-build", "--release", "--locked", "--out-dir", str(output)]
    if preview:
        command.extend(["--features", "workflow-role-preview"])
    subprocess.run(command, cwd=crate, env=environment, check=True)
    if not (output / "worker/shim.mjs").is_file():
        raise RuntimeError("Worker build did not produce its Wrangler entry point")
    text = (crate / "wrangler.toml").read_text()
    build = '[build]\ncommand = "worker-build --release --locked"\n'
    if text.count(build) != 1 or 'main = "build/worker/shim.mjs"' not in text:
        raise ValueError("Unexpected local Worker build configuration")
    config = work / "wrangler.toml"
    text = text.replace(build, "")
    if runtime_binding:
        text += "\n[vars]\n" + "".join(f'{key} = "{value}"\n' for key, value in runtime_binding.items())
    config.write_text(text)
    cache[key] = config
    return config


class StagedLifecycleAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_root = cls.enterClassContext(TemporaryDirectory(prefix="staged-workerd-"))
        cls.worker_configs = {}

    def host(self, module, name, state, preview, runtime_only=False):
        runtime_binding = {key: os.environ[key] for key in BINDING_ENV.values()} if runtime_only else {}
        build_env = {key: value for key, value in os.environ.items() if key not in runtime_binding}
        if name == "native":
            if not runtime_only:
                return module.native(state, workflow_role_preview=preview)
            manifest = module.ROOT / "crates/native/Cargo.toml"
            subprocess.run([
                "cargo", "build", "--locked", "--features", "workflow-role-preview",
                "--manifest-path", manifest,
            ], env=build_env, check=True)
            return module.native(state, executable=module.cargo_target(manifest) / "debug/tixology-native")
        config = qualification_worker_config(
            module.ROOT, preview, self.build_root, self.worker_configs, build_env, runtime_binding,
        )
        return module.worker(state, config=config)

    def run_hosts(self, preview, predecessors=(), *, runtime_only=False):
        qualification = qualification_at_head()
        print(f"Hosted staged-admission inputs: {qualification}", flush=True)
        with TemporaryDirectory(prefix="tix-lifecycle-settings-") as settings:
            isolated = {
                name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")
            }
            isolated.update(
                XDG_CONFIG_HOME=settings,
                XDG_STATE_HOME=settings,
                CLOUDFLARE_CF_FETCH_ENABLED="false",
                CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(settings) / "registry"),
                **{variable: qualification[field] for field, variable in BINDING_ENV.items()},
            )
            with patch.dict(os.environ, isolated, clear=True):
                signer = build_signer()
                for host in ("native", "worker"):
                    with self.subTest(host=host), TemporaryDirectory() as state:
                        previous = None
                        for version, old in predecessors:
                            with self.host(old, host, state, True) as origin:
                                if version == 52:
                                    previous = self.seed(origin, signer, preview)
                                else:
                                    self.assertEqual(self.read_state(origin, signer, preview), previous)
                            self.assertEqual(stored_schema_version(state), version)
                        with self.host(run, host, state, preview, runtime_only) as origin:
                            self.exercise(origin, signer, preview, qualification, previous, runtime_only)
                        self.assertEqual(stored_schema_version(state), latest_schema_version())
                        with closing(sqlite3.connect(project_db(state))) as db:
                            digests = {entry[3] for entry in ADMISSION_FIXTURES}
                            staged = digests if preview and not runtime_only else set()
                            rows = db.execute("SELECT digest FROM workflow_lifecycle_staged_admissions")
                            self.assertEqual({digest for (digest,) in rows}, staged)
                            for digest in digests:
                                self.assertEqual(db.execute(
                                    "SELECT digest FROM workflow_packages WHERE digest = ?", (digest,),
                                ).fetchall(), [(digest,)] if digest in staged else [])
                                self.assertIsNone(db.execute(
                                    "SELECT 1 FROM workflow_package_admissions WHERE digest = ?", (digest,),
                                ).fetchone())

    def test_preview(self):
        self.run_hosts(True)

    def test_default(self):
        self.run_hosts(False)

    def test_upgrade(self):
        paths = [os.environ.get(f"TIXOLOGY_LIFECYCLE_SCHEMA_{version}") for version in (52, 53)]
        if not any(paths):
            self.skipTest("set TIXOLOGY_LIFECYCLE_SCHEMA_52 and TIXOLOGY_LIFECYCLE_SCHEMA_53")
        self.assertTrue(all(paths), "both predecessor checkouts are required")
        self.run_hosts(True, (
            (52, predecessor(paths[0], "177a3ef4ffe35fd0377027201a9b5c7a5b0b2c62")),
            (53, predecessor(paths[1], "ff17b3debc22cea8683b93eaab01ba05b5e0eb8e")),
        ))

    def test_without_build_binding(self):
        self.run_hosts(True, runtime_only=True)

    def read_state(self, origin, signer, preview):
        return (
            signed(origin, signer, "GET", ACTIVATIONS),
            signed(origin, signer, "GET", WORKFLOW) if preview else None,
        )

    def seed(self, origin, signer, preview):
        def send(*args, **kwargs):
            return signed(origin, signer, *args, **kwargs)

        send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
        send("POST", PROJECT + "/phases", {"id": "release", "path": BRANCH}, expected=201)
        send("POST", PROJECT + "/phases/release/accept", {"tasks": []})
        if preview:
            send("POST", PROJECT + "/nodes", {
                "id": "archived-preview-pin", "path": BRANCH + "archived-preview-pin/",
                "title": "Existing managed work",
            }, expected=201)
            send("POST", TASK + "/accept", {"workflow_digest": TREE})
        send("POST", ACTIVATIONS, {
            "workflow": WORKFLOW_IRI + "predetermined-tree", "digest": TREE,
            "expected_generation": 0, "idempotency_key": "existing-activation",
        })
        snapshot = self.read_state(origin, signer, preview)
        self.assertTrue(snapshot[0])
        return snapshot

    def exercise(self, origin, signer, preview, qualification, previous, runtime_only):
        def send(*args, **kwargs):
            return signed(origin, signer, *args, **kwargs)

        if previous is None:
            previous = self.seed(origin, signer, preview)
        self.assertEqual(self.read_state(origin, signer, preview), previous)
        send("POST", PROJECT + "/nodes", {
            "id": "lifecycle-candidate", "path": BRANCH + "lifecycle-candidate/",
            "title": "Lifecycle qualification candidate",
        }, expected=201)

        for family, filename, version, digest, source_hash in ADMISSION_FIXTURES:
            workflow = WORKFLOW_IRI + f"{family}-lifecycle-preview"
            source = ROOT / "crates/workflow/packages" / filename
            turtle = source.read_bytes()
            self.assertEqual(sha256(turtle).hexdigest(), source_hash)
            body = {"digest": digest, "turtle": turtle.decode(), "staged_qualification": qualification}
            route = f"{PACKAGES_ROUTE}/{digest}/staged-admission"
            if preview and not runtime_only:
                send("GET", route, expected=404)
                for field, bad in (("harness_revision", "0" * 40), ("harness_sha256", "0" * 64),
                                   ("engine_revision", "0" * 40), ("engine_version", "0.0.0")):
                    with self.subTest(package=family, invalid_binding=field):
                        send("POST", PACKAGES_ROUTE, {
                            **body, "staged_qualification": {**qualification, field: bad},
                        }, expected=400)
                send("GET", route, expected=404)
                barrier = Barrier(4, timeout=10)

                def concurrent_post():
                    return send("POST", PACKAGES_ROUTE, body, before_send=barrier.wait)

                with ThreadPoolExecutor(max_workers=barrier.parties) as pool:
                    posts = [pool.submit(concurrent_post) for _ in range(barrier.parties)]
                    receipt = posts[0].result()
                    for post in posts[1:]:
                        self.assertEqual(post.result(), receipt)
                self.assertEqual(receipt["digest"], digest)
                self.assertEqual(receipt["workflow"], workflow)
                self.assertEqual(receipt["version"], version)
                self.assertEqual(receipt["staged_qualification"], qualification)
                self.assertEqual(receipt["status"], "staged")
                self.assertEqual(send("GET", route), receipt)
                self.assertEqual(send("POST", PACKAGES_ROUTE, body), receipt)
                send("GET", route, actor=2, expected=403)
                send("POST", PACKAGES_ROUTE, body, actor=2, expected=403)
                send("POST", PACKAGES_ROUTE, {**body, "digest": "0" * 64}, expected=400)
                send("POST", PACKAGES_ROUTE, {**body, "turtle": "# changed\n" + body["turtle"]},
                     expected=400)
                # A new signed request for the same digest proposes a different binding.
                conflict = send("POST", PACKAGES_ROUTE, {
                    **body, "staged_qualification": {
                        **qualification, "engine_revision": "1e031476a7981bf2aa96ca5a4a7a69945f11eb0b",
                    },
                }, expected=409)
                self.assertEqual(conflict, {
                    "error": "staged lifecycle admission has a different qualification binding",
                })
                self.assertEqual(send("GET", route), receipt)
            else:
                refusal = send("POST", PACKAGES_ROUTE, body, expected=400)
                if runtime_only:
                    self.assertEqual(refusal, {"error": "invalid staged lifecycle qualification binding"})
                send("GET", route, expected=404)
            send("POST", PACKAGES_ROUTE, {"digest": digest, "turtle": body["turtle"]}, expected=400)
            send("POST", ACTIVATIONS, {
                "workflow": workflow, "digest": digest, "expected_generation": 0,
                "idempotency_key": f"activate-{family}-{version}",
            }, expected=400)
            if family == "suggestion-pool" or digest == WORKING_DIGEST or not preview or runtime_only:
                refused = send("POST", CANDIDATE + "/accept", {"workflow_digest": digest}, expected=400)
                self.assertEqual(refused, {"error": "unknown workflow package digest"})
                self.assertIsNone(send("GET", CANDIDATE + "/workflow")["workflow"])
            self.assertEqual(self.read_state(origin, signer, preview), previous)
        if preview and not runtime_only:
            digest = PACKAGES["predetermined-tree"][0]
            accepted = send("POST", CANDIDATE + "/accept", {"workflow_digest": digest})
            self.assertEqual(accepted["workflow"]["digest"], digest)
