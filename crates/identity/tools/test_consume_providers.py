"""Provider scope, provenance and cache tests with disposable evidence."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import os
import sqlite3
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import URLError

import consume_providers as providers

HEAD = "a" * 40
NOW = 1797239000
RUN = {
    "id": 91, "run_attempt": 1, "workflow_id": 42, "path": ".github/workflows/test.yml",
    "head_sha": HEAD, "repository": {"full_name": "example/project"}, "status": "completed",
    "conclusion": "success", "updated_at": "2026-12-14T09:01:00Z",
}
JOB = {"id": 73, "name": "smoke", "run_id": 91, "run_attempt": 1, "head_sha": HEAD,
       "status": "completed", "conclusion": "success", "completed_at": "2026-12-14T09:01:00Z"}


def request(mode="required"):
    return {
        "format_version": 1,
        "operation_id": "first-operation",
        "context": {
            "project": "fixture", "ticket": "fixture-ticket", "revision": 1,
            "repository": "example/project", "base": "b" * 40, "head": HEAD,
            "artifact_sha256": "c" * 64, "artifact_event": "d" * 64,
            "workflow_digest": "e" * 64, "policy_digest": "f" * 64,
            "configuration_sha256": "1" * 64, "inputs_sha256": "2" * 64,
            "environment": "test",
        },
        "providers": [{
            "id": "ci", "kind": "actions", "mode": mode, "grant": "actions-check-read",
            "max_age_seconds": 86400,
            "reference": {"run_id": 91, "attempt": 1, "workflow_id": 42,
                          "workflow_path": ".github/workflows/test.yml", "jobs": [{"id": 73, "name": "smoke"}]},
        }],
    }


class Transport:
    def __init__(self):
        self.run = deepcopy(RUN)
        self.jobs = [deepcopy(JOB)]
        self.calls = []

    def __call__(self, route):
        self.calls.append(route)
        if route.endswith("/jobs?per_page=100"):
            return json.dumps({"total_count": len(self.jobs), "jobs": self.jobs}).encode()
        return json.dumps(self.run).encode()


class ProviderConsumption(unittest.TestCase):
    def test_malformed_assignment_is_rejected_before_cache_or_transport(self):
        with TemporaryDirectory(prefix="tix-invalid-provider-assignment-") as directory:
            cache = Path(directory) / "cache.sqlite"
            transport = Transport()
            for assignment in (None, {"generation": "a" * 64}, {"lock_digest": "b" * 64},
                               {"generation": "g" * 64, "lock_digest": "b" * 64},
                               {"generation": "a" * 64, "lock_digest": "g" * 64}):
                with self.subTest(assignment=assignment), self.assertRaises(ValueError):
                    providers.consume({**request(), "assignment": assignment}, cache, NOW, transport=transport)
            self.assertFalse(cache.exists())
            self.assertEqual(transport.calls, [])

    def test_binds_exact_actions_attempt_and_replays_without_provider_calls(self):
        with TemporaryDirectory(prefix="tix-provider-test-") as directory:
            cache = Path(directory) / "cache.sqlite"
            live = Transport()
            original = request()
            report = providers.consume(original, cache, NOW, transport=live)
            self.assertTrue(report["eligible"])
            self.assertEqual(report["providers"][0]["outcome"], "positive")
            self.assertEqual(report["providers"][0]["review_credit"], False)
            self.assertEqual(live.calls, ["repos/example/project/actions/runs/91/attempts/1",
                                         "repos/example/project/actions/runs/91/attempts/1/jobs?per_page=100"])
            query = deepcopy(original)
            query["operation_id"] = "second-operation"
            restarted = Transport()
            report = providers.consume(query, cache, NOW, transport=restarted)
            self.assertTrue(report["eligible"])
            self.assertEqual(restarted.calls, [])
            query["providers"][0]["reference"]["attempt"] = 2
            report = providers.consume(query, cache, NOW, transport=restarted)
            self.assertEqual(report["providers"][0]["outcome"], "invalid")
            self.assertFalse(report["eligible"])
            self.assertEqual(restarted.calls, ["repos/example/project/actions/runs/91/attempts/2"])
            restarted.run["run_attempt"] = restarted.jobs[0]["run_attempt"] = 2
            restarted.jobs[0]["id"] = 74
            query["providers"][0]["reference"]["jobs"][0]["id"] = 74
            report = providers.consume(query, cache, NOW, transport=restarted)
            self.assertTrue(report["eligible"])
            self.assertEqual(report["providers"][0]["summary"]["attempt"], 2)
            self.assertEqual(report["providers"][0]["summary"]["jobs"][0]["id"], 74)


    def test_modes_and_explicit_fallback_never_replace_negative_or_invalid_evidence(self):
        with TemporaryDirectory(prefix="tix-provider-modes-") as directory:
            root = Path(directory)
            for mode, eligible in (("disabled", True), ("advisory", True), ("required", False), ("preferred", False)):
                transport = Transport()
                transport.jobs[0]["conclusion"] = "failure"
                plan = request(mode)
                if mode == "preferred":
                    plan["providers"][0]["fallback"] = fallback()
                result = providers.consume(plan, root / f"{mode}.sqlite", NOW, transport=transport)
                self.assertEqual(result["eligible"], eligible)
                self.assertFalse(result["execution_authorized"])
                self.assertEqual(result["providers"][0]["outcome"], "disabled" if mode == "disabled" else "negative")
                self.assertEqual(len(transport.calls), 0 if mode == "disabled" else 2)
                self.assertNotIn("fallback", result["providers"][0])

            for state in ("missing", "stale", "failed", "invalid"):
                with self.subTest(state=state):
                    primary, secondary = Transport(), Transport()
                    if state == "missing":
                        primary.jobs = []
                    if state == "invalid":
                        primary.jobs[0]["head_sha"] = "f" * 40
                    if state == "stale":
                        primary.jobs[0]["completed_at"] = "2026-12-10T12:00:00Z"

                    def read(route):
                        if "/92/" in route:
                            secondary.run["id"] = secondary.jobs[0]["run_id"] = 92
                            return secondary(route)
                        if state == "failed":
                            raise URLError("disposable network failure")
                        return primary(route)

                    plan = request("preferred")
                    plan["providers"][0]["fallback"] = fallback()
                    report = providers.consume(plan, root / f"{state}.sqlite", NOW, transport=read)
                    self.assertEqual(report["providers"][0]["outcome"], state)
                    if state == "invalid":
                        self.assertFalse(report["eligible"])
                        self.assertEqual(secondary.calls, [])
                    else:
                        self.assertTrue(report["eligible"])
                        self.assertEqual(report["providers"][0]["fallback"]["outcome"], "positive")
                        self.assertEqual(len(secondary.calls), 2)
            with self.assertRaisesRegex(ValueError, "explicit fallback"):
                providers.consume(request("preferred"), root / "no-fallback", NOW)

    def test_concurrent_operations_reuse_exact_response_bytes(self):
        with TemporaryDirectory(prefix="tix-provider-concurrent-") as directory:
            transport = Transport()
            cache = Path(directory) / "cache.sqlite"

            def operation(index):
                plan = request()
                plan["operation_id"] = f"operation-{index}"
                return providers.consume(plan, cache, NOW, transport=transport)["providers"][0]

            with ThreadPoolExecutor(max_workers=6) as executor:
                rows = list(executor.map(operation, range(12)))
            self.assertEqual(len(transport.calls), 2)
            self.assertEqual(sum(not row["cache_hit"] for row in rows), 1)
            from base64 import b64decode
            with sqlite3.connect(cache) as connection:
                stored, = connection.execute("SELECT originals FROM evidence").fetchone()
            self.assertEqual(b64decode(json.loads(stored)[0]), json.dumps(RUN).encode())

    def test_signed_reviews_are_bound_to_pr_bytes_and_unique_signers(self):
        vector = read_fixture()
        binary = decision_binary()
        with TemporaryDirectory(prefix="tix-consume-review-") as directory:
            root = Path(directory)
            cache = root / "cache.sqlite"
            plan = request()
            plan["operation_id"] = vector["results"][0]["authority"]["scope"]["context"]["operation_id"]
            decisions = [review_binding(root, f"review-{index}", vector["report"], item)
                         for index, item in enumerate(vector["results"])]
            plan["providers"] = decisions
            result = providers.consume(plan, cache, NOW, verifier=binary)
            self.assertFalse(result["eligible"], result)
            self.assertEqual([row["eligible"] for row in result["providers"]], [True, False, True])
            self.assertEqual([row["review_credit"] for row in result["providers"]], [True, False, True])
            self.assertEqual(result["providers"][0]["summary"]["score_hundredths"], 825)
            replay = providers.consume(plan, cache, NOW, verifier=binary)
            self.assertEqual([row["review_credit"] for row in replay["providers"]], [True, False, True])
            self.assertTrue(all(row["cache_hit"] for row in replay["providers"]))
            with sqlite3.connect(cache) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM review_assignments").fetchone(), (2,))
            next_operation = deepcopy(plan)
            next_operation["operation_id"] = "different-operation"
            next_operation["providers"] = [decisions[0]]
            repeated = providers.consume(next_operation, cache, NOW, verifier=binary)
            self.assertFalse(repeated["eligible"])
            self.assertFalse(repeated["providers"][0]["review_credit"])
            self.assertEqual(repeated["providers"][0]["outcome"], "invalid")

            preferred = request("preferred")["providers"][0]
            alternative = deepcopy(decisions[1])
            alternative.pop("mode")
            preferred["fallback"] = alternative
            plan["providers"] = [decisions[0], preferred]
            unavailable = Transport()
            unavailable.jobs = []
            result = providers.consume(plan, cache, NOW, transport=unavailable, verifier=binary)
            self.assertFalse(result["eligible"])
            self.assertFalse(result["providers"][1]["fallback"]["review_credit"])
            self.assertFalse(result["providers"][1]["eligible"])
            plan["providers"] = [decisions[0]]
            unavailable = providers.consume(plan, root / "unavailable.sqlite", NOW, verifier=root / "missing-tool")
            self.assertEqual(unavailable["providers"][0]["outcome"], "failed")

            wrong = vector["other_pr"]
            binding = review_binding(root, "wrong-pr", wrong["report"], wrong)
            binding["mode"] = "preferred"
            binding["fallback"] = fallback()
            plan["providers"] = [binding]
            transport = Transport()
            result = providers.consume(plan, cache, NOW, transport=transport, verifier=binary)
            self.assertEqual(result["providers"][0]["outcome"], "invalid")
            self.assertFalse(result["eligible"])
            self.assertEqual(transport.calls, [])
            plan["providers"] = [decisions[0]]
            self.assertEqual(providers.consume(plan, cache, NOW + 1800, verifier=binary)["providers"][0]["outcome"], "stale")

            binding = review_binding(root, "forged-review", vector["report"], vector["results"][0])
            binding["mode"] = "preferred"
            binding["fallback"] = fallback()
            for field in ("report", "envelope"):
                reference = binding["reference"][field]
                original = Path(reference["path"]).read_bytes()
                Path(reference["path"]).write_bytes(original + b" ")
                plan["providers"] = [binding]
                result = providers.consume(plan, cache, NOW, transport=transport, verifier=binary)
                self.assertEqual(result["providers"][0]["outcome"], "invalid")
                self.assertEqual(transport.calls, [])
                Path(reference["path"]).write_bytes(original)
            signature_path = Path(binding["reference"]["envelope"]["path"])
            envelope = json.loads(signature_path.read_bytes())
            signature = envelope["signatures"][0]["sig"]
            envelope["signatures"][0]["sig"] = ("B" if signature[0] == "A" else "A") + signature[1:]
            binding["reference"]["envelope"] = pinned(signature_path, envelope)
            result = providers.consume(plan, cache, NOW, transport=transport, verifier=binary)
            self.assertEqual(result["providers"][0]["outcome"], "invalid")
            self.assertEqual(transport.calls, [])

    def test_review_requires_its_signed_operation_on_fresh_and_cached_paths(self):
        vector = read_fixture()
        case = vector["results"][0]
        intended = case["authority"]["scope"]["context"]["operation_id"]
        with TemporaryDirectory(prefix="tix-consume-review-operation-") as directory:
            root = Path(directory)
            for fallback_used in (False, True):
                with self.subTest(fallback_used=fallback_used):
                    plan = request()
                    evidence = review_binding(root, f"review-{fallback_used}", vector["report"], case)
                    if fallback_used:
                        primary = request("preferred")["providers"][0]
                        evidence.pop("mode")
                        primary["fallback"] = evidence
                    else:
                        primary = evidence
                    plan["providers"] = [primary]
                    cache = root / f"cache-{fallback_used}.sqlite"
                    transport = Transport()
                    transport.jobs = []

                    def run(operation):
                        plan["operation_id"] = operation
                        report = providers.consume(plan, cache, NOW, transport=transport, verifier=decision_binary())
                        row = report["providers"][0]
                        return report["eligible"], row["fallback"] if fallback_used else row

                    eligible, wrong = run("wrong-operation")
                    self.assertFalse(eligible)
                    self.assertEqual(wrong["outcome"], "invalid")
                    self.assertFalse(wrong["review_credit"])
                    with sqlite3.connect(cache) as db:
                        self.assertEqual(db.execute("SELECT COUNT(*) FROM review_assignments").fetchone(), (0,))
                    eligible, correct = run(intended)
                    self.assertTrue(eligible)
                    self.assertTrue(correct["review_credit"])
                    self.assertFalse(correct["cache_hit"])
                    eligible, replay = run(intended)
                    self.assertTrue(eligible)
                    self.assertTrue(replay["review_credit"])
                    self.assertTrue(replay["cache_hit"])
                    eligible, wrong = run("wrong-operation")
                    self.assertFalse(eligible)
                    self.assertEqual(wrong["outcome"], "invalid")
                    self.assertTrue(wrong["cache_hit"])
                    self.assertFalse(wrong["review_credit"])
                    with sqlite3.connect(cache) as db:
                        self.assertEqual(db.execute("SELECT operation_id FROM review_assignments").fetchall(), [(intended,)])

                    evidence["reference"]["action"] = "another-action"
                    eligible, wrong = run(intended)
                    self.assertFalse(eligible)
                    self.assertEqual(wrong["outcome"], "invalid")
                    self.assertFalse(wrong["review_credit"])

    def test_reads_attested_sonar_gate_and_trivy_policy_without_reanalysis(self):
        with TemporaryDirectory(prefix="tix-attested-provider-") as directory:
            root = Path(directory)
            fake_gh(root)
            plan = request()
            cache = root / "cache.sqlite"
            with patch.dict(os.environ, {"PATH": str(root)}):
                sonar = attested_binding(root, plan["context"], "sonarqube", "OK")
                trivy = attested_binding(root, plan["context"], "trivy", "fail")
                plan["providers"] = [sonar, trivy]
                report = providers.consume(plan, cache, NOW)
                self.assertEqual([row["outcome"] for row in report["providers"]], ["positive", "negative"], report)
                self.assertFalse(report["eligible"])
                self.assertTrue(all(not row["review_credit"] for row in report["providers"]))
                self.assertEqual((root / "trivy.report").read_bytes(), trivy_native(plan["context"]))
                malformed = deepcopy(trivy)
                malformed["reference"]["bundle"] = pinned(root / "malformed.bundle", b"wrong-signature")
                malformed["mode"] = "preferred"
                malformed["fallback"] = fallback()
                plan["providers"] = [malformed]
                transport = Transport()
                result = providers.consume(plan, cache, NOW, transport=transport)
                self.assertEqual(result["providers"][0]["outcome"], "invalid")
                self.assertEqual(transport.calls, [])


def fallback():
    alternative = request()["providers"][0]
    alternative.pop("mode")
    alternative["id"] = "alternate-ci"
    alternative["reference"]["run_id"] = 92
    return alternative


def pinned(path, content):
    data = content if isinstance(content, bytes) else providers.canonical(content)
    path.write_bytes(data)
    return {"path": str(path), "sha256": providers.digest(data)}


def read_fixture():
    path = Path(__file__).resolve().parents[1] / "tests/fixtures/provider-review-v1.json"
    return json.loads(path.read_bytes())


def decision_binary():
    identity = Path(__file__).resolve().parents[1]
    target = Path(os.environ.get("CARGO_TARGET_DIR", identity / "target"))
    return str(target.resolve() / "debug/tixology-sign")


def review_binding(root, name, report, case):
    return {"id": name, "kind": "review", "mode": "required", "grant": case["authority"]["scope"]["grant"],
            "max_age_seconds": 3600,
            "reference": {"report": pinned(root / f"{name}.report", report),
                          "authority": pinned(root / f"{name}.authority", case["authority"]),
                          "envelope": pinned(root / f"{name}.dsse", case["envelope"]),
                          "action": "review", "pr_number": 12, "excluded_signers": ["3" * 64]}}


def fake_gh(root):
    code = f"""#!{sys.executable}
import hashlib, json, pathlib, sys
args = dict(zip(sys.argv[4::2], sys.argv[5::2]))
assert args['--cert-identity'] == 'https://github.com/example/project/.github/workflows/quality.yml@refs/heads/main'
assert args['--source-digest'] == {'a'*40!r}
assert pathlib.Path(args['--custom-trusted-root']).read_bytes() == b'fixture trust root'
if pathlib.Path(args['--bundle']).read_bytes() != b'fixture original attestation':
    sys.exit(1)
artifact = pathlib.Path(sys.argv[3]).read_bytes()
name = json.loads(artifact)['kind'] + '-result.json'
subject = dict(name=name, digest=dict(sha256=hashlib.sha256(artifact).hexdigest()))
statement = dict(_type='https://in-toto.io/Statement/v1', predicateType=args['--predicate-type'], subject=[subject])
print(json.dumps([dict(verificationResult=dict(statement=statement))]))
"""
    path = root / "gh"
    path.write_text(code)
    path.chmod(0o700)


def trivy_native(context):
    return providers.canonical({"SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": "example/image",
                                "Metadata": {"RepoDigests": ["example/image@sha256:" + context["artifact_sha256"]]},
                                "Results": []})


def attested_binding(root, context, kind, status):
    native = {"projectStatus": {"status": status, "conditions": []}} if kind == "sonarqube" else trivy_native(context)
    report = pinned(root / f"{kind}.report", native)
    statement = {name: context[name] for name in ("repository", "head", "artifact_sha256", "configuration_sha256", "inputs_sha256")}
    statement.update(format="tix-provider-result/v1", kind=kind, result_id="immutable-fixture-result",
                     producer="quality-pipeline", provider_version="fixture-v1", report_sha256=report["sha256"],
                     report_reference="private-report-reference", observed_at=NOW - 60)
    if kind == "trivy":
        statement["decision"] = status
    return {"id": kind, "kind": kind, "mode": "required", "grant": f"read-{kind}", "max_age_seconds": 3600,
            "reference": {"result": pinned(root / f"{kind}-result.json", statement), "report": report,
                          "bundle": pinned(root / f"{kind}.bundle", b"fixture original attestation"),
                          "trusted_root": pinned(root / f"{kind}.trust", b"fixture trust root"),
                          "result_id": statement["result_id"], "producer": statement["producer"],
                          "provider_version": statement["provider_version"],
                          "attestation": {"repo": context["repository"], "source_digest": context["head"],
                                          "source_ref": "refs/heads/main", "predicate_type": "https://slsa.dev/provenance/v1",
                                          "issuer": "https://token.actions.githubusercontent.com",
                                          "cert_identity": "https://github.com/example/project/.github/workflows/quality.yml@refs/heads/main"}}}


if __name__ == "__main__":
    unittest.main()
