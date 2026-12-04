import base64
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

import deploy_dev


class DevDeployment(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.root = "b" * 64
        self.active = {
            "id": "existing", "compatibility_date": "2026-07-17",
            "compatibility_flags": ["example"], "limits": {"cpu_ms": 50},
            "main_module": "index.js",
            "bindings": [
                {"name": "TIXOLOGY_COLD_ROOT", "type": "plain_text", "text": self.root},
                {"name": "TIXOLOGY_ORIGIN", "type": "plain_text", "text": "https://dev.example.org"},
                {"name": "PROJECTS", "type": "durable_object_namespace", "class_name": "Project"},
                {"name": "example", "type": "secret_text"},
            ],
            "exports": {"Project": {"type": "durable-object", "storage": "sqlite", "state": "created"}},
        }
        self.deployments = {"deployments": [{"created_on": "2026-12-03T00:00:00Z",
                            "versions": [{"version_id": "existing", "percentage": 100}]}]}
        self.new_deployment = {"deployments": [{"versions": [{"version_id": "new", "percentage": 100}]}]}
        self.cf = Mock(side_effect=[self.deployments, self.active, self.deployments, {"id": "new"}, self.new_deployment])
        self.github = Mock(side_effect=self.release)
        self.bundle = TemporaryDirectory()
        self.addCleanup(self.bundle.cleanup)
        for name in ("index.js", "index_bg.wasm"):
            (Path(self.bundle.name) / name).write_bytes(name.encode())

    def release(self, path):
        return {
            "releases/latest": {"tag_name": "v1.2.0", "draft": False, "prerelease": False},
            "git/ref/tags/v1.2.0": {"object": {"type": "tag", "sha": "c" * 40}},
            "git/tags/" + "c" * 40: {"object": {"type": "commit", "sha": self.sha}},
        }[path]

    def deploy(self, tag="v1.2.0", sha=None):
        return deploy_dev.deploy(tag, sha or self.sha, "dev.example.org", "my-dev",
                                 Path(self.bundle.name), self.github, self.cf)

    def test_exact_release_replaces_only_modules_and_inherits_active_bindings(self):
        self.assertEqual(self.deploy(), self.root)
        path, body = self.cf.call_args_list[3].args
        self.assertEqual(self.cf.call_args.args, ("scripts/my-dev/deployments",))
        self.assertEqual(path, "workers/my-dev/versions?deploy=true")
        self.assertEqual(body["exports"], self.active["exports"])
        self.assertEqual(body["limits"], self.active["limits"])
        self.assertEqual(body["compatibility_flags"], self.active["compatibility_flags"])
        self.assertEqual(body["bindings"], [
            {"type": "inherit", "name": binding["name"], "version_id": "existing"}
            for binding in self.active["bindings"]
        ])
        for module in body["modules"]:
            self.assertEqual(base64.b64decode(module["content_base64"]), module["name"].encode())
        self.assertNotIn("migrations", body)
        self.assertNotIn(self.root, str(body))

    def test_superseded_release_skips_before_cloudflare(self):
        self.assertIsNone(self.deploy("v1.1.0"))
        self.cf.assert_not_called()

    def test_wrong_tag_target_fails_before_cloudflare(self):
        with self.assertRaisesRegex(ValueError, "commit"):
            self.deploy(sha="b" * 40)
        self.cf.assert_not_called()

    def test_wrong_origin_or_split_traffic_cannot_change_a_worker(self):
        self.active["bindings"][1]["text"] = "https://elsewhere.example.org"
        with self.assertRaisesRegex(ValueError, "origin"):
            self.deploy()
        self.assertEqual(self.cf.call_count, 2)
        self.deployments["deployments"][0]["versions"][0]["percentage"] = 10
        self.cf.side_effect = [self.deployments]
        with self.assertRaisesRegex(ValueError, "100%"):
            self.deploy()

    def test_rerun_of_live_release_only_smoke_checks(self):
        self.active["annotations"] = {"workers/tag": "v1.2.0", "workers/message": self.sha}
        self.assertEqual(self.deploy(), self.root)
        self.assertEqual(self.cf.call_count, 2)

    def test_release_published_during_setup_stops_before_upload(self):
        releases = iter(["v1.2.0", "v1.3.0"])

        def advance(path):
            obj = self.release(path)
            if path == "releases/latest":
                obj["tag_name"] = next(releases)
            return obj

        self.github.side_effect = advance
        self.assertIsNone(self.deploy())
        self.assertEqual(self.cf.call_count, 2)

    def test_release_marked_latest_cannot_roll_back_a_newer_running_version(self):
        self.active["annotations"] = {"workers/tag": "v10.0.0", "workers/message": "d" * 40}
        self.assertIsNone(self.deploy())
        self.assertEqual(self.cf.call_count, 2)

    def test_https_probe_retries_and_requires_expected_cold_root(self):
        probe = Mock(side_effect=[TimeoutError(), {"cold_root": "wrong"}, {"cold_root": self.root}])
        sleep = Mock()
        deploy_dev.verify_https("dev.example.org", self.root, probe, sleep)
        self.assertEqual(probe.call_count, 3)
        probe.assert_called_with("https://dev.example.org/v1/deployment")
        self.assertEqual(sleep.call_count, 2)

    def test_https_probe_fails_after_bounded_attempts(self):
        probe = Mock(return_value={"cold_root": "wrong"})
        with self.assertRaisesRegex(RuntimeError, "cold root"):
            deploy_dev.verify_https("dev.example.org", self.root, probe, Mock())
        self.assertEqual(probe.call_count, 12)

    def test_upload_without_traffic_cutover_fails(self):
        self.cf.side_effect = [self.deployments, self.active, self.deployments, {"id": "new"}] + [self.deployments] * 12
        with self.assertRaisesRegex(RuntimeError, "traffic"):
            deploy_dev.deploy("v1.2.0", self.sha, "dev.example.org", "my-dev",
                              Path(self.bundle.name), self.github, self.cf, sleep=Mock())

    def test_concurrent_change_to_serving_version_aborts_before_upload(self):
        self.cf.side_effect = [self.deployments, self.active, self.new_deployment]
        with self.assertRaisesRegex(RuntimeError, "changed"):
            self.deploy()
        self.assertTrue(all(len(call.args) == 1 for call in self.cf.call_args_list))
