import json
import unittest
from unittest.mock import patch

import launch


class CanaryTest(unittest.TestCase):
    def test_scoped(self):
        self.assertEqual(launch.delivery(["codex-api"], "ready", "canary"), "codex-api")
        for refs in ([], ["worker-build-canary"], ["codex-api", "extra"]):
            with self.assertRaises(ValueError):
                launch.delivery(refs, "ready", "canary")

    def test_remote(self):
        for host, image, cloud, uri, reported in [
            ("", "a"*64, "gcp", "", ""),
            ("tix-dev", "latest", "gcp", "ssh://worker@vm/run/socket", "tix-dev"),
            ("tix-dev", "a"*64, "local", "ssh://worker@vm/run/socket", "tix-dev"),
            ("tix-dev", "a"*64, "gcp", "unix:///tmp/socket", "tix-dev"),
            ("tix-dev", "a"*64, "gcp", "ssh://worker@vm/run/socket", "other"),
            ("tix-dev", "a"*64, "gcp", "ssh://worker@vm/run/socket", "tix-dev")]:
            with patch.object(launch, "podman", side_effect=[
                    json.dumps([{"Name": host, "URI": uri}]), reported, "a"*64]):
                if host == reported and host and uri.startswith("ssh:") and cloud == "gcp" and image != "latest":
                    launch.verify_remote(host, image, cloud)
                else:
                    with self.assertRaises(ValueError):
                        launch.verify_remote(host, image, cloud)

    def test_connection_and_image_mismatch(self):
        record = {"Name": "tix-dev", "URI": "ssh://worker@vm/run/socket"}
        for connections in ([], [record], [record, record]):
            with patch.object(launch, "podman", side_effect=[
                    json.dumps(connections), "tix-dev", "b"*64]):
                with self.assertRaises(ValueError):
                    launch.verify_remote("tix-dev", "a"*64, "gcp")

    def test_truncated_answer(self):
        with patch.object(launch, "podman", side_effect=["", (b"a+b" + b" "*31).hex()]):
            with self.assertRaises(ValueError):
                launch.generate_solution("c"*64)

    def test_model_output(self):
        for value in ["a + b", "b+a"]:
            self.assertEqual(launch.solution(value), value)
        for bad in ["import os", "a+b;exit()", "a+b\npass", "a.b", "a+b"*500, "а+b"]:
            with self.assertRaises(ValueError):
                launch.solution(bad)

    def test_isolated_test(self):
        with patch.object(launch, "podman", return_value="b"*64) as engine:
            launch.test_solution("a"*64, "a+b")
            create, test, remove = engine.call_args_list
            self.assertIn("--network=none", create.args)
            self.assertNotIn("CODEX_HOME", str(test))
            self.assertIn(b"return a+b", test.kwargs["input"])
            self.assertEqual(remove.args, ("rm", "--force", "b"*64))


if __name__ == "__main__":
    unittest.main()
