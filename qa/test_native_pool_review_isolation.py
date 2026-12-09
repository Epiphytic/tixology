"""Check the process boundaries used for detached implementation review."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/native-pool"))
import detached_reviewer as reviewer

IMAGE = "registry.example/reviewer@sha256:" + "a" * 64


class ReviewIsolation(unittest.TestCase):
    def test_cargo_receives_only_the_read_only_artifact_and_scratch(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "REVIEWER_SENTINEL": "private", "SSH_AUTH_SOCK": "/private/signer.sock",
        }), patch.object(reviewer.subprocess, "run") as run:
            tree = Path(tmp).resolve()
            run.side_effect = [subprocess.CompletedProcess([], 0, stdout="true"),
                               subprocess.CompletedProcess([], 0)]
            reviewer.ontology_test(tree, IMAGE)
        args = run.call_args.args[0]
        for option in ("--network=none", "--read-only", "--cap-drop=all",
                       "--security-opt=no-new-privileges", "--user=65532:65532",
                       "--pull=never", "--http-proxy=false"):
            self.assertIn(option, args)
        self.assertEqual([a for a in args if a.startswith("--mount=")],
                         [f"--mount=type=bind,src={tree},target=/artifact,ro=true,bind-nonrecursive"])
        self.assertEqual(args[args.index(IMAGE) + 1:],
                         ["test", "--offline", "--locked", "--manifest-path", "qa/Cargo.toml",
                          "--test", "repository_ontology", "--config", "/opt/review-cargo.toml"])
        self.assertNotIn("private", " ".join(arg for arg in args if not arg.startswith("--mount=")))
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)

    def test_rootful_runner_fails_before_starting_the_artifact(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(reviewer.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="false")
            with self.assertRaisesRegex(RuntimeError, "requires a rootless Podman connection"):
                reviewer.ontology_test(Path(tmp), IMAGE)
        run.assert_called_once()

    def test_claude_has_no_tools_and_starts_outside_the_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            calls = []

            def run(args, **kwargs):
                if args[0] == "git":
                    self.assertEqual(kwargs["cwd"], tree)
                    return "artifact diff"
                self.assertNotEqual(kwargs["cwd"], tree)
                self.assertEqual(args[args.index("--tools") + 1], "")
                self.assertIn("artifact diff", kwargs["input"])
                self.assertNotIn("artifact diff", args)
                calls.append(args[0])
                return "verdict"

            self.assertEqual(reviewer.inspect_diff(run, "/review/claude", tree,
                                                  "a" * 40, "b" * 40, "Review"), "verdict")
            self.assertEqual(calls, ["/review/claude"])


if __name__ == "__main__":
    unittest.main()
