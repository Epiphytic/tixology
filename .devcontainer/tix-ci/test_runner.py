import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import runner


class Runner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root/"test.py").write_text("print(42)")
        self.spec = dict(version=1, image="example/test@sha256:"+"1"*64,
                         platform="linux/arm64", tools={"python3":"3.12.3"},
                         inputs=["test.py"], fixtures=[], fetch_refs=[],
                         checks=[dict(check_id="test", version="1", argv=["python3", "test.py"],
                                      cwd=".", timeout=20)])
        files, digest = runner.lock.render(self.root, self.spec)
        bundle = self.root/"bundle"
        runner.lock.publish(bundle, files)
        doc = json.loads(files["ci.lock.json"])
        self.binding = dict(approval=digest, execution_sha256=doc["plan_sha256"],
                            policy_sha256=doc["policy_sha256"], image="sha256:"+"1"*64,
                            platform="linux/arm64", check="test", remaining=60,
                            run="a"*64, tools=self.spec["tools"])
        self.args = self.root, bundle, self.binding

    def test_prepare(self):
        plan, payload = runner.prepare(*self.args)
        self.assertEqual(plan["argv"], ["python3", "test.py"])
        self.assertIn(b"print(42)", payload)
        for key in ("execution_sha256", "policy_sha256", "approval", "image", "platform",
                    "tools", "check", "run", "remaining"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                runner.prepare(self.root, self.args[1], dict(self.binding, **{key: 1}))
        (self.root/"test.py").write_text("changed")
        with self.assertRaises(ValueError):
            runner.prepare(*self.args)

    def test_create(self):
        plan, _ = runner.prepare(*self.args)
        args = runner.create_args(plan, "b"*64)
        for option in ("--read-only", "--network=none", "--pull=never", "--cap-drop=ALL",
                       "--security-opt=no-new-privileges", "--user=1001:1001", "--log-driver=none"):
            self.assertIn(option, args)
        self.assertNotIn("--privileged", args)
        self.assertFalse(any(arg.startswith("--mount") for arg in args))

    def test_divergence(self):
        outcome = dict(exit_code=0, result="passed", outputs={"stdout":"d"}, container="a")
        other = dict(outcome, container="b")
        self.assertTrue(runner.agree(outcome, other))
        for change in (dict(exit_code=1), dict(outputs={}), dict(result="failed"), dict(container="a")):
            self.assertFalse(runner.agree(outcome, dict(other, **change)))

    @patch("runner.control")
    def test_failure_removes_exact_container(self, control):
        plan, data = runner.prepare(*self.args)
        control.return_value = "b"*64
        with patch("runner.stream", side_effect=OSError), self.assertRaises(OSError):
            runner.execute(plan, data, "c"*64, lambda *_: None, lambda: False)
        self.assertEqual(control.call_args.args, ("rm", "--force", "--volumes", "b"*64))

    @unittest.skipUnless(__import__("os").getenv("TIX_CI_TEST_RECEIPT"), "requires locally qualified Podman image")
    def test_live(self):
        import os
        import uuid
        info = json.loads(Path(os.environ["TIX_CI_TEST_RECEIPT"]).read_bytes())
        self.spec.update(image="example/test@"+info["image"], platform="linux/"+info["platform"])
        files, digest = runner.lock.render(self.root, self.spec)
        bundle = self.root/"live"
        runner.lock.publish(bundle, files)
        doc = json.loads(files["ci.lock.json"])
        outcomes = []
        for _ in range(2):
            binding = dict(self.binding, execution_sha256=doc["plan_sha256"], image=info["image"],
                           approval=digest, platform=self.spec["platform"], run=uuid.uuid4().hex)
            logs = {"stdout":bytearray(), "stderr":bytearray()}
            records = []
            outcome = runner.run(self.root, bundle, binding, info["image_id"],
                                 lambda name, data: logs[name].extend(data), lambda: False, lambda *r: records.append(r))
            self.assertEqual(records, [(binding["run"], info["image_id"], outcome["container"])])
            self.assertEqual(logs["stderr"], b"")
            self.assertEqual(logs["stdout"], b"42\n")
            outcomes.append(outcome)
        self.assertTrue(runner.agree(*outcomes))

    @patch("runner.control")
    def test_recover(self, control):
        plan, _ = runner.prepare(*self.args)
        other = {"Id":"d"*64, "Image":"e"*64, "Config":{"Labels":{"tix.ci.run":"wrong"}}}
        control.return_value = json.dumps([other])
        with self.assertRaises(ValueError):
            runner.recover(plan["run"], "e"*64, "d"*64)
        self.assertEqual(control.call_count, 1)
        other["Config"]["Labels"]["tix.ci.run"] = plan["run"]
        control.return_value = json.dumps([other])
        runner.recover(plan["run"], "e"*64, "d"*64)
        self.assertEqual(control.call_args.args, ("rm","--force","--volumes","d"*64))

    @patch("runner.control")
    def test_cancellation_before_start(self, control):
        plan, data = runner.prepare(*self.args)
        control.return_value = "b"*64
        with patch("runner.stream") as stream:
            result = runner.execute(plan, data, "c"*64, lambda *_:None, lambda:True)
        stream.assert_not_called()
        self.assertEqual(result["result"], "cancelled")
        control.assert_not_called()
