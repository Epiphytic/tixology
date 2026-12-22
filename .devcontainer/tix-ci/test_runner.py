import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import sys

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
                            run="a"*64, tools=self.spec["tools"],
                            request_check=dict(check_id="test", kind="command", version="1",
                                               argv=["python3","test.py"]))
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

    def test_frozen_request(self):
        for key in ("check_id","version","argv","kind","extra"):
            projection = dict(self.binding["request_check"], **{key:"unexpected"})
            with self.subTest(key=key), self.assertRaises(ValueError):
                runner.prepare(self.root,self.args[1],dict(self.binding,request_check=projection))

    def test_empty_cwd(self):
        (self.root/"empty").mkdir()
        self.spec["checks"][0]["cwd"]="empty"
        files, digest = runner.lock.render(self.root,self.spec)
        bundle = self.root/"empty-profile"
        runner.lock.publish(bundle,files)
        doc = json.loads(files["ci.lock.json"])
        binding = dict(self.binding,approval=digest,execution_sha256=doc["plan_sha256"])
        with self.assertRaises(ValueError):
            runner.prepare(self.root,bundle,binding)

    def test_create(self):
        plan, _ = runner.prepare(*self.args)
        args = runner.create_args(plan, "b"*64)
        for option in ("--init", "--http-proxy=false", "--read-only", "--network=none", "--pull=never", "--cap-drop=ALL",
                       "--security-opt=no-new-privileges", "--user=1001:1001", "--log-driver=none"):
            self.assertIn(option, args)
        self.assertTrue(any(arg.startswith("--tmpfs=/workspace:") and "size=" in arg for arg in args))
        self.assertNotIn("--privileged", args)
        self.assertFalse(any(arg.startswith("--mount") for arg in args))

    def test_divergence(self):
        plan, _ = runner.prepare(*self.args)
        keys = ("execution", "policy_sha256", "check_id", "platform", "image")
        outcome = dict(identity={k:plan[k] for k in keys}, exit_code=0, signal=None, result="passed",
                       outputs={"stdout":"d"*64,"stderr":"e"*64}, container="a"*64)
        other = dict(outcome, container="b"*64)
        self.assertTrue(runner.agree(outcome, other))
        for bad in (dict(outputs={}),dict(outputs={"stdout":"a"*64}),dict(identity={}),
                    dict(exit_code=False),dict(signal=9),dict(outputs={"stdout":"x","stderr":"x"})):
            self.assertFalse(runner.agree(dict(outcome,**bad),dict(other,**bad)))
        for change in (dict(exit_code=1), dict(outputs={}), dict(result="failed"), dict(container="a"), dict(identity={"check":"other"})):
            self.assertFalse(runner.agree(outcome, dict(other, **change)))

    @patch("runner.control")
    def test_failure_removes_exact_container(self, control):
        plan, data = runner.prepare(*self.args)
        control.return_value = "b"*64
        with patch("runner.stream", side_effect=OSError), self.assertRaises(OSError):
            runner.execute(plan, data, "c"*64, lambda *_: None, lambda: False)
        self.assertEqual(control.call_args.args, ("rm", "--force", "--time=0", "--volumes", "b"*64))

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
            self.assertTrue(records[0][2].startswith("tix-ci-"))
            self.assertEqual(records[1:], [(binding["run"], info["image_id"], outcome["container"])])
            for entry in records:
                runner.recover(*entry)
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
        self.assertEqual(control.call_args.args, ("rm","--force","--time=0","--volumes","d"*64))

        other["Name"] = "tix-ci-" + "d"*32
        control.return_value = json.dumps([other])
        runner.recover(plan["run"],"e"*64,other["Name"])
        self.assertEqual(control.call_args.args, ("rm","--force","--time=0","--volumes","d"*64))

    @patch("runner.control")
    def test_cancellation_before_start(self, control):
        plan, data = runner.prepare(*self.args)
        control.return_value = "b"*64
        with patch("runner.stream") as stream:
            result = runner.execute(plan, data, "c"*64, lambda *_:None, lambda:True)
        stream.assert_not_called()
        self.assertEqual(result["result"], "cancelled")
        control.assert_not_called()

    def test_stderr_suffix_is_data(self):
        popen = subprocess.Popen
        plan, _ = runner.prepare(*self.args)
        args = runner.create_args(plan, "a"*64)
        wrapper = args[args.index("-c")+1]
        marker = b"\x00TIXSIG\x0f"
        def child(*_, **opts):
            return popen([sys.executable,"-I","-c",wrapper,sys.executable,"-I","-c",
                          f"import os; os.write(2,{marker!r}); raise SystemExit(143)"], **opts)
        state = json.dumps(dict(Running=False, OOMKilled=False, Error="", ExitCode=143))
        logs = bytearray()
        with patch("runner.subprocess.Popen", child), patch("runner.control", return_value=state):
            result, _ = runner.stream("b"*64, b"", 5, lambda _,data:logs.extend(data),lambda:False)
        self.assertEqual(result,143)
        self.assertEqual(logs,marker)

    def test_stream(self):
        popen = subprocess.Popen
        for code, observed, oom, cancel, limit, expected in (
                (137,137,False,False,3,"infrastructure_error"), (143,143,False,False,3,"infrastructure_error"),
                (0,0,True,False,3,"infrastructure_error"),
                (0,1,False,False,3,"infrastructure_error"),
                (0,0,False,True,3,"cancelled"), (0,0,False,False,0,"timeout")):
            def child(*_, **opts):
                return popen([sys.executable, "-I", "-c", f"raise SystemExit({code})"], **opts)
            state = json.dumps(dict(Running=False, OOMKilled=oom, Error="", ExitCode=observed))
            with patch("runner.subprocess.Popen", child), patch("runner.control", return_value=state):
                result, _ = runner.stream("b"*64, b"", limit, lambda *_:None, lambda:cancel)
                self.assertEqual(result, expected)

    @patch("runner.control")
    def test_create_timeout(self, control):
        plan, data = runner.prepare(*self.args)
        records = []
        control.side_effect = subprocess.TimeoutExpired("create",30)
        with self.assertRaises(subprocess.TimeoutExpired):
            runner.execute(plan,data,"b"*64,None,lambda:False,lambda *args:records.append(args))
        self.assertEqual(len(records),1)
        self.assertIn("--name="+records[0][2],control.call_args_list[0].args)

    def test_policy_binding(self):
        plan, data = runner.prepare(*self.args)
        with patch("runner.control", return_value="a"*64), patch("runner.stream",return_value=(0,{})):
            outcome = runner.execute(plan,data,"b"*64,None,lambda:False)
        self.assertEqual(outcome["identity"]["policy_sha256"],self.binding["policy_sha256"])

    def test_signal_reporting(self):
        for result, expected in ((-9, 9), (-15,15), (143,None), (0,None)):
            with patch("runner.control", return_value="a"*64), patch("runner.stream",return_value=(result,{})):
                plan, data = runner.prepare(*self.args)
                outcome = runner.execute(plan,data,"b"*64,lambda *_:None,lambda:False)
                self.assertEqual(outcome["signal"],expected)
                self.assertEqual(outcome["exit_code"],result if result>=0 else None)
                self.assertEqual(outcome["result"],"passed" if result==0 else "failed")

    @unittest.skipUnless(__import__("os").getenv("TIX_CI_TEST_RECEIPT"), "requires local image")
    def test_live_signals(self):
        import os
        import uuid
        info = json.loads(Path(os.environ["TIX_CI_TEST_RECEIPT"]).read_bytes())
        for source, code, sig in (("import os; os.kill(os.getpid(), 15)", None, 15),
                                  ("raise SystemExit(143)", 143, None),
                                  (r"import os; os.write(2,b'\x00TIXSIG\x0f'); raise SystemExit(143)", 143, None)):
            (self.root/"test.py").write_text(source)
            self.spec.update(image="example/test@"+info["image"], platform="linux/"+info["platform"])
            files, digest = runner.lock.render(self.root, self.spec)
            bundle = self.root/uuid.uuid4().hex
            runner.lock.publish(bundle, files)
            doc = json.loads(files["ci.lock.json"])
            binding = dict(self.binding, execution_sha256=doc["plan_sha256"], image=info["image"],
                           approval=digest, platform=self.spec["platform"], run=uuid.uuid4().hex)
            outcome = runner.run(self.root, bundle, binding, info["image_id"], lambda *_:None,
                                 lambda:False, lambda *_:None)
            self.assertEqual((outcome["exit_code"],outcome["signal"]),(code,sig))
