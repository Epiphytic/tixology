import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

import driver


class Driver(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name).resolve()
        self.host = Mock()
        self.host.current.return_value = True
        self.host.generation = 2
        self.host.listener = "local"
        self.host.actor = "operator"
        self.host.project = "project"
        self.host.audience = "dev"
        command = dict(kind="command", check_id="build", version="1", argv=["cargo","test"])
        req = dict(project="project", ticket="issue", revision=2, request_id="q",
                   policy_sha256="c"*64, checks=[command])
        binding = dict(project="project", policy_sha256="c"*64, platform="linux/arm64",
                       check="build", image="sha256:"+"b"*64)
        self.assignment = dict(run="a"*64, listener="local", generation=2, actor="operator",
                               audience="dev", binding=binding, expires_at=int(time.time()*1000)+120000,
                               request_sha256=driver.digest(req))
        self.offer = dict(request=req, assignment=self.assignment, attempt=1, execution_sha256="e"*64,
                          execution=dict(approval="f"*64, devcontainer=dict(platform="linux/arm64"),
                                         image=binding["image"]))
        self.host.ready.return_value = self.offer
        prepare = patch("driver.runner.prepare")
        prepare.start()
        self.addCleanup(prepare.stop)
        self.host.claim.return_value = dict(assignment=self.assignment)
        self.host.source.return_value = (self.state,self.state,"1"*64,{"cargo":"1.91.0"})
        self.host.seal.return_value = dict(run_id="a"*64,archive_key_version=1,envelope="sealed")
        self.host.submit.return_value = {"run_id":"a"*64,"outcome":"passed"}

    def attempt(self, *args):
        emit, cancelled, record = args[-3:]
        self.assertFalse(cancelled())
        record("a"*64,"1"*64,"2"*64)
        emit("stderr", b"private-log")
        return dict(result="passed", exit_code=0, container="2"*64)

    def test_ack_loss(self):
        with patch("driver.runner.run", side_effect=self.attempt) as run:
            self.host.submit.side_effect = [OSError(), self.host.submit.return_value]
            with self.assertRaises(OSError):
                driver.tick(self.state,self.host)
            self.assertFalse(any(b"private-log" in p.read_bytes() for p in self.state.iterdir()))
            driver.tick(self.state,self.host)
            run.assert_called_once()
            self.host.seal.assert_called_once()
            self.host.finish.assert_called_once()
            self.assertEqual(self.host.submit.call_args_list[0], self.host.submit.call_args_list[1])

    def test_orphan(self):
        def crash(*args):
            self.attempt(*args)
            raise OSError()
        with patch("driver.runner.run",side_effect=crash) as run, patch("driver.runner.recover") as recover:
            with self.assertRaises(OSError):
                driver.tick(self.state,self.host)
            driver.tick(self.state,self.host)
            recover.assert_called_once_with("a"*64,"1"*64,"2"*64)
            self.host.fail.assert_called_once()
            self.host.seal.assert_not_called()
            run.assert_called_once()

    def test_untrusted_offer(self):
        for field in ("actor","listener","audience","generation","request_sha256","expires_at"):
            with self.subTest(field=field),patch.dict(self.assignment,{field:0}),self.assertRaises(ValueError):
                driver.tick(self.state,self.host)
        self.host.claim.assert_not_called()

    def test_manager_outage(self):
        self.host.reserve.side_effect = OSError()
        with patch("driver.runner.run") as run,self.assertRaises(OSError):
            driver.tick(self.state,self.host)
        run.assert_not_called()
        self.host.seal.assert_not_called()

    def test_idle(self):
        self.host.ready.return_value = {"assignment":None}
        self.assertIsNone(driver.tick(self.state,self.host))
        self.host.claim.assert_not_called()

    def test_archive(self):
        import base64
        messages=[]
        def post(route,body):
            self.assertEqual(route,"/ci/log")
            messages.append(body)
            if body["action"] == "append":
                return {"next_position":body["position"]+1}
            return {"archive":{"complete":True}}
        writer = driver.Archive(self.assignment,post,[b"secret"])
        writer.emit("stdout",b"Asec")
        writer.emit("stderr",b"retB"+b"x"*20000)
        self.assertTrue(writer.finish()["archive"]["complete"])
        data=[base64.b64decode(m["data"]) for m in messages[:-1]]
        self.assertEqual(b"".join(data),b"A[REDACTED]B"+b"x"*20000)
        self.assertTrue(all(len(c)<=16384 for c in data))
        self.assertEqual(messages[-1]["chunks"],len(data))
        self.assertEqual([m["position"] for m in messages[:-1]],list(range(len(data))))

    def test_bad_archive_ack(self):
        writer = driver.Archive(self.assignment,lambda *_:{"next_position":0},[])
        with self.assertRaises(ValueError):
            writer.emit("stderr",b"error")
            writer.finish()

    def test_statement(self):
        req = self.offer["request"]
        req.update(version=1,state="ready_for_ci")
        proof = dict(archive=dict(complete=True,manifest="m",sha256="9"*64),
                     error_tail=["x"*256]*20,truncated=False)
        req["checks"][0]["argv"] += ["y"*255]*11
        self.assignment["request_sha256"] = driver.digest(req)
        out = dict(container="c"*64,exit_code=None,signal=15,result="failed")
        statement = driver.statement(self.offer,out,proof,1700000000,1700000001)
        self.assertLessEqual(len(driver.runner.lock.encode(statement)),8192)
        self.assertTrue(statement["predicate"]["truncated"])
        self.assertEqual(statement["predicate"]["signal"],"SIGTERM")
        self.assertEqual(statement["predicate"]["stopped_at"],"2023-11-14T22:13:21Z")

    def test_host_admission(self):
        host = driver.Host(dict(listener="local",generation=2,actor="operator",
                                audience="dev",project="project"))
        host.control = Mock(return_value=dict(id="local",generation=2,operations=[]))
        with self.assertRaises(ValueError):
            host.reserve(dict(assignment=self.assignment))

    def test_live_poll(self):
        host = driver.Host(dict(listener="local",generation=2,actor="operator",
                                audience="dev",project="project"))
        host.control = Mock(return_value=dict(id="local",generation=2,operations=["a"*64]))
        host.request = Mock(return_value=dict(state="superseded",checks=[dict(
            run_id="a"*64,state="running")]))
        self.assertFalse(host.current(self.offer))

    def test_private_config(self):
        path = self.state/"host.json"
        pins = dict(path="/snapshot",bundle="/bundle",approval="d"*64,
                    tools={"python3":"3.12.3"},image_id="f"*64,repository="example/test",
                    head="1"*40,tree="2"*40,plan_sha256="c"*64)
        cfg = dict(project="project",listener="local",audience="dev",generation=1,actor="operator",
                   origin="https://ci.example",profile="listener",issuer_profile="issuer",
                   tix="/opt/tix",agentd="/opt/agentd",root="/private/listener",state=str(self.state),
                   enrollment="/private/enrollment",source=pins)
        path.write_text(json.dumps(cfg))
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            driver.load_host(path)
        path.chmod(0o600)
        self.assertEqual(driver.load_host(path).project,"project")
        for change in (dict(profile="issuer"),dict(tix="./tix"),dict(origin="http://example.test")):
            path.write_text(json.dumps(dict(cfg,**change)))
            with self.assertRaises(ValueError):
                driver.load_host(path)

    def test_coalesce(self):
        posts = []
        def post(route, body):
            posts.append(body)
            return dict(next_position=len(posts),archive=dict(complete=True))
        writer = driver.Archive(self.assignment,post,[])
        for _ in range(513):
            writer.emit("stdout", b"12345678")
        writer.emit("stderr", b"end")
        writer.finish()
        self.assertEqual([p["stream"] for p in posts[:-1]], ["stdout","stderr"])

    def test_expired_receipt(self):
        self.assignment["expires_at"] = 1
        path = self.state/"attempt.json"
        driver.save(path,dict(assignment=self.assignment,phase="running",receipt={},result="passed"))
        self.host.submit.side_effect = OSError()
        driver.tick(self.state,self.host)
        self.host.finish.assert_called_once()
        self.assertFalse(path.exists())

    def test_cancelled(self):
        import subprocess
        path = self.state/"attempt.json"
        driver.save(path,dict(assignment=self.assignment,phase="running",request=self.offer["request"]))
        self.host.fail.side_effect = subprocess.CalledProcessError(1,"tix")
        self.host.terminal.return_value = True
        driver.tick(self.state,self.host)
        self.host.finish.assert_called_once()
        self.assertFalse(path.exists())

    def test_get(self):
        import sys
        host = driver.Host(dict(listener="local",generation=2,actor="operator",
                                audience="dev",project="project",state=str(self.state)))
        self.assertEqual(host.call([sys.executable,"-c","print('{}')"]),{})

    def test_confirm_stopped_guest(self):
        host = driver.Host(dict(listener="local",generation=2,actor="operator",
                                audience="dev",project="project"))
        host.dispatch = Mock(return_value=dict(state="blocked",checks=[
            dict(run_id=self.assignment["run"],state="cancelled")]))
        host.update = Mock()
        self.assertTrue(host.terminal(self.assignment,self.offer["request"]))
        host.update.assert_called_once_with(self.assignment,"cancelled")

    def test_lease_exhaustion_is_retryable(self):
        def attempt(*args):
            with patch("driver.remaining",return_value=9):
                self.assertTrue(args[-2]())
            return dict(result="cancelled")
        self.host.submit.return_value["outcome"]="timeout"
        with patch("driver.runner.run",side_effect=attempt):
            self.assertEqual(driver.tick(self.state,self.host)["outcome"],"timeout")
        self.assertEqual(self.host.seal.call_args.args[1]["result"],"timeout")
