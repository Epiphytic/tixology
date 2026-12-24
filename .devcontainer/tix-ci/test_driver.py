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

    def test_superseded_during_fast_create(self):
        host = self.host
        host.current.side_effect = lambda offer: driver.Host.current(host, offer)
        run = self.assignment["run"]
        host.control.return_value = {"operations": [run]}
        host.dispatch.side_effect = [
            {"state": "running", "checks": [{"run_id": run, "state": "running"}]},
            {"state": "superseded"},
        ]
        host.submit.return_value = {"run_id": run, "outcome": "cancelled"}

        def create(*args):
            cancelled, record = args[-2:]
            self.assertFalse(cancelled())
            self.assertFalse(cancelled())
            host.dispatch.assert_called_once()
            record(run, "1"*64, "2"*64)
            self.assertTrue(cancelled())
            return dict(result="cancelled", exit_code=None, container="2"*64)

        with patch("driver.time.monotonic", side_effect=[100,102,102,102]), patch("driver.runner.run", side_effect=create):
            driver.tick(self.state, host)
        self.assertEqual(host.dispatch.call_count, 2)

    def test_shadow_timing(self):
        req = self.offer["request"]
        req.update(repository="repo", head="a"*40, tree="b"*40, plan_sha256="c"*64)
        self.assignment["request_sha256"] = driver.digest(req)
        self.host.submit.side_effect = [OSError(), self.host.submit.return_value]
        with patch("driver.runner.run", side_effect=self.attempt):
            with self.assertRaises(OSError):
                driver.tick(self.state, self.host, shadow_timing=True)
            driver.tick(self.state, self.host, shadow_timing=True)
        events = self.state/"shadow-events.jsonl"
        self.assertEqual(events.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("operator", events.read_text())
        self.assertNotIn("private-log", events.read_text())
        rows = list(map(json.loads, events.read_text().splitlines()))
        self.assertEqual([r["event"] for r in rows], ["assigned","started","finished"])
        for row in rows:
            self.assertEqual((row["run"],row["attempt"],row["job"]), ("q",1,"a"*64))
            self.assertEqual(row["head"], req["head"])
            self.assertTrue(row["gap"])
            self.assertIsNone(row["receipt"])
        self.assertEqual(rows[-1]["parents"], [rows[1]["event_id"]])
        self.assertEqual(rows[-1]["outcome"], "success")
        cost = json.loads((self.state/"shadow-costs.jsonl").read_text())
        self.assertIsNone(cost["quantity"])
        self.assertIsNone(cost["rate"])

    def test_shadow_write_error_preserves_verdict(self):
        other = self.state/"unrelated"
        other.touch()
        (self.state/"shadow-events.jsonl").symlink_to(other)
        with patch("driver.runner.run", side_effect=self.attempt):
            driver.tick(self.state, self.host, shadow_timing=True)
        self.assertFalse(other.read_bytes())
        self.host.finish.assert_called_once()

    def test_shadow_cost_refusal_preserves_events(self):
        cost = self.state/"shadow-costs.jsonl"
        cost.touch()
        cost.chmod(0o644)
        events = self.state/"shadow-events.jsonl"
        events.write_text("partial")
        events.chmod(0o600)
        with patch("driver.runner.run", side_effect=self.attempt):
            driver.tick(self.state, self.host, shadow_timing=True)
        self.assertFalse(cost.read_bytes())
        lines = events.read_text().splitlines()
        self.assertEqual(lines[0], "partial")
        self.assertEqual(len(lines), 4)

    def test_shadow_limit(self):
        import shadow
        path = self.state/"limit"
        with patch.object(shadow, "MAX_BYTES", 10, create=True):
            shadow.append(path, {})
            with self.assertRaises(OSError):
                shadow.append(path, {"too":"long"})
        self.assertEqual(path.read_text(), "{}\n")

    def test_shadow_occupancy(self):
        with patch("driver.runner.run", side_effect=self.attempt):
            driver.tick(self.state, self.host, shadow_timing=True)
        cost = json.loads((self.state/"shadow-costs.jsonl").read_text())
        self.assertGreater(cost["quantity"], 0)
        self.assertEqual(cost["unit"], "slot_second")

    def test_shadow_failure_boundaries(self):
        for failure in ("reserve","running","archive","runner"):
            with self.subTest(failure=failure), TemporaryDirectory() as tmp:
                root = Path(tmp)
                target = self.host if failure != "runner" else driver.runner
                name = failure if failure != "runner" else "run"
                with patch.object(target, name, side_effect=OSError("original")):
                    with self.assertRaisesRegex(OSError, "original"):
                        driver.tick(root, self.host, shadow_timing=True)
                self.assertIsNone(json.loads((root/"shadow-costs.jsonl").read_text())["quantity"])
                events = root/"shadow-events.jsonl"
                if failure == "reserve":
                    self.assertFalse(events.exists())
                else:
                    rows = list(map(json.loads, events.read_text().splitlines()))
                    self.assertEqual(rows[-1]["outcome"], "failure" if failure=="runner" else "pending")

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
            self.assertFalse(list(self.state.glob("shadow-*")))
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
        self.assertFalse(host.current(self.offer))

    def test_review_refresh_sees_immediate_cancellation(self):
        host = driver.Host(dict(listener="local", generation=2, actor="operator",
                                audience="dev", project="project", review_broker="/broker"))
        host.control = Mock(return_value=dict(operations=["a"*64]))
        host.dispatch = Mock(side_effect=[
            dict(state="running", checks=[dict(run_id="a"*64, state=state)])
            for state in ("running", "cancelled")
        ])
        with patch("driver.time.monotonic", return_value=100):
            self.assertTrue(host.current(self.offer))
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

    def test_confirm_stopped_guest_after_supersession(self):
        host = driver.Host(dict(listener="local",generation=2,actor="operator",
                                audience="dev",project="project"))
        host.dispatch = Mock(return_value=dict(
            state="superseded", superseded_at=123,
            checks=[dict(run_id=self.assignment["run"],state="cancelled")]))
        host.update = Mock()
        self.assertTrue(host.terminal(self.assignment,self.offer["request"]))
        host.update.assert_called_once_with(self.assignment,"cancelled")

        host.dispatch = Mock(return_value=dict(
            state="superseded", superseded_at=123,
            checks=[dict(run_id="b"*64,state="cancelled"),
                    dict(run_id=self.assignment["run"],state="running")]))
        host.update = Mock()
        self.assertTrue(host.terminal(self.assignment,self.offer["request"]))
        host.update.assert_not_called()

        host.dispatch = Mock(return_value=dict(
            state="superseded",
            checks=[dict(run_id=self.assignment["run"],state="running")]))
        host.update = Mock()
        self.assertTrue(host.terminal(self.assignment,self.offer["request"]))
        host.update.assert_not_called()

    def test_lease_exhaustion_is_retryable(self):
        def attempt(*args):
            with patch("driver.remaining",return_value=9):
                self.assertTrue(args[-2]())
            return dict(result="cancelled")
        self.host.submit.return_value["outcome"]="timeout"
        with patch("driver.runner.run",side_effect=attempt):
            self.assertEqual(driver.tick(self.state,self.host)["outcome"],"timeout")
        self.assertEqual(self.host.seal.call_args.args[1]["result"],"timeout")

    def test_review_statement(self):
        check = self.offer["request"]["checks"][0]
        del check["argv"]
        identity = dict(harness="claude-code",harness_version="2.1.356",model="claude-opus-5-6")
        check.update(kind="pr_review",reviewer="operator",**identity)
        self.assignment["request_sha256"] = driver.digest(self.offer["request"])
        proof = dict(archive=dict(complete=True,manifest="m",sha256="9"*64),
                     error_tail=[],truncated=False)
        review = dict(verdict="approved",blocking=0,advisory=1,observed=identity)
        out = dict(container="native-review",result="passed",exit_code=0,
                   summary="Reviewed public changes",review=review)
        def seal():
            return driver.statement(self.offer,out,proof,1700000000,1700000001)["predicate"]
        self.assertEqual(seal()["review"],review)
        self.assertEqual(seal()["summary"],out["summary"])
        with patch.dict(out,summary="字"*400):
            self.assertEqual(seal()["summary"],"字"*400)
        with patch.dict(out,summary="字"*1025),self.assertRaises(ValueError):
            seal()
        for change in (dict(blocking=1),dict(verdict="inconclusive"),
                       dict(observed=dict(identity,model="other"))):
            with patch.dict(review,change),self.assertRaises(ValueError):
                seal()
        with patch.dict(proof["archive"],complete=False),self.assertRaises(ValueError):
            seal()
        with patch.dict(check,reviewer="other"),self.assertRaises(ValueError):
            seal()
        review.update(verdict="changes_requested",blocking=1)
        out["result"]="failed"
        self.assertEqual(seal()["review"],review)
        review.update(verdict="execution_failure",observed=None)
        out.update(result="infrastructure_error",exit_code=None)
        self.assertEqual(seal()["review"],review)

    def test_review_archive(self):
        import review
        identity = dict(model="opus",harness="claude-code",harness_version="1")
        decision = dict(verdict="approved",summary="ready",blocking=0,advisory=0)
        events = [dict(kind="started",attempt=1),dict(kind="observed",identity=identity),
                  dict(kind="completed",decision=decision),
                  dict(kind="outcome",result_code="passed",observed=identity,decision=decision,
                       exit_code=0,signal=None,started_at_ms=1000,stopped_at_ms=2000)]
        def replay(frames):
            archive = Mock()
            session = review.Session(archive,1,[b"secret"])
            for event in frames:
                session.accept(event)
            result = session.finish()
            self.assertEqual(archive.emit.call_count,len(frames))
            return result
        self.assertEqual(replay(events)["summary"],"ready")
        for frames in (events[:-1],events[1:],events[:2]+events[-1:],
                       events+[events[-1]], [dict(kind="thinking",text="private")]+events,
                       [dict(events[0],unexpected="anything")]+events,
                       events[:-1]+[dict(events[-1],decision=dict(decision,summary="other"))]):
            with self.assertRaises(ValueError):
                replay(frames)
        with patch.dict(decision,summary="contains secret"),self.assertRaises(ValueError):
            replay(events)

    def test_review_slot(self):
        check = self.offer["request"]["checks"][0]
        check.update(kind="pr_review",reviewer="operator",base="b"*40)
        self.assignment["request_sha256"]=driver.digest(self.offer["request"])
        self.host.review_enabled = True
        self.host.run_review.return_value = dict(result="passed")
        with patch("driver.runner.run") as command:
            self.assertEqual(driver.tick(self.state,self.host,shadow_timing=True)["outcome"],"passed")
            rows = (self.state/"shadow-events.jsonl").read_text().splitlines()
            self.assertEqual(json.loads(rows[-1])["outcome"],"success")
            command.assert_not_called()
            self.host.run_review.assert_called_once()
            self.host.source.assert_not_called()
        self.host.review_enabled = False
        with self.assertRaises(ValueError):
            driver.tick(self.state,self.host)
        self.host.claim.assert_called_once()

    def test_native_review_pipe(self):
        import review
        host = self.host
        self.offer["request"]["head"]="c"*40
        exe = self.state/"agentd"
        exe.write_text("""#!/usr/bin/env python3
import json,sys
data=json.load(sys.stdin)
assert data['credential']['oauth_token']=='synthetic-secret'
assert json.load(open(data['live_state']))['state']=='current'
print(json.dumps(dict(kind='verified_test',reference=data['admitted_tests'][0])))
print(json.dumps(dict(kind='started',attempt=1)))
print(json.dumps(dict(kind='diagnostic',code='native_process_failed',exit_code=1,signal=None)))
print(json.dumps(dict(kind='outcome',result_code='infrastructure_error',observed=None,
decision=None,exit_code=1,signal=None,started_at_ms=1,stopped_at_ms=2)))
""")
        exe.chmod(0o700)
        host.config=dict(state=str(self.state),root=str(self.state),agentd=str(exe))
        host.signed={}
        host.broker.side_effect=lambda action,_: (dict(account="test",oauth_token="synthetic-secret")
            if action=="credential" else dict(state="current",base="a"*40,head="c"*40))
        archive=Mock()
        pins=dict(approved=dict(base="a"*40,head="c"*40),input={},
                  admitted_tests=[dict(check_id="build",head="c"*40,tree="b"*40,
                                       manifest_sha256="d"*64,receipt_sha256="f"*64)])
        result=review.run(host,self.offer,pins,archive)
        self.assertEqual(result["review"]["verdict"],"execution_failure")
        self.assertNotIn("synthetic-secret",str(archive.emit.call_args_list))
        self.assertEqual(archive.emit.call_count,4)

    def test_authorization_schedule(self):
        import review
        with patch("review.time.monotonic",side_effect=[10,13.5,14,18.1]):
            self.assertEqual(review.refresh_by(lambda:True),12)
            with self.assertRaises(ValueError):
                review.refresh_by(lambda:True)
