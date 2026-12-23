"""Optional real agentd + Podman exercise with the disposable workerd test keys."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from coincurve import PrivateKey
from run import ROOT, cargo_target
from signing import OPERATOR
from ticket_ci_hosts import ci_claim, npub
from vectors import canonical, seal

sys.path.insert(0,str(ROOT/".devcontainer/tix-ci"))
import driver


def exercise(send, signer):
    info = json.loads(Path(os.environ["TIX_CI_TEST_RECEIPT"]).read_bytes())
    manifest = ROOT/"crates/agentd/Cargo.toml"
    subprocess.run(["cargo","build","--locked","--manifest-path",manifest,"--bin","tix-agentd"],check=True)
    exe = cargo_target(manifest)/"debug/tix-agentd"
    key = PrivateKey.from_int(2)
    principal = key.public_key_xonly.format().hex()
    image = info["image"]
    platform = "linux/"+info["platform"]
    project = "ci-fixture"
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp).resolve()
        (root/"sample.py").write_text("print(6 * 7)\n")
        check = dict(check_id="python",version="1",argv=["python3","sample.py"])
        spec = dict(version=1,image="example/ci@"+image,platform=platform,tools={"python3":"3.12.3"},
                    inputs=["sample.py"],fixtures=[],fetch_refs=[],checks=[dict(check,cwd=".",timeout=20)])
        files,approval = driver.runner.lock.render(root,spec)
        driver.runner.lock.publish(root/"bundle",files)
        lock = json.loads(files["ci.lock.json"])
        policy = lock["policy_sha256"]
        binding = dict(project=project,policy_sha256=policy,check="python",platform=platform,image=image)
        listener = dict(npub=npub(principal),issuer_npub=npub(OPERATOR),audience="local",
                        capacity=1,bindings=[binding])
        path = root/"config.json"
        path.write_bytes(canonical(dict(agents=[dict(id="host",ci=listener)])))
        path.chmod(0o600)
        class Fixture(driver.Host):
            def sign_assignment(self,offer):
                return ci_claim(offer["assignment"],signer,principal)
            def request(self,method,path,body=None):
                return send(method,path,body,actor=2)
            def seal(self,offer,result,proof):
                statement = driver.statement(offer,result,proof,self.start,int(time.time()))
                return dict(run_id=offer["assignment"]["run"],archive_key_version=proof["archive_key_version"],
                            envelope=canonical(seal(statement,key)).decode())
        host = Fixture(dict(agentd=str(exe),state=tmp,root=tmp,listener="host",project=project,
                            actor=npub(principal),audience="local",generation=1))
        child = subprocess.Popen([exe,"--root",root,"run"])
        try:
            for _ in range(100):
                try:
                    host.control("resume")
                    break
                except subprocess.CalledProcessError:
                    time.sleep(.05)
            else:
                raise RuntimeError("listener did not start")
            send("POST","/nodes",dict(id="driver",path="/task/driver/",title="Dogfood"),expect=201)
            send("POST","/grants",dict(id="driver-read",parent_id="root-task",recipient=principal,
                 branch="/task/driver/",actions=["read"],delegable=False),expect=201)
            lease = send("POST","/tasks/driver/claim",dict(lease_seconds=120))
            pins = dict(repository="example/source",head="a"*40,tree="b"*40)
            execution = dict(approval=approval,image=image,error_tail_limit=10,
                             devcontainer=dict(repository="example/ci",commit="c"*40,
                                               version="1",platform=platform))
            plan = send("POST","/ci/plans",dict(pins,execution=execution,checks=[dict(check,kind="command")],
                        execution_sha256=lock["plan_sha256"],policy_sha256=policy))
            host.config["source"] = dict(pins,approval=approval,path=tmp,bundle=str(root/"bundle"),
                                         image_id=info["image_id"],tools=spec["tools"],plan_sha256=plan["plan_sha256"])
            send("POST","/tasks/driver/ci/requests",dict(revision=lease["revision"],
                 plan_sha256=plan["plan_sha256"],check_ids=["python"]))
            send("POST","/ci/listeners",dict(listener,id="host",generation=1,principal=principal,
                 issuer_principal=OPERATOR,lease_seconds=90,archive_retention_seconds=600))
            before = time.monotonic()
            assert driver.tick(root,host)["outcome"] == "passed"
            assert host.control("status")["in_flight"] == 0
            send("POST","/tasks/driver/complete",dict(token=lease["token"]))
            print(f"Podman + agentd + signed archive + completion {time.monotonic()-before:.3f}s")
        finally:
            child.kill()
            child.wait()
