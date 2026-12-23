# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Offline profile admission and simulated merge with disposable keys."""
from base64 import b64encode
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from functools import partial

from run import ROOT, cargo_target, native, suite_worker
sys.path.insert(0,str(ROOT/"crates/native/scripts"))
sys.path.insert(0,str(ROOT/"docs/checks"))
from signing import OPERATOR, build_signer
from ticket_ci_hosts import ci_claim, npub
from vectors import PrivateKey, canonical, seal
from workflow_conditional_merge import run_case, PROJECT, TARGET


def qualify(path, signer, send, task, revision, artifact, objects, repo):
    key = PrivateKey.from_int(2)
    actor = key.public_key_xonly.format().hex()
    diff = subprocess.check_output(["git","diff","--binary","--full-index","--no-ext-diff",
        "--no-textconv","--no-color","--src-prefix=a/","--dst-prefix=b/","--diff-algorithm=myers",
        "--indent-heuristic","--find-renames=50%","--no-relative","-U3","--inter-hunk-context=0",
        "-O/dev/null","--submodule=short","--ignore-submodules=none",artifact["base"],artifact["head"],"--"],cwd=repo)
    def post(route,body,actor=1):
        return send("POST",PROJECT+route,body,actor=actor)
    policy = "c"*64
    image = "sha256:"+"a"*64
    dev = dict(repository="example/ci",commit="d"*40,version="1",platform="fixture")
    observed = dict(harness="claude-code",harness_version="2.1.356",model="claude-opus-5-6")
    checks = [dict(kind="command",check_id="build",version="1",argv=["cargo","check"]),
              dict(kind="pr_review",check_id="review",version="1",pr=7,base=artifact["base"],
                   diff_sha256=sha256(diff).hexdigest(),prompt_sha256="b"*64,
                   author=npub(OPERATOR),reviewer=npub(actor),**observed)]
    plan = post("/ci/plans",dict(repository=TARGET["owner"]+"/"+TARGET["repository"],
        head=artifact["head"],tree=objects["reviewed_head_tree"],checks=checks,
        policy_sha256=policy,execution_sha256="d"*64,
        execution=dict(approval="e"*64,image=image,devcontainer=dev,error_tail_limit=10),
        review_accounts={"review":dict(author="github/100",reviewer="github/200")}))
    ticket = "/tasks/"+task+"/ci/requests"
    request = post(ticket,dict(revision=revision,plan_sha256=plan["plan_sha256"],check_ids=["build","review"]))
    post("/ci/listeners",dict(id="local",principal=actor,npub=npub(actor),issuer_principal=OPERATOR,
        issuer_npub=npub(OPERATOR),audience="fixture",generation=1,lease_seconds=120,capacity=1,
        archive_retention_seconds=600,bindings=[dict(project=request["project"],policy_sha256=policy,
            image=image,platform="fixture",check=c["check_id"]) for c in checks]))
    trust = dict(plan_sha256=plan["plan_sha256"],policy_sha256=policy,runs={})
    def utc(seconds):
        return datetime.fromtimestamp(seconds,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for _ in checks:
        offer = post("/ci/ready",dict(listener="local",generation=1),2)
        a = offer["assignment"]
        check, = [c for c in checks if c["check_id"]==a["binding"]["check"]]
        post("/ci/claim",ci_claim(a,signer,actor),2)
        scope = dict(run_id=a["run"],generation=1)
        post("/ci/update",dict(scope,state="running"),2)
        post("/ci/log",dict(scope,action="append",stream="stdout",position=0,
                            data=b64encode(b"fixture public output\\n").decode()),2)
        proof = post("/ci/log",dict(scope,action="finish",chunks=1,complete=True),2)
        archive = proof["archive"]
        run = {k:v for k,v in request.items() if k not in ("checks","version","state")}
        run.update(scope,request_sha256=a["request_sha256"],check=check,attempt=offer["attempt"],
                   listener=npub(actor),container="fixture",image=image,devcontainer=dev,
                   started_at=utc(a["issued_at"]//1000),stopped_at=utc(time.time()),exit_code=0,
                   signal=None,result_code="passed",error_tail=[],truncated=False,summary="Passed",
                   archive=archive,review=dict(verdict="approved",blocking=0,advisory=0,observed=observed)
                   if check["kind"]=="pr_review" else None)
        statement = dict(_type="https://in-toto.io/Statement/v1",predicateType="https://tixology.org/check/v1",
                         subject=[dict(name=archive["manifest"],digest=dict(sha256=archive["sha256"]))],predicate=run)
        result = post("/ci/receipts",dict(run_id=a["run"],archive_key_version=1,
                      envelope=canonical(seal(statement,key)).decode()),2)
        assert result["outcome"]=="passed"
        trust["runs"][a["run"]] = dict(check_id=check["check_id"],request_sha256=a["request_sha256"],
            attempt=offer["attempt"],listener_key=actor,generation=1,image=image,devcontainer=dev,
            issued_at_ms=a["issued_at"],expires_at_ms=a["expires_at"],admitted_at_ms=int(time.time()*1000),
            independent_reviewer=True,error_tail_limit=10)
    path.write_bytes(canonical(trust))
    path.chmod(0o600)
    return path


def main():
    signer = build_signer()
    manifest = ROOT/"qa/Cargo.toml"
    subprocess.run(["cargo","build","--locked","--manifest-path",manifest,"--example","ci_assignment_sign"],check=True)
    assignment = cargo_target(manifest)/"debug/examples/ci_assignment_sign"
    cli = cargo_target(ROOT/"crates/cli/Cargo.toml")/"debug/tix"
    directory = ROOT/"crates/worker"
    with tempfile.TemporaryDirectory() as tmp, tempfile.NamedTemporaryFile(dir=directory,suffix=".toml",mode="w") as settings:
        state = Path(tmp).resolve()
        config = (directory/"wrangler.toml").read_text().replace('[build]\ncommand = "worker-build --release --locked"\n','')
        config = config.replace('main = "build/worker/shim.mjs"', 'main = "build/workflow-preview/worker/shim.mjs"')
        config += '\n[[r2_buckets]]\nbinding = "TIXOLOGY_TICKET_ARCHIVE"\nbucket_name = "merge-fixture"\n'
        config += '[vars]\nTIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION = "1"\n'
        for name,value in (("ENCRYPTION","31"),("NAMING","51")):
            config += f'TIXOLOGY_ARCHIVE_{name}_KEY_1 = "{value*32}"\n'
        settings.write(config)
        settings.flush()
        if sys.argv[1:] == ["--sqlite"]:
            archive = state/"archive"
            archive.mkdir(mode=0o700)
            host = partial(native,environment={"TIXOLOGY_LOCAL_CI_ARCHIVE_DIR":str(archive)},workflow_role_preview=True)
        else:
            host = partial(suite_worker(),config=Path(settings.name),workflow_role_preview=True)
        run_case(host,signer,cli,"acknowledge",partial(qualify,state/"trust.json",assignment))


if __name__ == "__main__":
    main()
