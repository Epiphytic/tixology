"""Run a frozen Tix build using an operator-approved local test image."""
import io
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import tarfile


def build_profile(root,info):
    import prebuild
    commit = info["commit"]
    assert re.fullmatch(r"[a-f0-9]{40}",commit)
    prebuild.approved(Path(os.environ["TIX_CI_TEST_RECEIPT"]),
                      os.environ["TIX_CI_APPROVED"],info["platform"],commit)
    def git(*args):
        return subprocess.check_output(["git",*args],cwd=prebuild.ROOT)
    inputs = extract_inputs(root,commit)
    assert sha256((root/"crates/cli/Cargo.lock").read_bytes()).hexdigest()==info["lock"]
    version = subprocess.check_output(["podman","run","--rm","--network=none","--pull=never",
        "--read-only",info["image_id"],"cargo","--version"],text=True).split()[1]
    check = dict(check_id="build",version="1",argv=["cargo","build","--quiet","--frozen",
        "--config","profile.dev.debug=0","--manifest-path","crates/cli/Cargo.toml","--bin","tix"])
    print(f"Frozen build {commit[:12]} with Cargo {version} and {len(inputs)} inputs",flush=True)
    return inputs,{"cargo":version},check,commit,git("rev-parse",commit+"^{tree}").decode().strip()


def extract_inputs(root,commit):
    def git(*args):
        return subprocess.check_output(["git",*args],cwd=Path(__file__).resolve().parents[1])
    raw = git("archive",commit,"Cargo.toml","src","crates/cli","crates/code-search","crates/config-core","crates/plugin-sdk","crates/plugin-harness","crates/plugin-cloud-gcp","crates/plugin-cloud-cloudflare","crates/plugin-sandbox-devcontainer","crates/plugin-sandbox-localvm","crates/plugin-sandbox-kubernetes","crates/turn-policy","crates/turn-runtime","crates/ci-ops","crates/ontology-ops","crates/pool-ops","crates/identity","crates/workflow",
              "crates/agent-transport","crates/agentd","crates/agent-host","crates/agent-journal","crates/agent-upgrade",
              "crates/agent-cloud","crates/agent-localvm","crates/agent-kubernetes","crates/agent-provider",
              "crates/ontology","crates/domain/src","migrations","integrations/agent-turn","schemas","plugins")
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        inputs = [f.name for f in archive if f.isfile()]
        assert all(f.isfile() or f.isdir() for f in archive)
        archive.extractall(root,filter="data")
    return inputs
