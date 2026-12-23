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
    raw = git("archive",commit,"Cargo.toml","src","crates/cli","crates/identity","crates/workflow",
              "crates/ontology","crates/domain/src","migrations","integrations/agent-turn")
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        inputs = [f.name for f in archive if f.isfile()]
        assert all(f.isfile() or f.isdir() for f in archive)
        archive.extractall(root,filter="data")
    assert sha256((root/"crates/cli/Cargo.lock").read_bytes()).hexdigest()==info["lock"]
    version = subprocess.check_output(["podman","run","--rm","--network=none","--pull=never",
        "--read-only",info["image_id"],"cargo","--version"],text=True).split()[1]
    check = dict(check_id="build",version="1",argv=["cargo","build","--quiet","--frozen",
        "--config","profile.dev.debug=0","--manifest-path","crates/cli/Cargo.toml","--bin","tix"])
    print(f"Frozen build {commit[:12]} with Cargo {version} and {len(inputs)} inputs",flush=True)
    return inputs,{"cargo":version},check,commit,git("rev-parse",commit+"^{tree}").decode().strip()
