"""Build a local scratch fixture from the guest's compiler. Use only in a disposable Linux VM."""

import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def build(tmp):
    image = tmp / "image"
    app = image / "app"
    app.mkdir(parents=True)
    (image / "tmp").mkdir()
    (app / "tiny.c").write_text("int square(int n) {return n * n;}\n")
    source = Path(__file__).with_name("agent_exec_probe.c")
    subprocess.run(["gcc", "-Wall", "-Werror", "-static", source, "-o", app / "probe"], check=True)
    for path in ("/usr/bin/gcc", "/usr/bin/as", output("gcc", "-print-prog-name=cc1")):
        for file in [path, *re.findall(r"(/[^\s]+) \(0x", output("ldd", path))]:
            dest = image / file.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(file, dest)
    archive = tmp / "fixture.tar"

    def owner(entry):
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = ""
        return entry

    with tarfile.open(archive, "w") as tar:
        tar.add(image, arcname=".", filter=owner)
    digest = output("podman", "import", archive).removeprefix("sha256:")
    assert re.fullmatch("[0-9a-f]{64}", digest)
    base = dict(image="sha256:" + digest, workdir="/app", env={"LANG": "C"})
    commands = {
        "build": dict(base, argv=["/usr/bin/gcc", "-ffreestanding", "-c", "/app/tiny.c", "-o", "/tmp/tiny.o"],
                      choices={"compile": []}),
        "probe": dict(base, argv=["/app/probe"], choices={n: [n] for n in ("test", "wait", "flood")}),
    }
    return dict(commands=commands, timeout_seconds=12, stdout_bytes=65536, stderr_bytes=65536,
                memory_mib=128, cpus=1, pids=32, tmpfs_mib=16, uid=65532, gid=65532)


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        print(json.dumps(build(Path(directory))))
