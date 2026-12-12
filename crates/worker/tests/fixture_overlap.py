"""Check overlapping Wrangler fixtures, a crash restart, and listener cleanup."""
from contextlib import contextmanager
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time

from local import ROOT, WRANGLER, request, running


def fixture(config, state):
    stdin = sys.stdin.fileno()
    select.select([stdin], [], [])
    if not os.read(stdin, 1):
        return
    with running(config, state, enabled=False, crash_on_exit=True) as port:
        print(port, flush=True)
        select.select([stdin], [], [])


@contextmanager
def launch(config, state):
    with subprocess.Popen(
        [sys.executable, __file__, config, state],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            yield process
        finally:
            process.stdin.close()
            process.wait(timeout=105)


def start(process):
    process.stdin.write("\n")
    process.stdin.flush()


def ready(process):
    assert select.select([process.stdout], [], [], 100)[0], "Fixture did not report readiness"
    line = process.stdout.readline().strip()
    assert line.isdecimal(), line + "\n" + process.stdout.read()
    return int(line)


def assert_closed(port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with socket.socket() as connection:
            if connection.connect_ex(("127.0.0.1", port)) != 0:
                return
        time.sleep(0.05)
    raise AssertionError(f"Fixture listener {port} survived shutdown")


def main():
    # Finish any cold npx install before both children try to execute workerd.
    subprocess.run(
        WRANGLER + ["--version"], cwd=ROOT, check=True, timeout=90, stdin=subprocess.DEVNULL,
        env={**os.environ, "WRANGLER_SEND_METRICS": "false"},
    )
    with tempfile.TemporaryDirectory(prefix="tixology-fixture-overlap-") as directory:
        root = Path(directory)
        config = root / "wrangler.toml"
        config.write_text('name = "fixture-overlap"\nmain = "worker.mjs"\ncompatibility_date = "2026-07-17"\n')
        (root / "worker.mjs").write_text(
            "export default {fetch() {return new Response('ready')}};\n"
        )
        first_state, second_state = root / "first", root / "second"
        with launch(config, first_state) as first_process:
            with launch(config, second_state) as second_process:
                start(first_process)
                start(second_process)
                first, second = ready(first_process), ready(second_process)
                assert first != second
                for port in (first, second):
                    assert request(port, "GET", "/") == (200, b"ready")
            assert second_process.returncode == 0
            assert_closed(second)
            with launch(config, second_state) as restart_process:
                start(restart_process)
                restarted = ready(restart_process)
                for port in (first, restarted):
                    assert request(port, "GET", "/") == (200, b"ready")
            assert restart_process.returncode == 0
            assert_closed(restarted)
        assert first_process.returncode == 0
        assert_closed(first)
    print("Two overlapping fixtures, crash restart, and listener cleanup passed")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        fixture(*sys.argv[1:])
    else:
        main()
