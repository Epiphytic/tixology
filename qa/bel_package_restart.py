"""Run the packaged needrestart APT hook in a disposable Ubuntu guest."""

import argparse
import json
import os
import platform
from pathlib import Path
import subprocess
import sys
import tempfile
import time

SUPERVISOR = "bel-ci-supervisor.service"
CONTROL = "tixology-bel-package-control.service"
PACKAGE = "tixology-bel-restart-fixture"
LIBRARY = Path(f"/usr/lib/{PACKAGE}/librestart-fixture.so")
CONTROL_FILE = Path("/etc/systemd/system") / CONTROL
DROP_IN = Path(f"/etc/systemd/system/{SUPERVISOR}.d/90-{PACKAGE}.conf")
START_MESSAGE = "39f53479d3a045ac8e11786248231fbf"


def run(*command, env=None):
    result = subprocess.run(
        command, check=False, capture_output=True, text=True, env=env, timeout=180
    )
    if result.returncode:
        raise ValueError(f"{command[0]} exited {result.returncode}: {result.stderr.strip()}")
    return result.stdout


def package_version(name):
    return run("dpkg-query", "-W", "-f=${Version}", name).strip()


def invocation(unit):
    return run("systemctl", "show", "-p", "InvocationID", "--value", unit).strip()


def snapshot():
    return {
        "supervisor": invocation(SUPERVISOR),
        "control": invocation(CONTROL),
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "time_us": time.time_ns() // 1000,
    }


def verify_guest():
    if platform.system() != "Linux" or os.geteuid() != 0:
        raise ValueError("Run as root in a disposable Ubuntu 24.04 guest")
    release = platform.freedesktop_os_release()
    if (release.get("ID"), release.get("VERSION_ID")) != ("ubuntu", "24.04"):
        raise ValueError("Expected Ubuntu 24.04")
    if run("ps", "-p", "1", "-o", "comm=").strip() != "systemd":
        raise ValueError("Expected systemd as PID 1")
    try:
        return package_version("needrestart")
    except ValueError as error:
        raise ValueError("Install the Ubuntu needrestart package in the test image") from error


def make_package(directory, version):
    root = directory / "root"
    metadata = root / "DEBIAN"
    metadata.mkdir(parents=True)
    library = root / LIBRARY.relative_to("/")
    library.parent.mkdir(parents=True)
    architecture = run("dpkg", "--print-architecture").strip()
    (metadata / "control").write_text(
        f"Package: {PACKAGE}\nVersion: {version}\nArchitecture: {architecture}\n"
        "Maintainer: Tixology QA <qa@example.invalid>\n"
        "Description: Shared library for the Bel restart fixture\n"
    )
    source = directory / "fixture.c"
    source.write_text(f"int tixology_fixture_version(void) {{ return {version}; }}\n")
    run("cc", "-fPIC", "-shared", "-o", str(library), str(source))
    package = directory / f"{PACKAGE}_{version}_{architecture}.deb"
    run("dpkg-deb", "--root-owner-group", "--build", str(root), str(package))
    package.chmod(0o644)
    return package


def prepare():
    if CONTROL_FILE.exists() or DROP_IN.exists() or LIBRARY.exists():
        raise ValueError("Use a fresh guest for each scenario")
    if run("systemctl", "is-active", SUPERVISOR).strip() != "active":
        raise ValueError("Install and start the Bel supervisor before preparing the fixture")
    with tempfile.TemporaryDirectory(prefix="bel-package-") as temporary:
        package = make_package(Path(temporary), 1)
        run("dpkg", "-i", str(package))
    DROP_IN.parent.mkdir(exist_ok=True)
    with DROP_IN.open("x") as output:
        output.write(f"[Service]\nEnvironment=LD_PRELOAD={LIBRARY}\n")
    with CONTROL_FILE.open("x") as output:
        output.write(
            "[Unit]\nDescription=Unrelated service for the Bel package fixture\n"
            f"[Service]\nEnvironment=LD_PRELOAD={LIBRARY}\nExecStart=/usr/bin/sleep infinity\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", CONTROL)
    run("systemctl", "restart", SUPERVISOR)
    return snapshot()


def verify_mappings():
    for unit in (SUPERVISOR, CONTROL):
        pid = run("systemctl", "show", "-p", "MainPID", "--value", unit).strip()
        if pid == "0":
            raise ValueError(f"{unit} has no main process")
        mappings = Path(f"/proc/{pid}/maps").read_text()
        if not any(line.endswith(str(LIBRARY)) for line in mappings.splitlines()):
            raise ValueError(f"{unit} must map the current fixture library")


def classify(before, after, installed_version, expected_version=2):
    if installed_version != expected_version:
        raise ValueError("The package transaction did not install the expected version")
    if not all(state[unit] for state in (before, after) for unit in ("control", "supervisor")):
        raise ValueError("Both units must have an invocation ID")
    if before["control"] == after["control"]:
        raise ValueError("The unrelated service did not restart")
    if before["supervisor"] == after["supervisor"]:
        return "preserved"
    return "restarted"


def update(expect):
    version = int(package_version(PACKAGE)) + 1
    if version == 2:
        verify_mappings()
    before = snapshot()
    with tempfile.TemporaryDirectory(prefix="bel-package-") as temporary:
        directory = Path(temporary)
        directory.chmod(0o755)
        package = make_package(directory, version)
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="a")
        env.pop("NEEDRESTART_SUSPEND", None)
        result = subprocess.run(
            ["apt-get", "-y", "--no-download", "--no-install-recommends", "--no-remove",
             "--only-upgrade", "install", str(package)],
            capture_output=True, text=True, env=env, timeout=180
        )
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        result.check_returncode()
    after = snapshot()
    installed_version = int(package_version(PACKAGE))
    result = classify(before, after, installed_version, version)
    if expect == "eventual":
        deadline = time.monotonic() + 60
        while result == "preserved" and time.monotonic() < deadline:
            time.sleep(1)
            after = snapshot()
            result = classify(before, after, installed_version, version)
    return {
        "before": before,
        "after": after,
        "package_version": installed_version,
        "result": result,
    }


def starts_since(time_us):
    seconds, fraction = divmod(time_us, 1_000_000)
    records = run(
        "journalctl", "--quiet", "--output=json", "--unit", SUPERVISOR,
        "--since", f"@{seconds}.{fraction:06d}", f"MESSAGE_ID={START_MESSAGE}",
    )
    return [json.loads(line)["__REALTIME_TIMESTAMP"] for line in records.splitlines()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--disposable-guest", action="store_true", required=True,
        help="Confirm that this guest contains only test services and runners",
    )
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("prepare")
    update_parser = commands.add_parser("update")
    update_parser.add_argument("--expect", choices=("preserved", "restarted", "eventual"), required=True)
    snapshot_parser = commands.add_parser("snapshot")
    snapshot_parser.add_argument("--since-us", type=int)
    args = parser.parse_args()
    try:
        needrestart = verify_guest()
        if args.operation == "prepare":
            evidence = prepare()
        elif args.operation == "update":
            evidence = update(args.expect)
        else:
            evidence = snapshot()
            if args.since_us is not None:
                evidence["supervisor_starts_us"] = starts_since(args.since_us)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Fixture error: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"operation": args.operation, "needrestart": needrestart, **evidence}))
    if args.operation != "update":
        return 0
    expected = "restarted" if args.expect == "eventual" else args.expect
    return int(evidence["result"] != expected)


if __name__ == "__main__":
    raise SystemExit(main())
