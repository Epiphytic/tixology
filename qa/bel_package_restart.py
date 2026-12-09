"""Run an unattended update from a signed local origin in a disposable Ubuntu guest."""

import argparse
from email.utils import formatdate
import hashlib
import json
import os
import platform
from pathlib import Path
import subprocess
import stat
import sys
import tempfile
import time

SUPERVISOR = "bel-ci-supervisor.service"
CONTROL = "tixology-bel-package-control.service"
PACKAGE = "tixology-bel-restart-fixture"
LIBRARY = Path(f"/usr/lib/{PACKAGE}/librestart-fixture.so")
CONTROL_FILE = Path("/etc/systemd/system") / CONTROL
DROP_IN = Path(f"/etc/systemd/system/{SUPERVISOR}.d/90-{PACKAGE}.conf")
GUEST_MARKER = Path("/run/tixology-bel-qualification")
OFFLINE_DROP_IN = DROP_IN.with_name("10-offline-fixture.conf")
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
    value = run("systemctl", "show", "-p", "InvocationID", "--value", unit).strip()
    return "" if value == "0" * 32 else value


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
    run("systemd-detect-virt", "--vm")
    marker = GUEST_MARKER.lstat()
    if (
        not stat.S_ISREG(marker.st_mode) or marker.st_uid != 0 or marker.st_nlink != 1
        or stat.S_IMODE(marker.st_mode) != 0o600
        or GUEST_MARKER.read_text().strip() != Path("/etc/machine-id").read_text().strip()
    ):
        raise ValueError("Missing boot-local qualification marker for this guest")
    try:
        return package_version("needrestart")
    except ValueError as error:
        raise ValueError("Install the Ubuntu needrestart package in the test image") from error


def verify_fixture_unit():
    drop_ins = run("systemctl", "show", "-p", "DropInPaths", "--value", SUPERVISOR)
    if str(OFFLINE_DROP_IN) not in drop_ins.split() or not OFFLINE_DROP_IN.is_file():
        raise ValueError("Expected the offline fixture supervisor")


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


def publish_origin(directory, version):
    repo = directory / "repo"
    repo.mkdir(mode=0o755)
    package = make_package(repo, version)
    architecture = run("dpkg", "--print-architecture").strip()
    record = run("dpkg-deb", "-f", str(package))
    index = repo / "Packages"
    index.write_text(
        f"{record.rstrip()}\nFilename: ./{package.name}\n"
        f"Size: {package.stat().st_size}\nSHA256: {hashlib.sha256(package.read_bytes()).hexdigest()}\n"
    )
    release = repo / "Release"
    release.write_text(
        f"Origin: TixologyBelFixture\nLabel: TixologyBelFixture\nSuite: fixture\n"
        f"Codename: fixture\nDate: {formatdate(usegmt=True)}\n"
        f"Architectures: {architecture}\nSHA256:\n"
        f" {hashlib.sha256(index.read_bytes()).hexdigest()} {index.stat().st_size} Packages\n"
    )
    key_home = directory / "gnupg"
    key_home.mkdir(mode=0o700)
    gpg = ("gpg", "--batch", "--homedir", str(key_home))
    run(*gpg, "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
        "Tixology QA <qa@example.invalid>", "ed25519", "sign", "1d")
    run(*gpg, "--output", str(directory / "fixture.gpg"), "--export")
    run(*gpg, "--output", str(repo / "InRelease"), "--clearsign", str(release))
    return repo


def unattended_update(directory, version):
    repo = publish_origin(directory, version)
    source = directory / "fixture.list"
    source.write_text(f"deb [signed-by={directory / 'fixture.gpg'}] file:{repo} ./\n")
    (directory / "lists").mkdir()
    main_config = directory / "fixture-main.conf"
    main_config.write_text(
        f'Dir::Etc::sourcelist "{source}";\n'
        f'Dir::Etc::sourceparts "{directory / "no-source-parts"}";\n'
        f'Dir::State::Lists "{directory / "lists"}";\n'
        '#clear Unattended-Upgrade::Allowed-Origins;\n'
        '#clear Unattended-Upgrade::Origins-Pattern;\n'
        'Unattended-Upgrade::Origins-Pattern { "origin=TixologyBelFixture"; };\n'
        'Unattended-Upgrade::Remove-Unused-Dependencies "false";\n'
        'Unattended-Upgrade::Remove-New-Unused-Dependencies "false";\n'
        'Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";\n'
    )
    apt_config = directory / "apt.conf"
    apt_config.write_text(f'Dir::Etc::main "{main_config}";\n')
    env = {key: value for key, value in os.environ.items() if not key.startswith("NEEDRESTART_")}
    env.update(APT_CONFIG=str(apt_config), DEBIAN_FRONTEND="noninteractive")
    print(run("apt-get", "update", env=env), file=sys.stderr)
    result = subprocess.run(
        ["/usr/bin/unattended-upgrade", "--verbose"],
        capture_output=True, text=True, env=env, timeout=300,
    )
    sys.stderr.write(result.stdout)
    sys.stderr.write(result.stderr)
    result.check_returncode()


def update(expect):
    version = int(package_version(PACKAGE)) + 1
    if version == 2:
        verify_mappings()
    before = snapshot()
    with tempfile.TemporaryDirectory(prefix="bel-package-") as temporary:
        directory = Path(temporary)
        directory.chmod(0o755)
        unattended_update(directory, version)
    after = snapshot()
    installed_version = int(package_version(PACKAGE))
    if expect == "eventual":
        deadline = time.monotonic() + 60
        while after["supervisor"] in ("", before["supervisor"]) and time.monotonic() < deadline:
            time.sleep(1)
            after = snapshot()
    result = classify(before, after, installed_version, version)
    return {
        "before": before,
        "after": after,
        "package_version": installed_version,
        "result": result,
    }


def registered_idle(gate):
    """Verify twenty signed package updates against one registered guest listener."""
    from bel_offline_supervisor import STATE, WORK, process_birth, read

    if not gate.isascii() or not gate.isalnum():
        raise ValueError("Use an alphanumeric workload name")
    workload = WORK / gate

    def identity():
        registrations = list(WORK.glob("*/registration.json"))
        if registrations != [workload / "registration.json"]:
            return None
        registration = read(registrations[0])
        listener = read(workload / "listener.json")
        status = read(STATE / "status.json")
        workers = status.get("workers", {})
        generation = status.get("package_update_restart", {}).get("invocation")
        name = registration.get("worker")
        row = workers.get(name, {})
        if (list(workers) == [name] and row.get("phase") == "ready" and row.get("job") is None
                and listener.get("birth") and process_birth(listener["pid"]) == listener["birth"]):
            return generation, name, row["attempt"], listener["pid"], listener["birth"]
        return None

    baseline = snapshot()
    initial = identity()
    if initial is None or not baseline["supervisor"] or initial[0] != baseline["supervisor"]:
        raise ValueError("Expected one registered idle runner on the current supervisor")
    previous = baseline
    cycles = []
    for index in range(20):
        result = update("eventual")
        before = result["before"]
        if (before["supervisor"], before["boot_id"]) != (previous["supervisor"], previous["boot_id"]):
            raise ValueError(f"Package cycle {index + 1} has an unexpected change between package cycles")
        generation = result["after"]["supervisor"]
        if result["result"] != "restarted" or result["before"]["boot_id"] != result["after"]["boot_id"]:
            raise ValueError(f"Package cycle {index + 1} did not restart the supervisor on the same boot")
        deadline = time.monotonic() + 12
        while identity() != (generation, *initial[1:]):
            if time.monotonic() >= deadline:
                raise ValueError(f"Package cycle {index + 1} lost the registered idle runner")
            time.sleep(0.15)
        receipt = read(STATE / "retire-state.json")
        if (receipt.get("invocation") != result["before"]["supervisor"]
                or receipt.get("carried") != [{"worker": initial[1], "attempt": initial[2]}]
                or len(starts_since(result["before"]["time_us"])) != 1):
            raise ValueError(f"Package cycle {index + 1} has an unexpected handoff receipt or restart count")
        cycles.append(result)
        previous = result["after"]
    starts = starts_since(baseline["time_us"])
    if len(starts) != len(cycles):
        raise ValueError("Unexpected supervisor restart count across the full package run")
    return {
        "worker": initial[1], "attempt": initial[2], "listener_pid": initial[3],
        "supervisor_starts_us": starts, "cycles": cycles,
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
    idle_parser = commands.add_parser("registered-idle")
    idle_parser.add_argument("gate")
    snapshot_parser = commands.add_parser("snapshot")
    snapshot_parser.add_argument("--since-us", type=int)
    args = parser.parse_args()
    try:
        needrestart = verify_guest()
        unattended = package_version("unattended-upgrades")
        verify_fixture_unit()
        if args.operation == "prepare":
            evidence = prepare()
        elif args.operation == "update":
            evidence = update(args.expect)
        elif args.operation == "registered-idle":
            evidence = registered_idle(args.gate)
        else:
            evidence = snapshot()
            if args.since_us is not None:
                evidence["supervisor_starts_us"] = starts_since(args.since_us)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Fixture error: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"operation": args.operation, "needrestart": needrestart, "unattended_upgrades": unattended, **evidence}))
    if args.operation != "update":
        return 0
    expected = "restarted" if args.expect == "eventual" else args.expect
    return int(evidence["result"] != expected)


if __name__ == "__main__":
    raise SystemExit(main())
