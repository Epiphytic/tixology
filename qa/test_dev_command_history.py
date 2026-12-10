"""Black-box qualification with Codex and disposable SQLite."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASE = "d264cea1486d651b657f8c26c585348ca2a0b2e2"
ACCEPTED = "74060cb7b45dff6754fb12bf9986cb8b0cf6c793"
START_GUARD = "    if starting_session && init::has_env_credentials() {"
FIXTURE_GUARD = """    let qualification_session = cfg!(debug_assertions)
        && options.project.as_deref() == Some("dashboard-command-fixture")
        && options.origin.as_deref().and_then(|origin| url::Url::parse(origin).ok())
            .is_some_and(|url| url.scheme() == "http" && url.host_str() == Some("127.0.0.1")
                && url.port().is_some())
        && env::var("TIXOLOGY_SECRET_KEY").ok()
            .is_some_and(|key| (1..=3).any(|number| key == format!("{number:064x}")))
        && env::var_os("TIXOLOGY_ACCESS_TOKEN").is_none()
        && env::var_os("TIXOLOGY_DPOP_SECRET_KEY").is_none();
    if starting_session && init::has_env_credentials() && !qualification_session {"""


def extract(revision, destination, *paths):
    with subprocess.Popen(["git", "--no-replace-objects", "archive", revision, *paths],
                          cwd=ROOT, stdout=subprocess.PIPE) as git:
        with tarfile.open(fileobj=git.stdout, mode="r|") as archive:
            archive.extractall(destination, filter="data")
        if git.wait() != 0:
            raise RuntimeError(f"could not extract Git revision {revision}")


@contextmanager
def build_local():
    # Same production broker and request code as the installed CLI. Only the
    # entry-point check for these public fixture scalars changes in this build.
    with tempfile.TemporaryDirectory(prefix="command-history-build-") as temporary:
        root = Path(temporary)
        source = root / "source"
        extract(BASE, source)
        extract(ACCEPTED, root, "integrations/agent-turn")
        main = source / "crates/cli/src/main.rs"
        original = main.read_text()
        assert original.count(START_GUARD) == 1
        main.write_text(original.replace(START_GUARD, FIXTURE_GUARD))
        target = root / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_PROFILE_DEV_DEBUG="0")
        for crate, name in (("native", "tixology-native"), ("cli", "tixology")):
            subprocess.run([
                "cargo", "build", "--offline", "--locked", "--manifest-path",
                source / f"crates/{crate}/Cargo.toml", "--bin", name,
            ], env=env, check=True, timeout=180)
        for path in ("crates/cli/src/dashboard/native_tests.rs", "qa/dashboard_browser.mjs"):
            shutil.copyfile(ROOT / path, source / path)
        output = subprocess.check_output([
            "cargo", "test", "--offline", "--locked", "--manifest-path", source / "crates/cli/Cargo.toml",
            "--bin", "tixology", "--no-run", "--message-format=json-render-diagnostics",
        ], env=env, text=True, timeout=180)
        [browser] = [
            entry["executable"] for line in output.splitlines() if (entry := json.loads(line)).get("executable")
            and entry["profile"]["test"]
        ]
        yield root / "integrations/agent-turn", target / "debug/tixology", target / "debug/tixology-native", browser


class CommandHistoryQualification(unittest.TestCase):
    def test_normal_launcher_and_signed_loopback(self):
        if options.build_local:
            with build_local() as binaries:
                self.qualify(*binaries)
        else:
            self.qualify(options.plugin, options.cli, options.native, options.browser_test)

    def qualify(self, plugin, cli, native, browser):
        args = [sys.executable, "-B", Path(__file__).with_name("dev_command_history.py"),
                plugin, "matrix", "--loopback", "--cli", cli, "--native", native]
        if browser:
            args += ["--browser-test", browser]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                output, errors = process.communicate(timeout=240)
            except BaseException:
                process.terminate()
                process.communicate(timeout=15)
                raise
        self.assertEqual(process.returncode, 0, errors)
        report = json.loads(output)
        if browser:
            self.assertEqual(report.get("browser", {}).get("rendered_commands"), 9)
            self.assertEqual(report["browser"]["sibling_http_status"], 404)
        modes = report["modes"]
        self.assertEqual([row["mode"] for row in modes], ["enabled", "disabled", "kill", "reconnect", "second"])
        self.assertEqual([row["new_records"] for row in modes], [4, 0, 1, 4, 1])
        self.assertEqual([row["provider_requests"] for row in modes], [5, 5, 2, 5, 2])
        self.assertEqual([row["codex_exit"] for row in modes], [0, 0, 137, 0, 0])
        self.assertTrue(all(row["pty"] for row in modes))
        self.assertGreater(modes[3]["lost_responses"], 0)
        self.assertGreater(modes[3]["pending_at_exit"], 0)
        self.assertTrue(modes[3]["recovered_original_receipt"])
        self.assertEqual(report["ticket_isolation"], {
            "first_records_preserved": 9, "second_records": 1, "sibling_reads_denied": 6,
        })
        print(json.dumps(report), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plugin", "cli", "native"):
        parser.add_argument(name, type=Path, nargs="?")
    parser.add_argument("--build-local", action="store_true", help="build the pinned disposable fixture")
    parser.add_argument("--browser-test", type=Path)
    options, unittest_args = parser.parse_known_args()
    paths = (options.plugin, options.cli, options.native)
    if not (options.build_local and not any(paths) or all(paths) and not options.build_local):
        parser.error("provide --build-local or the verified plugin, fixture CLI and native binary")
    unittest.main(argv=[sys.argv[0], *unittest_args])
