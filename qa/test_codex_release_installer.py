"""Run standard setup with mocked GitHub and disposable Codex homes."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
SHA = "2" * 40
LEGACY_PLUGINS = (
    ("0.15.0", "3d5eacc6ab71eb102ec13bbaef35fa31fd1db5e9"),
    ("0.25.0", "14d395a2a02cf292c60337071bf94c9d01997f98"),
)
FAKE_GH = r'''#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import sys

args = sys.argv[1:]
case = os.environ.get("RELEASE_CASE")
tag = os.environ.get("FIXTURE_RELEASE_TAG", "v1.2.3")
commit = os.environ.get("FIXTURE_RELEASE_COMMIT", "2" * 40)
with Path(os.environ["CALLS"]).open("a") as out:
    print(" ".join(args), file=out)
if args[0] == "api":
    print(tag if args[3].endswith("/latest") else "commit\t" + commit)
elif args[:2] == ["release", "download"]:
    asset = args[args.index("--pattern") + 1]
    destination = Path(args[args.index("--output") + 1])
    if asset.endswith(".zip"):
        if case == "unavailable":
            sys.exit(1)
        shutil.copyfile(os.environ["BUNDLE"], destination)
        if case == "partial":
            with destination.open("r+b") as out:
                out.truncate(15)
    else:
        destination.write_text(f'#!/bin/sh\n[ "$1" != --version ] || echo "tix {tag[1:]}"\n')
elif args[:2] == ["attestation", "verify"]:
    assert args[args.index("--source-digest") + 1] == commit
    assert args[args.index("--source-ref") + 1] == "refs/heads/main"
    assert "release.yml@refs/heads/main" in args[args.index("--cert-identity") + 1]
    bundle = args[2].endswith(".zip")
    if bundle and case == "pin-race":
        with (Path(os.environ["CODEX_HOME"]) / "config.toml").open("a") as config:
            config.write('\n[marketplaces.tixology]\nref = "operator-pin"\n')
    print("false" if bundle and case in ("partial", "attestation") else "true")
else:
    sys.exit(1)
'''


class InstallerStage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.codex = self.root / "codex-home"
        self.codex.mkdir()
        self.config = self.codex / "config.toml"
        self.state = self.codex / "tixology-releases"
        self.calls = self.root / "gh.log"
        self.codex_calls = self.root / "codex.log"
        self.env = {"HOME": str(self.root), "CODEX_HOME": str(self.codex),
                    "TIX_INSTALL_DIR": str(self.root / "bin"), "CALLS": str(self.calls),
                    "CODEX_CALLS": str(self.codex_calls), "BUNDLE": str(self.root / "bundle.zip"),
                    "RELEASE_CASE": "", "PATH": str(self.root) + os.pathsep + os.environ["PATH"]}
        for name, script in (("gh", FAKE_GH),
                             ("codex", '#!/bin/sh\nprintf "%s\\n" "$*" >> "$CODEX_CALLS"\n'
                                       'test "$1" = --version && echo "codex-cli ${FIXTURE_CODEX_VERSION:-0.177.4}"\n')):
            path = self.root / name
            path.write_text(script)
            path.chmod(0o755)
        with ZipFile(self.env["BUNDLE"], "w") as archive:
            import hashlib

            files = {"plugin.json": b'{"name":"agent-turn","version":"0.27.0"}',
                     "hooks/hooks.json": b'{"hooks":{}}'}
            manifest = {"format": 1, "tag": "v1.2.3", "commit": SHA, "plugin_version": "0.27.0",
                        "codex_versions": ["0.177.4"], "files": {
                            path: {"mode": 0o644, "sha256": hashlib.sha256(data).hexdigest()}
                            for path, data in files.items()}}
            archive.writestr("manifest.json", json.dumps(manifest))
            archive.write(ROOT / ".github/scripts/stage_codex_release.py", "stage.py")
            for path, data in files.items():
                archive.writestr("plugin/" + path, data)

    def install(self, *args, mode=""):
        result = subprocess.run(
            ["bash", os.environ.get("TEST_SETUP_PATH", str(ROOT / "setup.sh")), *args],
            env={**self.env, "RELEASE_CASE": mode}, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.root / "bin/tix").is_file())
        return result.stdout + result.stderr

    def enable(self):
        self.config.write_text('[plugins."agent-turn@tixology"]\nenabled = true\n')

    def test_expected_release_changed_before_setup_cannot_install(self):
        for tag, commit in (("v1.2.4", SHA), ("v1.2.3", "3" * 40)):
            with self.subTest(tag=tag, commit=commit):
                result = subprocess.run(
                    ["bash", ROOT / "setup.sh"], capture_output=True, text=True, timeout=20,
                    env={**self.env, "TIX_EXPECTED_RELEASE_TAG": tag,
                         "TIX_EXPECTED_RELEASE_COMMIT": commit},
                )
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("does not match the requested stable publication", result.stderr)
                self.assertFalse((self.root / "bin/tix").exists())
                self.assertNotIn("release download", self.calls.read_text())

    def test_existing_enrollment_stages_without_native_startup(self):
        self.enable()
        original = self.config.read_bytes()
        cache = self.codex / "plugins/cache/tixology/agent-turn/0.10.0"
        cache.mkdir(parents=True)
        (cache / "keep").write_bytes(b"previous cache")
        result = self.install()
        pending = json.loads((self.state / "pending.json").read_bytes())
        self.assertEqual(pending["commit"], SHA)
        self.assertIn("Pending review", result)
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual((cache / "keep").read_bytes(), b"previous cache")
        self.assertEqual(self.codex_calls.read_text().splitlines(), ["--version"])

    def test_pinned_predecessor_bytes_are_held_through_standard_upgrade(self):
        self.enable()
        observed = {}
        for version, revision in LEGACY_PLUGINS:
            package = self.codex / "plugins/cache/tixology/agent-turn" / version
            package.mkdir(parents=True)
            for relative in ("plugin.json", "hooks/hooks.json"):
                source = package / relative
                source.parent.mkdir(exist_ok=True)
                data = subprocess.check_output(
                    ["git", "-c", f"safe.directory={ROOT}", "show",
                     f"{revision}:integrations/agent-turn/{relative}"], cwd=ROOT,
                )
                source.write_bytes(data)
                observed[source] = data
            self.assertEqual(json.loads((package / "plugin.json").read_bytes())["version"], version)

        # The synthetic old executable stands in for the separately attested
        # 1.38.0 CLI exercised by the cross-host upgrade matrix.
        baseline = self.root / "bin/tix"
        baseline.parent.mkdir()
        baseline.write_text("#!/bin/sh\necho 'tix 1.38.0'\n")
        baseline.chmod(0o755)
        later = self.root / "successor.zip"
        with ZipFile(self.env["BUNDLE"]) as source, ZipFile(later, "x") as successor:
            for name in source.namelist():
                data = source.read(name)
                if name == "manifest.json":
                    data = json.dumps({**json.loads(data), "tag": "v1.39.0"}).encode()
                successor.writestr(name, data)
        self.env.update(BUNDLE=str(later), FIXTURE_RELEASE_TAG="v1.39.0")
        self.assertIn("Pending review", self.install())
        self.assertEqual(subprocess.check_output([baseline, "--version"], text=True).strip(), "tix 1.39.0")
        self.assertEqual({source: source.read_bytes() for source in observed}, observed)
        self.assertEqual(self.codex_calls.read_text().splitlines(), ["--version"])

    def test_unsupported_codex_preserves_prior_pending_and_cli(self):
        self.enable()
        self.install()
        initial = (self.state / "pending.json").read_bytes()
        self.env["FIXTURE_CODEX_VERSION"] = "0.176.0"
        self.assertIn("incompatible", self.install())
        self.assertEqual((self.state / "pending.json").read_bytes(), initial)
        self.assertEqual(self.codex_calls.read_text().splitlines(), ["--version", "--version"])

    def test_cli_only_does_not_enroll_unless_requested(self):
        self.install()
        self.assertFalse(self.state.exists())
        self.assertNotIn(".zip", self.calls.read_text())
        result = self.install("--enroll-codex-updates")
        self.assertIn("Pending review", result)
        self.assertTrue((self.state / "pending.json").is_file())

    def simulate_python_without_tomllib(self):
        wrapper = self.root / "python3"
        wrapper.write_text("#!" + sys.executable + "\n" + """
import builtins
import os
import sys

if sys.argv[1:3] != ["-I", "-"]:
    os.execv(sys.executable, [sys.executable, *sys.argv[1:]])

real_import = builtins.__import__
def legacy_import(name, *args, **kwargs):
    if name == "tomllib":
        raise ModuleNotFoundError("simulated Python 3.10")
    return real_import(name, *args, **kwargs)

builtins.__import__ = legacy_import
sys.argv = ["-", *sys.argv[3:]]
exec(compile(sys.stdin.read(), "<stdin>", "exec"), {"__name__": "__main__"})
""")
        wrapper.chmod(0o755)

    def test_old_python_preserves_cli_only_readiness(self):
        self.simulate_python_without_tomllib()
        self.config.write_text('model = "fixture"\n')
        result = self.install()
        self.assertNotIn("Hold v1.2.3 plugin", result)
        self.assertFalse(self.state.exists())
        self.assertIn("app-server", self.codex_calls.read_text())

    def test_old_python_holds_enrolled_home_without_discovery(self):
        self.simulate_python_without_tomllib()
        self.enable()
        result = self.install()
        self.assertIn("Python 3.11+", result)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.codex_calls.exists())

    def test_old_python_holds_ambiguous_or_explicit_enrollment(self):
        self.simulate_python_without_tomllib()
        self.config.write_text(r'[plugins."agent-turn@\u0074ixology"]' + "\nenabled = true\n")
        self.assertIn("Python 3.11+", self.install())
        self.config.write_text('model = "fixture"\n')
        self.assertIn("Python 3.11+", self.install("--enroll-codex-updates"))
        cache = self.codex / "plugins/cache/tixology/agent-turn"
        cache.mkdir(parents=True)
        self.assertIn("Python 3.11+", self.install())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.codex_calls.exists())

    def test_download_failure_or_rejected_provenance_keeps_pending(self):
        self.enable()
        self.install()
        pending = (self.state / "pending.json").read_bytes()
        for mode in ("unavailable", "partial", "attestation"):
            with self.subTest(mode=mode):
                self.assertIn("Hold v1.2.3 plugin", self.install(mode=mode))
                self.assertEqual((self.state / "pending.json").read_bytes(), pending)

    def test_operator_pin_and_change_during_download_hold(self):
        self.enable()
        self.assertIn("marketplace changed", self.install(mode="pin-race"))
        self.assertFalse(self.state.exists())
        self.assertIn("operator marketplace pin", self.install())
        self.assertIn('ref = "operator-pin"', self.config.read_text())
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main()
