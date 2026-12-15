"""Run standard setup with mocked GitHub and disposable Codex homes."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
SHA = "2" * 40
FAKE_GH = r'''#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import sys

args = sys.argv[1:]
case = os.environ.get("RELEASE_CASE")
with Path(os.environ["CALLS"]).open("a") as out:
    print(" ".join(args), file=out)
if args[0] == "api":
    print("v1.2.3" if args[3].endswith("/latest") else "commit\t" + "2" * 40)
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
        destination.write_text("#!/bin/sh\nexit 0\n")
elif args[:2] == ["attestation", "verify"]:
    assert args[args.index("--source-digest") + 1] == "2" * 40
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
                                       'test "$1" = --version && echo "codex-cli 0.177.4"\n')):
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

    def test_cli_only_does_not_enroll_unless_requested(self):
        self.install()
        self.assertFalse(self.state.exists())
        self.assertNotIn(".zip", self.calls.read_text())
        result = self.install("--enroll-codex-updates")
        self.assertIn("Pending review", result)
        self.assertTrue((self.state / "pending.json").is_file())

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
