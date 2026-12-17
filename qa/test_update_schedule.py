"""Use disposable user services and the installer GitHub fixture."""

import plistlib
import subprocess
import unittest

import test_codex_release_installer as fixture


class Schedule(unittest.TestCase):
    setUp = fixture.InstallerStage.setUp
    install = fixture.InstallerStage.install
    enable = fixture.InstallerStage.enable

    def test_poll_installs_once_and_skips_older(self):
        self.enable()
        self.install("--update-if-newer")
        self.assertTrue((self.state / "pending.json").exists())
        for tag in ("v1.2.3", "v1.1.10"):
            self.env["FIXTURE_RELEASE_TAG"] = tag
            self.calls.write_text("")
            self.install("--update-if-newer")
            self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_retry_plugin_after_failed_attestation(self):
        self.enable()
        self.install("--update-if-newer", mode="attestation")
        self.assertFalse((self.state / "pending.json").exists())
        self.install("--update-if-newer")
        self.assertTrue((self.state / "pending.json").exists())

    def schedule(self, *args, success=True):
        standalone = self.root / "setup.sh"
        standalone.write_bytes((fixture.ROOT / "setup.sh").read_bytes())
        result = subprocess.run(["bash", standalone, *args], env=self.env,
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result

    def test_linux_timer(self):
        self.service_lifecycle("Linux")

    def test_macos_agent(self):
        self.service_lifecycle("Darwin")

    def service_lifecycle(self, platform):
        uname = self.root / "uname"
        uname.write_text(f"#!/bin/sh\necho {platform}\n")
        uname.chmod(0o700)
        for tool in ["launchctl", "systemctl"]:
            path = self.root / tool
            path.write_text('#!/bin/sh\necho "$@" >> "$HOME/services"\n')
            path.chmod(0o700)
        for interval in ("0", "-5", "one", "1.5"):
            self.schedule("--enable-auto-updates", interval, success=False)
        self.assertFalse((self.root / "services").exists())
        self.schedule("--enable-auto-updates")
        if platform == "Darwin":
            service = self.root / "Library/LaunchAgents/org.epiphytic.tix-update.plist"
            self.assertEqual(plistlib.loads(service.read_bytes())["StartInterval"], 3600)
        else:
            service = self.root / ".config/systemd/user/tix-update.timer"
            self.assertIn("OnUnitActiveSec=3600s", service.read_text())
        self.schedule("--enable-auto-updates", "15")
        self.assertIn("900", service.read_text())
        self.assertFalse(self.calls.exists())
        self.schedule("--disable-auto-updates")
        self.assertFalse(service.exists())

    def local_checkout(self):
        repo = self.root / "local ' source"
        repo.mkdir()
        self.source = repo
        def git(*args):
            return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()
        git("init", "-q")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Fixture")
        git("config", "commit.gpgsign", "false")
        for name in (".github/scripts/bundle_codex_release.py", ".github/scripts/stage_codex_release.py",
                     "integrations/agent-turn/plugin.json", "integrations/agent-turn/hooks/hooks.json"):
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            (repo / name).write_bytes((fixture.ROOT / name).read_bytes())
        cli = repo / "crates/cli"
        cli.mkdir(parents=True)
        (cli / "Cargo.toml").write_text("fixture")
        cargo = self.root / "cargo"
        cargo.write_text("""#!/bin/sh
set -eu
test "$*" = 'build --locked --release --manifest-path crates/cli/Cargo.toml --bin tix'
test "$(cat crates/cli/Cargo.toml)" = fixture
mkdir -p "$CARGO_TARGET_DIR/release"
echo build >> "$HOME/builds"
printf '#!/bin/sh\\necho "tix %s"\\n' "$TIX_RELEASE_VERSION" > "$CARGO_TARGET_DIR/release/tix"
chmod +x "$CARGO_TARGET_DIR/release/tix"
""")
        cargo.chmod(0o700)
        git("add", ".")
        git("commit", "-qm", "first")
        return git

    def test_local_once_and_scheduled(self):
        import json
        git = self.local_checkout()
        self.enable()
        first = git("rev-parse", "HEAD")
        manifest = self.source / "crates/cli/Cargo.toml"
        manifest.write_text("dirty")
        args = ["--local-repo", str(self.source)]
        self.install("--update-if-newer", *args)
        binary = self.root / "bin/tix"
        self.assertIn(first, subprocess.check_output([binary, "--version"], text=True))
        self.assertEqual(json.loads((self.state / "local.json").read_text())["tag"], "local-" + first)
        for tool in ["launchctl", "systemctl"]:
            path = self.root / tool
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o700)
        self.schedule("--enable-auto-updates", "15", *args)
        runner = self.root / ".local/share/tixology/updates/check"
        def check():
            subprocess.run([runner], env=self.env, cwd="/", check=True, timeout=15, capture_output=True)
        check()
        self.assertEqual((self.root / "builds").read_text(), "build\n")
        git("commit", "--allow-empty", "-qm", "next")
        check()
        second = git("rev-parse", "HEAD")
        self.assertIn(second, subprocess.check_output([binary, "--version"], text=True))
        git("commit", "-qam", "broken")
        with self.assertRaises(subprocess.CalledProcessError):
            check()
        self.assertIn(second, subprocess.check_output([binary, "--version"], text=True))
        self.assertEqual(json.loads((self.state / "local.json").read_text())["tag"], "local-" + second)
        self.assertFalse(self.calls.exists())
        # Published stagers that predate local installs leave the local selector alone.
        from zipfile import ZipFile
        with ZipFile(self.env["BUNDLE"]) as archive:
            bundle = {name: archive.read(name) for name in archive.namelist()}
        bundle["stage.py"] = bundle["stage.py"].replace(b'if (state / "local.json").exists():', b'if False:')
        with ZipFile(self.env["BUNDLE"], "w") as archive:
            for name, data in bundle.items():
                archive.writestr(name, data)
        self.install("--update-if-newer", mode="attestation")
        self.assertTrue((self.state / "local.json").exists())
        self.install("--update-if-newer")
        self.assertFalse((self.state / "local.json").exists())
        self.assertEqual(json.loads((self.state / "pending.json").read_text())["tag"], "v1.2.3")


class LocalSigning(unittest.TestCase):
    setUp = fixture.InstallerStage.setUp
    fingerprint = "AB" * 20

    def configure(self):
        for name, script in {
            "uname": 'if [ "$1" = -s ]; then echo Darwin; else echo arm64; fi',
            "launchctl": 'exit 0',
            "codesign": """
echo "$@" >> "$HOME/sign.log"
case "$1" in
    --verify) test -f "$HOME/signed" && test "$FAIL" != verify ;;
    --force) test "$FAIL" != sign && touch "$HOME/signed" ;;
    *) exit 2 ;;
esac""",
        }.items():
            tool = self.root / name
            tool.write_text("#!/bin/sh\n" + script + "\n")
            tool.chmod(0o700)
        # Change only the disposable installer. Never access the real signing keychain.
        self.script = self.root / "setup.sh"
        self.script.write_text((fixture.ROOT / "setup.sh").read_text().replace(
            "/usr/bin/codesign", str(self.root / "codesign")))
        self.env["TIX_LOCAL_DEVELOPER_ID_SHA1"] = self.fingerprint
        self.log = self.root / "sign.log"

    def invoke(self, *args):
        return subprocess.run(["bash", self.script, *args], env=self.env,
                              capture_output=True, text=True, timeout=10)

    def test_schedule_persists_only_public_identity(self):
        self.configure()
        self.env["TIX_LOCAL_DEVELOPER_ID_SHA1"] = "invalid"
        self.assertNotEqual(self.invoke("--enable-auto-updates").returncode, 0)
        self.env["TIX_LOCAL_DEVELOPER_ID_SHA1"] = self.fingerprint
        self.assertEqual(self.invoke("--enable-auto-updates", "15").returncode, 0)
        runner = (self.root / ".local/share/tixology/updates/check").read_text()
        self.assertIn("export TIX_LOCAL_DEVELOPER_ID_SHA1=" + self.fingerprint, runner)

    def test_sign_and_verify_after_attestation(self):
        self.configure()
        result = self.invoke("--update-if-newer")
        self.assertEqual(result.returncode, 0, result.stderr)
        before, sign, after = self.log.read_text().splitlines()
        self.assertEqual(before, after)
        self.assertIn("--sign " + self.fingerprint, sign)
        self.assertIn("org.epiphytic.tix", sign)
        self.assertIn(self.fingerprint, after)
        self.assertIn("1.2.840.113635.100.6.1.13", after)
        self.log.unlink()
        self.assertEqual(self.invoke().returncode, 0)
        self.assertEqual(len(self.log.read_text().splitlines()), 1)

    def test_failure_keeps_original_install(self):
        self.configure()
        binary = self.root / "bin/tix"
        binary.parent.mkdir()
        binary.write_text("original")
        for failure in ("sign", "verify"):
            self.env["FAIL"] = failure
            self.assertNotEqual(self.invoke().returncode, 0)
            self.assertEqual(binary.read_text(), "original")
            self.assertFalse(binary.with_name("tixology").exists())

    def test_no_signing_before_verification(self):
        self.configure()
        gh = self.root / "gh"
        gh.write_text(gh.read_text().replace('if bundle and case in', 'if not bundle or case in'))
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertFalse(self.log.exists())

    def test_excludes_linux_and_local_builds(self):
        self.configure()
        local = self.invoke("--enable-auto-updates", "--local-repo", str(fixture.ROOT))
        self.assertIn("macOS GitHub release", local.stderr)
        (self.root / "uname").write_text("#!/bin/sh\necho Linux\n")
        self.assertNotEqual(self.invoke("--enable-auto-updates").returncode, 0)
        self.assertFalse(self.calls.exists())
        self.assertFalse(self.log.exists())

    def test_repair_same_version_from_download_but_never_downgrade(self):
        self.configure()
        self.assertEqual(self.invoke().returncode, 0)
        (self.root / "signed").unlink()
        self.log.unlink()
        self.calls.write_text("")
        self.env["FIXTURE_RELEASE_TAG"] = "v1.1.1"
        self.assertEqual(self.invoke("--update-if-newer").returncode, 0)
        self.assertFalse(self.log.exists())
        self.assertNotIn("release download", self.calls.read_text())
        self.env["FIXTURE_RELEASE_TAG"] = "v1.2.3"
        self.calls.write_text("")
        self.assertEqual(self.invoke("--update-if-newer").returncode, 0)
        self.assertIn("attestation verify", self.calls.read_text())
        self.assertIn("--force", self.log.read_text())
        self.calls.write_text("")
        self.assertEqual(self.invoke("--update-if-newer").returncode, 0)
        self.assertNotIn("release download", self.calls.read_text())
