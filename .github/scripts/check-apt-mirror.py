"""Exercise the CI installer with signed local APT metadata and an HTTP proxy."""

from datetime import datetime, timezone
from email.utils import format_datetime
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import urlsplit


INSTALL = Path(__file__).with_name("install-ci-deps.sh").resolve()
PRIMARY = "security.ubuntu.com"
FALLBACK = "azure.archive.ubuntu.com"
PACKAGE = "ci-mirror-fixture"
PAYLOAD = f"/ubuntu/pool/{PACKAGE}_2_all.deb"
ARCH = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
INDEX = f"main/binary-{ARCH}/Packages"


def command(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout


class AptMirror(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="apt-fixture-")
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        cls.root = root
        root.chmod(0o755)
        gnupg = root / "gnupg"
        gnupg.mkdir(mode=0o700)
        gpg = ["gpg", "--batch", "--pinentry-mode", "loopback", "--homedir", str(gnupg)]
        cls.addClassCleanup(command, "gpgconf", "--homedir", str(gnupg), "--kill", "gpg-agent")
        command(*gpg, "--passphrase", "", "--quick-generate-key", "CI APT fixture", "rsa2048", "sign", "1d")
        cls.keyring = root / "fixture.gpg"
        cls.keyring.write_bytes(command(*gpg, "--export"))
        cls.keyring.chmod(0o644)
        cls.old_index = {}
        cls.current_index = {}
        for version, mirror in ((1, cls.old_index), (2, cls.current_index)):
            build = root / f"build-{version}"
            control_dir = build / "DEBIAN"
            control_dir.mkdir(mode=0o755, parents=True)
            control_dir.chmod(0o755)
            control = (
                f"Package: {PACKAGE}\nVersion: {version}\nArchitecture: all\n"
                "Maintainer: CI Fixture <fixture@example.invalid>\n"
                "Description: CI mirror fixture\n"
            )
            (control_dir / "control").write_text(control)
            archive = root / f"{PACKAGE}_{version}_all.deb"
            command("dpkg-deb", "--build", str(build), str(archive))
            payload = archive.read_bytes()
            mirror[f"/ubuntu/pool/{archive.name}"] = payload
            packages = (
                f"{control}Filename: pool/{archive.name}\nSize: {len(payload)}\n"
                f"SHA256: {hashlib.sha256(payload).hexdigest()}\n"
            ).encode()
            indexes = {INDEX: packages, INDEX + ".gz": gzip.compress(packages)}
            release = root / "Release"
            release.write_text(
                "Origin: Ubuntu\nSuite: noble-security\nCodename: noble\nComponents: main\n"
                f"Architectures: {ARCH}\n"
                f"Date: {format_datetime(datetime.now(timezone.utc), usegmt=True)}\nSHA256:\n"
                + "".join(
                    f" {hashlib.sha256(data).hexdigest()} {len(data)} {name}\n"
                    for name, data in indexes.items()
                )
            )
            for name, data in indexes.items():
                mirror[f"/ubuntu/dists/noble-security/{name}"] = data
            mirror["/ubuntu/dists/noble-security/InRelease"] = command(
                *gpg, "--output", "-", "--clearsign", str(release)
            )

    def exercise(self, primary, fallback, expected_error=None, transient=False, skewed_updates=0):
        case = Path(tempfile.mkdtemp(dir=self.root))
        case.chmod(0o755)
        requests = []
        release_path = "/ubuntu/dists/noble-security/InRelease"

        class Proxy(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urlsplit(self.path)
                requests.append((url.hostname, url.path))
                if url.path == PAYLOAD:
                    if transient and url.hostname == PRIMARY and requests.count((PRIMARY, PAYLOAD)) == 1:
                        self.send_error(503)
                        return
                    content = {
                        PRIMARY: primary,
                        FALLBACK: fallback,
                    }.get(url.hostname)
                elif url.hostname == PRIMARY:
                    content = AptMirror.current_index.get(url.path)
                    if (content and INDEX in url.path
                            and requests.count((PRIMARY, release_path)) <= skewed_updates):
                        content = content[:-1]
                elif url.hostname == FALLBACK:
                    content = AptMirror.old_index.get(url.path)
                else:
                    content = None
                if content is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def log_message(self, *args):
                pass

        sources = case / "ubuntu.sources"
        sources.write_text(
            f"Types: deb\nURIs: http://{PRIMARY}/ubuntu/\nSuites: noble-security\n"
            f"Components: main\nSigned-By: {self.keyring}\n"
        )
        dpkg = case / "root/var/lib/dpkg"
        dpkg.mkdir(parents=True)
        status = dpkg / "status"
        status.touch()
        (case / "apt.conf.d").mkdir()
        config = case / "apt.conf"
        config.write_text(
            f'Dir::Etc::Parts "{case}/apt.conf.d";\n'
            f'Dir::State::status "{status}";\n'
            f'Dir::State::extended_states "{case}/extended_states";\n'
            f'Dir::Log "{case}";\n'
            'Acquire::Languages "none";\n'
            f'DPkg::Options {{ "--root={case}/root"; "--log={case}/dpkg.log"; }};\n'
        )
        with ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as proxy:
            server = threading.Thread(target=proxy.serve_forever)
            server.start()
            try:
                result = subprocess.run(
                    ["bash", str(INSTALL), PACKAGE],
                    env={
                        **os.environ,
                        "APT_CONFIG": str(config),
                        "LC_ALL": "C",
                        "CI_APT_SOURCES": str(sources),
                        "http_proxy": f"http://127.0.0.1:{proxy.server_port}",
                        "no_proxy": "",
                    },
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90,
                )
            finally:
                proxy.shutdown()
                server.join()
        if expected_error is None:
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("Version: 2", status.read_text().splitlines())
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(expected_error, result.stdout)
            self.assertEqual(status.read_text(), "")
        expected = [(PRIMARY, PAYLOAD)]
        if transient:
            expected.append((PRIMARY, PAYLOAD))
        if primary is None:
            expected.append((FALLBACK, PAYLOAD))
        requests_to_pool_or_fallback = [
            (host, path) for host, path in requests
            if host == FALLBACK or path.startswith("/ubuntu/pool/")
        ]
        if skewed_updates:
            self.assertIn("unexpected size", result.stdout)
            self.assertEqual(requests.count((PRIMARY, release_path)), min(skewed_updates + 1, 3))
            if expected_error:
                expected = []
        self.assertEqual(requests_to_pool_or_fallback, expected, result.stdout)
        self.assertIn((PRIMARY, "/ubuntu/dists/noble-security/InRelease"), requests)

    def test_missing_payload_recovers_exact_selected_version(self):
        self.exercise(None, self.current_index[PAYLOAD])

    def test_corrupt_fallback_fails_closed(self):
        payload = self.current_index[PAYLOAD]
        corrupt = payload[:-1] + bytes([payload[-1] ^ 1])
        self.exercise(None, corrupt, "Hash Sum mismatch")

    def test_fallback_with_older_signed_index_and_missing_payload_fails_closed(self):
        self.exercise(None, None, "404")

    def test_success_does_not_contact_fallback(self):
        self.exercise(self.current_index[PAYLOAD], None)

    def test_one_index_size_mismatch_recovers_on_a_fresh_update(self):
        self.exercise(self.current_index[PAYLOAD], None, skewed_updates=1)

    def test_persistent_index_size_mismatch_stops_before_package_download(self):
        self.exercise(self.current_index[PAYLOAD], None, expected_error="unexpected size", skewed_updates=3)

    def test_transient_error_retries_primary(self):
        self.exercise(self.current_index[PAYLOAD], None, transient=True)


class RunnerPermissions(unittest.TestCase):
    def test_signed_fixture_with_permissive_runner_umask(self):
        result = subprocess.run(
            [sys.executable, __file__, "AptMirror.test_success_does_not_contact_fallback"],
            umask=0, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
