"""Offline resource tests. No host processes or real process table required."""
from contextlib import contextmanager, nullcontext
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import enumerate as threads
import unittest
from unittest.mock import patch

import host_resources as hr

ROOT = 9000
START = "Sat Dec 12 10:20:30 2026"


def row(pid, parent, name="workerd", cpu="0:01.12", rss=24, start=START):
    return f"{pid} {parent} {rss} {cpu} {start} /with spaces/{name}\n"


OLD = row(10, ROOT, "node") + row(11, ROOT) + row(12, 1)
NEW = OLD + row(13, 10) + row(20, ROOT, "node")
READY = NEW + row(21, 20) + row(22, 20)


class Resources(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(hr.os, "getpid", return_value=ROOT))

    def test_default_does_not_sample(self):
        import rdf_publication_profile as profile
        with patch.object(hr, "snapshot") as snapshot, patch.object(
                profile, "signed_post", side_effect=RuntimeError("bootstrap")):
            with self.assertRaisesRegex(RuntimeError, "bootstrap"):
                profile.measure(lambda *args, **kwargs: nullcontext(), None, None, 1000, 1)
            snapshot.assert_not_called()

    def test_midpoint_peak_and_missing_first_sample(self):
        from threading import Event
        seen = Event()
        readings = iter([OLD, READY, READY.replace("21 20 24", "21 20 90")])

        def snapshot():
            table = next(readings, READY)
            if "21 20 90" in table:
                seen.set()
            return hr.parse(table)

        result = {}
        with patch.object(hr, "snapshot", snapshot):
            with hr.observed(nullcontext(), "workerd", result, "read"):
                self.assertTrue(seen.wait(2))
        self.assertEqual(result["read"]["peak_rss_kib"], 114)
        self.assertGreaterEqual(result["read"]["samples"], 3)
        with patch.object(hr, "snapshot", side_effect=map(hr.parse, [OLD, NEW])):
            with self.assertRaises(ValueError):
                with hr.observed(nullcontext(), "workerd", {}, "read"):
                    self.fail("missing server")

    def test_units_and_bad_input(self):
        self.assertEqual(hr.cpu_ms("90:02.03"), 5402030)
        self.assertEqual(hr.cpu_ms("1-01:02:03"), 90123000)
        for text in ["junk", row(1, 0, start=""), row(1, 0, cpu="bogus")]:
            with self.assertRaises(ValueError):
                hr.parse(text)

    def test_scope_and_boundary_samples(self):
        active = False

        @contextmanager
        def fixture():
            nonlocal active
            active = True
            try:
                yield "origin"
            finally:
                active = False

        end = NEW + row(21, 20, cpu="0:01.18", rss=34) + row(22, 20, cpu="0:01.21")
        readings = iter([OLD, READY, end])

        def snapshot():
            value = next(readings)
            self.assertEqual(active, value != OLD)
            return hr.parse(value)

        result = {}
        with patch.object(hr, "snapshot", snapshot), patch.object(hr, "INTERVAL", 60):
            with hr.observed(fixture(), "workerd", result, "publish") as origin:
                self.assertEqual(origin, "origin")
        self.assertEqual(result["publish"], dict(observed_process_cpu_ms=150, peak_rss_kib=58,
                                                 samples=2, cpu_resolution_ms=hr.RESOLUTION))

    def test_replaced_missing_and_regressing_processes(self):
        for end in [NEW, NEW + row(21, 20), READY.replace("21 20", "21 10"),
                    READY.replace(row(21, 20), row(21, 20, start="Sat Dec 12 10:20:31 2026")),
                    READY.replace("0:01.12", "0:01.11"), READY + row(23, ROOT)]:
            with self.subTest(end=end), self.assertRaises(ValueError):
                with patch.object(hr, "snapshot", side_effect=map(hr.parse, [OLD, READY, end])):
                    with hr.observed(nullcontext(), "workerd", {}, "read"):
                        pass

    def test_thread_cleanup_and_poll_failure(self):
        before = threads()

        for body_error in (True, False):
            with patch.object(hr, "snapshot", side_effect=[hr.parse(OLD), hr.parse(READY), ValueError("poll failed")]):
                with self.assertRaisesRegex(ValueError, "body" if body_error else "poll failed"):
                    with hr.observed(nullcontext(), "workerd", {}, "read"):
                        if body_error:
                            raise ValueError("body")
                        for thread in set(threads()) - set(before):
                            thread.join(2)
            self.assertEqual(before, threads())

    def test_only_publication_can_sample(self):
        run = subprocess.run([sys.executable, "-B", Path(__file__).with_name("profile.py"),
                              "--host-resources", "--rdf-edges"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("--host-resources requires --rdf-publication", run.stderr)

    def test_worker_baseline(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "qualified.toml"
            config.write_text('main = "qualified/worker/shim.mjs"')
            for bundle in (root, root / "qualified"):
                (bundle / "worker").mkdir(parents=True)
                for module in ("index.js", "index_bg.wasm", "worker/shim.mjs"):
                    (bundle / module).write_bytes(b"x" if bundle == root else b"xy")
            self.assertEqual(hr.bundle_sizes(config, root), dict(worker_gzip_bytes=66,
                             baseline_worker_gzip_bytes=63, worker_gzip_delta_bytes=3))


if __name__ == "__main__":
    unittest.main()
