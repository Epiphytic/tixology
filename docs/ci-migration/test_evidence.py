"""Verify sanitized MCI-03 live release, telemetry, billing, and pin evidence."""
import csv
from datetime import datetime
from decimal import Decimal
import json
from pathlib import Path
import re
import unittest

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence"


def read_csv(name):
    with (EVIDENCE / (name + ".csv")).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def epoch(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").timestamp()


class Evidence(unittest.TestCase):
    def test_live_job_row_sanitizes_and_validates(self):
        import evidence

        job = {
            "id": 42,
            "name": "checks / quality (unit-tests, secret-label, Linux, ARM64)",
            "conclusion": "success",
            "created_at": "2026-12-24T13:17:48Z",
            "started_at": "2026-12-24T13:17:51Z",
            "completed_at": "2026-12-24T13:18:16Z",
            "platform": "Linux/ARM64",
            "assigned_runner_present": True,
            "runner_name": "secret-runner-name",
            "steps": [{"number": 1}],
            "observed_queued": [
                "2026-12-24T13:17:50.123456+00:00",
                "2026-12-24T13:18:20.654321+00:00",
            ],
            "admit_minus_start_s": 3.172,
        }
        row = evidence.live_job_row(51592902277, 1, job)
        self.assertNotIn("secret", str(row))
        self.assertEqual(row["pool"], "linux-arm64")
        self.assertEqual(row["stage"], "checks")
        self.assertEqual(row["row"], "unit-tests")
        self.assertEqual(row["assigned"], 1)
        self.assertEqual(row["steps"], 1)
        self.assertEqual(row["queued_polls"], 2)
        self.assertEqual(row["first_queued_utc"], "2026-12-24T13:17:50Z")
        self.assertEqual(row["last_queued_utc"], "2026-12-24T13:18:20Z")
        self.assertEqual(row["admit_minus_start_s"], "3.172")

        select_row = evidence.live_job_row(
            51592902277,
            1,
            dict(job, name="select", platform="Linux/X64", observed_queued=[], admit_minus_start_s=None),
        )
        self.assertEqual(select_row["stage"], "select")
        self.assertEqual(select_row["row"], "other")
        self.assertEqual(select_row["queued_polls"], 0)
        self.assertEqual(select_row["first_queued_utc"], "")
        self.assertEqual(select_row["last_queued_utc"], "")
        self.assertEqual(select_row["admit_minus_start_s"], "")

        codex_row = evidence.live_job_row(
            51592902277,
            1,
            dict(job, name="checks / release-checks / codex-native (0.178.0)", platform="macOS/ARM64"),
        )
        self.assertEqual(codex_row["row"], "0.178.0")
        self.assertEqual(codex_row["pool"], "macos-arm64")

        for bad in (
            dict(conclusion="secret"),
            dict(platform="Solaris/SPARC"),
            dict(id=-1),
            dict(created_at="not-a-time"),
            dict(assigned_runner_present=True, steps=[]),
            dict(assigned_runner_present=False, steps=[{"number": 1}]),
            dict(observed_queued=["bad-timestamp"]),
        ):
            with self.assertRaises(ValueError):
                evidence.live_job_row(51592902277, 1, dict(job, **bad))

    def test_billing_row_sanitizes_and_validates(self):
        import evidence

        item = {
            "date": "2026-12-24T00:00:00Z",
            "sku": "Actions storage",
            "unitType": "GigabyteHours",
            "quantity": 103.055079945,
            "grossAmount": 0.034628557,
            "discountAmount": 0.034628557,
            "netAmount": 0,
            "organization": "secret",
        }
        row = evidence.billing_row(item)
        self.assertNotIn("secret", str(row))
        self.assertEqual(row["sku"], "Actions storage")
        self.assertEqual(row["unit"], "GigabyteHours")
        self.assertEqual(row["net_usd"], "0")

        for bad in (
            dict(sku="Other SKU"),
            dict(unitType="Bytes"),
            dict(quantity=-1),
            dict(grossAmount=-0.1),
            dict(discountAmount=-0.1),
            dict(netAmount=-0.1),
            dict(date="2026-12-24"),
        ):
            with self.assertRaises(ValueError):
                evidence.billing_row(dict(item, **bad))

    def test_case_study_telemetry_joins_and_corrects_pool_counts(self):
        import evidence
        from report import read as read_historical

        historical_jobs = read_historical("jobs")
        telemetry = read_csv("case_study_telemetry")
        self.assertEqual(len(telemetry), 20)
        self.assertEqual(len({r["job"] for r in telemetry}), 20)
        self.assertEqual(sum(1 for r in telemetry if r["run"] == "51494735589"), 7)
        self.assertEqual(sum(1 for r in telemetry if r["run"] == "51505053660"), 13)
        self.assertEqual(sum(1 for r in telemetry if r["pool"] == "linux-arm64"), 9)
        self.assertEqual(sum(1 for r in telemetry if r["pool"] == "macos-arm64"), 11)

        evidence.verify_case_study_telemetry(telemetry, historical_jobs)

        admit_deltas = [float(r["admit_minus_start_s"]) for r in telemetry]
        step0_deltas = [float(r["step0_minus_admit_s"]) for r in telemetry]
        retire_deltas = [float(r["retire_minus_end_s"]) for r in telemetry]
        self.assertEqual(round(min(admit_deltas), 2), 2.78)
        self.assertEqual(round(max(admit_deltas), 2), 17.57)
        self.assertEqual(round(min(step0_deltas), 2), -9.57)
        self.assertEqual(round(max(step0_deltas), 2), -1.90)
        self.assertAlmostEqual(min(retire_deltas), 16.4, delta=0.1)
        self.assertAlmostEqual(max(retire_deltas), 49.6, delta=0.1)

        with self.assertRaises(ValueError):
            evidence.verify_case_study_telemetry(
                [dict(telemetry[0], pool="linux-x64")] + telemetry[1:],
                historical_jobs,
            )
        with self.assertRaises(ValueError):
            evidence.verify_case_study_telemetry(
                [dict(telemetry[0], job="999999999999")] + telemetry[1:],
                historical_jobs,
            )
        with self.assertRaises(ValueError):
            evidence.verify_case_study_telemetry(
                telemetry + [telemetry[0]],
                historical_jobs,
            )

    def test_live_release_attempts_jobs_and_occupancy(self):
        import evidence
        from baseline import duration, seconds

        attempts = read_csv("live_attempts")
        jobs = read_csv("live_jobs")
        self.assertEqual(len(attempts), 4)
        self.assertEqual({a["run"] for a in attempts}, {"51585022772", "51590943472", "51592902277"})
        self.assertEqual(len(jobs), 91)
        self.assertEqual(len({j["job"] for j in jobs}), 91)

        actual, carried = evidence.live_executions(attempts, jobs)
        self.assertEqual(carried, 16)
        with self.assertRaises(ValueError):
            evidence.live_executions(attempts, [j for j in jobs if not (j["run"] == "51592902277" and j["attempt"] == "1")])

        by_run_attempt_pool = {}
        for row in actual:
            dur = duration(dict(row, assigned=int(row["assigned"])))
            if dur is None:
                continue
            key = (row["run"], row["attempt"], row["pool"])
            by_run_attempt_pool[key] = by_run_attempt_pool.get(key, 0) + dur

        self.assertEqual(by_run_attempt_pool[("51585022772", "1", "linux-x64")], 1109)
        self.assertEqual(by_run_attempt_pool[("51585022772", "1", "linux-arm64")], 3315)
        self.assertEqual(by_run_attempt_pool[("51585022772", "1", "macos-arm64")], 1041)
        self.assertEqual(by_run_attempt_pool[("51590943472", "1", "linux-x64")], 144)
        self.assertEqual(by_run_attempt_pool[("51590943472", "1", "linux-arm64")], 440)
        self.assertEqual(by_run_attempt_pool.get(("51590943472", "1", "macos-arm64"), 0), 0)
        self.assertEqual(by_run_attempt_pool[("51592902277", "1", "linux-x64")], 7635)
        self.assertEqual(by_run_attempt_pool[("51592902277", "1", "linux-arm64")], 4755)
        self.assertEqual(by_run_attempt_pool[("51592902277", "1", "macos-arm64")], 2089)
        self.assertEqual(by_run_attempt_pool[("51592902277", "2", "linux-x64")], 745)
        self.assertEqual(by_run_attempt_pool[("51592902277", "2", "linux-arm64")], 4377)
        self.assertEqual(by_run_attempt_pool[("51592902277", "2", "macos-arm64")], 894)

        total_151 = sum(
            v for (run, _att, _pool), v in by_run_attempt_pool.items() if run == "51592902277"
        )
        self.assertEqual(total_151, 20495)

        # Unassigned cancelled job observed queued proves GitHub timestamp ambiguity.
        ambig = next(j for j in jobs if j["job"] == "159436772517")
        self.assertEqual(ambig["run"], "51585022772")
        self.assertEqual(ambig["outcome"], "cancelled")
        self.assertEqual(ambig["assigned"], "0")
        self.assertEqual(ambig["steps"], "0")
        self.assertEqual(ambig["queued_polls"], "34")
        self.assertEqual(ambig["start"], "2026-12-24T12:29:23Z")
        self.assertEqual(ambig["last_queued_utc"], "2026-12-24T12:47:10Z")
        self.assertIsNone(duration(dict(ambig, assigned=0)))

        # Unassigned queued cancellations vs downstream unstarted placeholders.
        for rid, expected_queued, expected_placeholders in (
            ("51585022772", 6, 2),
            ("51590943472", 12, 2),
        ):
            unassigned = [
                j for j in jobs
                if j["run"] == rid and j["outcome"] == "cancelled" and j["assigned"] == "0"
            ]
            self.assertEqual(sum(1 for j in unassigned if int(j["queued_polls"]) > 0), expected_queued)
            self.assertEqual(sum(1 for j in unassigned if int(j["queued_polls"]) == 0), expected_placeholders)

        # Merge-to-publish for v1.51.0 and matched admission deltas.
        att2 = next(a for a in attempts if a["run"] == "51592902277" and a["attempt"] == "2")
        self.assertEqual(att2["merged_at"], "2026-12-24T13:16:43Z")
        self.assertEqual(att2["published_at"], "2026-12-24T16:20:50Z")
        self.assertEqual(seconds(att2["merged_at"], att2["published_at"]), 11047)
        att1 = next(a for a in attempts if a["run"] == "51592902277" and a["attempt"] == "1")
        self.assertEqual(att1["timing_duration_ms"], "")
        self.assertEqual(att1["timing_billable_ms"], "")

        admits = [float(j["admit_minus_start_s"]) for j in jobs if j["admit_minus_start_s"]]
        self.assertEqual(len(admits), 25)
        self.assertEqual(round(min(admits), 3), 2.259)
        self.assertEqual(round(max(admits), 3), 6.331)

        # Verify 51592902277 attempt-2 barrier/critical-path checkpoints.
        jmap = {j["job"]: j for j in jobs}
        self.assertEqual(jmap["159535779558"]["stage"], "select")
        self.assertEqual(jmap["159535779558"]["start"], "2026-12-24T13:16:49Z")
        self.assertEqual(jmap["159535779640"]["row"], "unit-tests")
        self.assertEqual(jmap["159535779640"]["end"], "2026-12-24T16:03:30Z")
        self.assertEqual(jmap["159555614987"]["row"], "x86_64-apple-darwin")
        self.assertEqual(jmap["159555614987"]["queued_polls"], "17")
        self.assertEqual(jmap["159555614987"]["end"], "2026-12-24T16:19:11Z")
        self.assertEqual(jmap["159564415911"]["stage"], "publish")
        self.assertEqual(jmap["159564415911"]["end"], "2026-12-24T16:20:55Z")

    def test_billing_ledger(self):
        rows = read_csv("billing_2026_12")
        self.assertEqual(len(rows), 26)
        self.assertTrue(all(Decimal(r["net_usd"]) == 0 for r in rows))
        hosted = {}
        storage_days = []
        dec18_24 = Decimal("0")
        for r in rows:
            if r["unit"] == "Minutes":
                hosted[r["sku"]] = hosted.get(r["sku"], Decimal("0")) + Decimal(r["quantity"])
            elif r["sku"] == "Actions storage":
                day = r["date"][:10]
                storage_days.append(day)
                if "2026-12-18" <= day <= "2026-12-24":
                    dec18_24 += Decimal(r["quantity"])
        self.assertEqual(hosted["Actions Linux"], Decimal("17"))
        self.assertEqual(hosted["Actions Linux ARM"], Decimal("2"))
        self.assertEqual(hosted["Actions macOS 3-core"], Decimal("4"))
        self.assertEqual(len(storage_days), 21)
        self.assertEqual(min(storage_days), "2026-12-04")
        self.assertEqual(max(storage_days), "2026-12-24")
        self.assertEqual(round(float(dec18_24), 9), 803.516070369)

    def test_pins_manifest_and_privacy(self):
        import evidence

        pins_path = EVIDENCE / "pins.json"
        pins = json.loads(pins_path.read_text(encoding="utf-8"))
        evidence.verify_pins(pins_path)

        self.assertEqual(set(pins["commits"]), {
            "d39cfb5387ab2cc3895eca726dbf9bb5b8f67023",
            "6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a",
            "9364ce76bb4c81d827d8e2d71e71e262a5422dd4",
        })
        for sha, info in pins["commits"].items():
            self.assertGreaterEqual(len(info["files"]), 33, f"empty file map for {sha}")
            self.assertIn("Cargo.lock", info["files"])
            self.assertIn(".github/ci/Dockerfile", info["files"])
            self.assertIn(".github/workflows/release.yml", info["files"])
        release = pins["release_v1_51_0"]
        self.assertEqual(release["tag"], "v1.51.0")
        self.assertEqual(release["target_commitish"], "9364ce76bb4c81d827d8e2d71e71e262a5422dd4")
        self.assertEqual(len(release["assets"]), 6)

        laptop = pins["runners"]["laptop_ci"]
        self.assertEqual(laptop["job_limits"], {"linux-arm64": 4, "macos": 4})
        self.assertEqual(laptop["max_ready_listeners"], 32)
        self.assertEqual(laptop["poll_seconds"], 10)
        self.assertEqual(laptop["runner_version"], "2.338.2")
        self.assertEqual(len(laptop["runner_sha256"]), 3)
        self.assertEqual(laptop["tart_version"], "2.40.1")

        for section, key in (
            (pins["runners"]["bel_ci"], "job_limits"),
            (pins["runners"]["bel_ci"], "runner_version"),
            (pins["toolchains"], "mutable_packages"),
            (pins["cost_rates"], "rates"),
        ):
            self.assertIsNone(section[key])
            self.assertIsInstance(section["gap"], str)
            self.assertTrue(section["gap"].strip())

        forbidden = re.compile(
            r"(/Users/|newuser|app_id|installation_id|ghp_|ghs_|github_pat_|BEGIN .*PRIVATE KEY|@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|laptop-linux-|laptop-macos-|bel-ci-)"
        )
        for path in sorted(EVIDENCE.iterdir()):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(forbidden.search(text), f"forbidden pattern in {path.name}")

    def test_billing_arithmetic_and_digest_tamper_detection(self):
        import evidence
        import shutil
        import tempfile

        rows = read_csv("billing_2026_12")
        evidence.verify_billing(rows)
        bad_rows = [dict(rows[0], gross_usd="9.99", discount_usd="0.00", net_usd="0.00")] + rows[1:]
        with self.assertRaisesRegex(ValueError, "billing arithmetic mismatch"):
            evidence.verify_billing(bad_rows)

        manifest = EVIDENCE.parent / "evidence.md"
        verified = evidence.verify_digests(EVIDENCE, manifest)
        self.assertEqual(len(verified), 5)

        pins = json.loads((EVIDENCE / "pins.json").read_text(encoding="utf-8"))
        laptop = pins["runners"]["laptop_ci"]
        self.assertIn("supervisor_cpu_count", laptop)
        self.assertIn("supervisor_memory_mib", laptop)
        self.assertNotIn("host_cpu_count", laptop)
        self.assertNotIn("host_memory_mib", laptop)

        with tempfile.TemporaryDirectory() as tmp:
            copy_dir = Path(tmp) / "evidence"
            shutil.copytree(EVIDENCE, copy_dir)
            pins_copy = copy_dir / "pins.json"
            pins_copy.write_text(pins_copy.read_text(encoding="utf-8").replace("32", "33", 1), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch for pins.json"):
                evidence.verify_digests(copy_dir, manifest)

            shutil.copy2(EVIDENCE / "pins.json", pins_copy)
            billing_copy = copy_dir / "billing_2026_12.csv"
            billing_copy.write_text(billing_copy.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch for billing_2026_12.csv"):
                evidence.verify_digests(copy_dir, manifest)

            shutil.copy2(EVIDENCE / "billing_2026_12.csv", billing_copy)
            (copy_dir / "extra").mkdir()
            with self.assertRaisesRegex(ValueError, "evidence file mismatch"):
                evidence.verify_digests(copy_dir, manifest)
            (copy_dir / "extra").rmdir()
            billing_copy.unlink()
            with self.assertRaisesRegex(ValueError, "evidence file mismatch"):
                evidence.verify_digests(copy_dir, manifest)


if __name__ == "__main__":
    unittest.main()
