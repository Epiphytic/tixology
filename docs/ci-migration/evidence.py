"""Collect and verify sanitized MCI-03 live, telemetry, billing, and pin evidence."""
import argparse
import csv
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

from baseline import HERE, ROWS, duration, number, seconds, timestamp, OUTCOMES

EVIDENCE = HERE / "evidence"
POOLS = {
    "Linux/X64": "linux-x64",
    "Linux/ARM64": "linux-arm64",
    "macOS/ARM64": "macos-arm64",
    "": "unknown",
}
SKUS = {
    "Actions Linux": "Minutes",
    "Actions Linux ARM": "Minutes",
    "Actions macOS 3-core": "Minutes",
    "Actions storage": "GigabyteHours",
}
LIVE_SPECS = (
    (51585022772, 769),
    (51590943472, 772),
    (51592902277, 774),
)
PINNED_COMMITS = (
    "d39cfb5387ab2cc3895eca726dbf9bb5b8f67023",
    "6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a",
    "9364ce76bb4c81d827d8e2d71e71e262a5422dd4",
)
PINNED_PATHS = (
    ".github/workflows",
    ".github/actions",
    ".github/scripts",
    ".github/ci/Dockerfile",
    "Cargo.lock",
)
ATTEMPT_FIELDS = (
    "run", "attempt", "outcome", "created", "head", "start", "end",
    "pr", "merged_at", "published_at",
    "timing_duration_ms", "timing_macos_jobs", "timing_billable_ms",
    "samples_sha256",
)
JOB_FIELDS = (
    "run", "attempt", "outcome", "created", "job", "pool", "stage", "row",
    "start", "end", "assigned", "steps", "queued_polls",
    "first_queued_utc", "last_queued_utc", "admit_minus_start_s",
)
BILLING_FIELDS = (
    "date", "sku", "unit", "quantity", "gross_usd", "discount_usd", "net_usd",
)
TELEMETRY_FIELDS = (
    "run", "attempt", "job", "pool", "admitted_epoch", "retired_epoch",
    "step0_start", "admit_minus_start_s", "step0_minus_admit_s", "retire_minus_end_s",
)


def _epoch(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def _sample_utc(value):
    if not isinstance(value, str):
        raise ValueError("invalid sample timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as err:
        raise ValueError("invalid sample timestamp") from err
    if parsed.tzinfo is None:
        raise ValueError("missing timezone on sample timestamp")
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _nonneg_decimal(value):
    if isinstance(value, bool) or value is None:
        raise ValueError("invalid amount")
    parsed = Decimal(str(value))
    if not parsed.is_finite() or parsed < 0:
        raise ValueError("negative or nonfinite amount")
    return parsed


def _classify_name(name):
    if not isinstance(name, str) or not name:
        raise ValueError("missing job name")
    stage = name.split(" ")[0]
    if stage not in ("select", "build", "publish"):
        stage = "checks"
    leaf = name.split(" / ")[-1]
    kind, _, params = leaf.partition(" (")
    key = params.split(",")[0].rstrip(")") or kind
    if key not in ROWS and not (kind == "codex-native" and re.fullmatch(r"0\.\d{1,3}\.\d", key)):
        key = "other"
    return stage, key


def live_job_row(run, attempt, job):
    if job["conclusion"] not in OUTCOMES:
        raise ValueError("unrecognized outcome")
    pool = POOLS.get(job["platform"])
    if pool is None:
        raise ValueError("unknown platform pool")
    steps_raw = job["steps"]
    if not isinstance(steps_raw, list):
        raise ValueError("missing step evidence")
    assigned_raw = job["assigned_runner_present"]
    if type(assigned_raw) is not bool:
        raise ValueError("invalid assignment flag")
    assigned = int(assigned_raw)
    steps = len(steps_raw)
    if bool(assigned) != bool(steps):
        raise ValueError("ambiguous runner/step evidence")
    queued_raw = job.get("observed_queued", [])
    if not isinstance(queued_raw, list):
        raise ValueError("invalid queued polls")
    queued = sorted(_sample_utc(v) for v in queued_raw)
    admit = job.get("admit_minus_start_s")
    if admit is not None:
        if isinstance(admit, bool) or not isinstance(admit, (int, float)):
            raise ValueError("invalid admission delta")
        admit_text = f"{admit:.3f}"
    else:
        admit_text = ""
    stage, row = _classify_name(job["name"])
    return dict(
        run=number(run),
        attempt=number(attempt),
        outcome=job["conclusion"],
        created=timestamp(job["created_at"]),
        job=number(job["id"]),
        pool=pool,
        stage=stage,
        row=row,
        start=timestamp(job["started_at"]),
        end=timestamp(job["completed_at"]),
        assigned=assigned,
        steps=steps,
        queued_polls=len(queued),
        first_queued_utc=queued[0] if queued else "",
        last_queued_utc=queued[-1] if queued else "",
        admit_minus_start_s=admit_text,
    )


def billing_row(item):
    sku = item["sku"]
    unit = item["unitType"]
    if sku not in SKUS or SKUS[sku] != unit:
        raise ValueError("unrecognized billing sku/unit")
    return dict(
        date=timestamp(item["date"]),
        sku=sku,
        unit=unit,
        quantity=str(item["quantity"]) if _nonneg_decimal(item["quantity"]) >= 0 else "",
        gross_usd=str(item["grossAmount"]) if _nonneg_decimal(item["grossAmount"]) >= 0 else "",
        discount_usd=str(item["discountAmount"]) if _nonneg_decimal(item["discountAmount"]) >= 0 else "",
        net_usd=str(item["netAmount"]) if _nonneg_decimal(item["netAmount"]) >= 0 else "",
    )


def telemetry_row(record, historical_job):
    admitted = float(record["admitted_epoch"])
    retired = float(record["retired_epoch"])
    step0 = timestamp(record["step0_start"])
    if retired < admitted:
        raise ValueError("retired before admitted")
    start_s = _epoch(historical_job["start"])
    end_s = _epoch(historical_job["end"])
    step0_s = _epoch(step0)
    return dict(
        run=historical_job["run"],
        attempt=historical_job["attempt"],
        job=historical_job["job"],
        pool=historical_job["pool"],
        admitted_epoch=str(record["admitted_epoch"]),
        retired_epoch=str(record["retired_epoch"]),
        step0_start=step0,
        admit_minus_start_s=f"{admitted - start_s:.2f}",
        step0_minus_admit_s=f"{step0_s - admitted:.2f}",
        retire_minus_end_s=f"{retired - end_s:.2f}",
    )


def live_executions(attempts, jobs):
    """Exclude skipped jobs and carried-forward results matched to earlier attempts."""
    starts = {(a["run"], a["attempt"]): a["start"] for a in attempts}
    producers = {}
    actual = []
    carried = 0
    for job in sorted(jobs, key=lambda j: (j["run"], int(j["attempt"]), j["job"])):
        if job["outcome"] == "skipped":
            continue
        key = tuple(job[k] for k in ("run", "stage", "row", "pool", "start", "end", "outcome"))
        attempt_start = starts[job["run"], job["attempt"]]
        if job["start"] and attempt_start and job["start"] < attempt_start:
            if key not in producers or int(producers[key]) >= int(job["attempt"]):
                raise ValueError(f"no earlier producer for retained job {job['job']}")
            carried += 1
            continue
        producers[key] = job["attempt"]
        actual.append(job)
    return actual, carried


def verify_case_study_telemetry(telemetry_rows, historical_jobs):
    hmap = {(r["run"], r["attempt"], r["job"]): r for r in historical_jobs}
    seen = set()
    for row in telemetry_rows:
        key = (row["run"], row["attempt"], row["job"])
        if key in seen:
            raise ValueError(f"duplicate telemetry job {key}")
        seen.add(key)
        hjob = hmap.get(key)
        if not hjob:
            raise ValueError(f"missing historical job {key}")
        if row["pool"] != hjob["pool"]:
            raise ValueError(f"pool mismatch for {key}: {row['pool']} != {hjob['pool']}")
        admitted = float(row["admitted_epoch"])
        retired = float(row["retired_epoch"])
        step0_s = _epoch(timestamp(row["step0_start"]))
        start_s = _epoch(hjob["start"])
        end_s = _epoch(hjob["end"])
        for label, recorded, expected in (
            ("admit_minus_start_s", float(row["admit_minus_start_s"]), admitted - start_s),
            ("step0_minus_admit_s", float(row["step0_minus_admit_s"]), step0_s - admitted),
            ("retire_minus_end_s", float(row["retire_minus_end_s"]), retired - end_s),
        ):
            if abs(recorded - expected) > 0.02:
                raise ValueError(f"delta mismatch for {key} {label}: {recorded} vs {expected:.2f}")


def _git(*args):
    return subprocess.check_output(["git", *args], cwd=HERE.parents[1]).decode("utf-8")


def _gh_json(endpoint):
    return json.loads(subprocess.check_output(["gh", "api", endpoint]))


def verify_pins(pins_path):
    pins = json.loads(Path(pins_path).read_text(encoding="utf-8"))
    for sha, info in pins["commits"].items():
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ValueError("invalid commit sha")
        resolved = _git("rev-parse", "--verify", "--end-of-options", sha + "^{commit}").strip()
        if resolved != sha:
            raise ValueError(f"commit mismatch: {sha}")
        tree = _git("rev-parse", "--verify", "--end-of-options", sha + "^{tree}").strip()
        if tree != info["tree"]:
            raise ValueError(f"tree mismatch for {sha}: {tree}")
        actual_blobs = {}
        for line in _git("ls-tree", "-r", sha, "--", *PINNED_PATHS).splitlines():
            meta, path = line.split("\t", 1)
            mode, obj_type, blob_sha = meta.split(" ")
            actual_blobs[path] = {"mode": mode, "type": obj_type, "oid": blob_sha}
        if actual_blobs != info["files"]:
            raise ValueError(f"pinned file map mismatch for {sha}")
    for section, key in (
        (pins["runners"]["bel_ci"], "job_limits"),
        (pins["runners"]["bel_ci"], "runner_version"),
        (pins["toolchains"], "mutable_packages"),
        (pins["cost_rates"], "rates"),
    ):
        if section.get(key) is not None or not str(section.get("gap", "")).strip():
            raise ValueError(f"missing explicit gap for {key}")


def _write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def export_live(source_dir, dest_dir):
    source = Path(source_dir)
    dest = Path(dest_dir)
    release = _gh_json("repos/Epiphytic/tixology/releases/tags/v1.51.0")
    attempts_out = []
    jobs_out = []
    for run_id, pr_num in LIVE_SPECS:
        matches = sorted(source.glob(f"{run_id}-*.json"))
        if len(matches) != 1:
            raise ValueError(f"expected one snapshot json for {run_id}, found {len(matches)}")
        snapshot = json.loads(matches[0].read_text(encoding="utf-8"))
        pr = _gh_json(f"repos/Epiphytic/tixology/pulls/{pr_num}")
        timing = snapshot["timing"]
        macos = timing["billable"].get("MACOS", {}) if timing.get("billable") else {}
        for att in range(1, snapshot["run_attempt"] + 1):
            meta = _gh_json(f"repos/Epiphytic/tixology/actions/runs/{run_id}/attempts/{att}")
            if meta["head_sha"] != snapshot["head_sha"]:
                raise ValueError(f"head mismatch for {run_id}/{att}")
            is_final = att == snapshot["run_attempt"]
            published = timestamp(release["published_at"]) if (is_final and meta["conclusion"] == "success") else ""
            attempts_out.append(dict(
                run=run_id,
                attempt=att,
                outcome=meta["conclusion"],
                created=timestamp(meta["created_at"]),
                head=meta["head_sha"],
                start=timestamp(meta["run_started_at"]),
                end=timestamp(meta["updated_at"]),
                pr=pr_num,
                merged_at=timestamp(pr["merged_at"]),
                published_at=published,
                timing_duration_ms=number(timing["run_duration_ms"]) if is_final else "",
                timing_macos_jobs=number(macos.get("jobs", 0)) if is_final else "",
                timing_billable_ms=number(macos.get("total_ms", 0)) if is_final else "",
                samples_sha256=snapshot["samples_sha256"],
            ))
            for job in snapshot["jobs"]:
                if job["attempt"] == att:
                    jobs_out.append(live_job_row(run_id, att, job))
    _write_csv(dest / "live_attempts.csv", ATTEMPT_FIELDS, attempts_out)
    _write_csv(dest / "live_jobs.csv", JOB_FIELDS, jobs_out)


def export_billing(dest_dir):
    data = _gh_json("orgs/Epiphytic/settings/billing/usage?year=2026&month=12")
    rows = [
        billing_row(item)
        for item in data["usageItems"]
        if item.get("repositoryName") == "tixology" and item.get("product") == "actions"
    ]
    rows.sort(key=lambda r: (r["date"], r["sku"]))
    _write_csv(Path(dest_dir) / "billing_2026_12.csv", BILLING_FIELDS, rows)


def _extract_pinned_tools(sha):
    dockerfile = _git("show", f"{sha}:.github/ci/Dockerfile")
    runner_rust = _git("show", f"{sha}:.github/scripts/runner-rust.sh")
    runner_gh = _git("show", f"{sha}:.github/scripts/runner-gh.sh")
    images = re.findall(r"^FROM\s+(\S+@sha256:[0-9a-f]{64})", dockerfile, re.MULTILINE)
    rust_match = re.search(r"--default-toolchain\s+([0-9.]+)", runner_rust)
    gh_match = re.search(r"archive=gh_([0-9.]+)_linux_amd64", runner_gh)
    wrangler_match = re.search(r"wrangler@([0-9.]+)", dockerfile)
    rdflib_match = re.search(r"rdflib==([0-9.]+)", dockerfile)
    worker_build_match = re.search(r"worker-build\s+--version\s+([0-9.]+)", dockerfile)
    lean_match = re.search(r"lean4/releases/download/v([0-9.]+)/", dockerfile)
    sccache_match = re.search(r"sccache/releases/download/v([0-9.]+)/", dockerfile)
    return {
        "dockerfile_base_images": images,
        "rust_toolchain": rust_match.group(1) if rust_match else None,
        "gh_cli": gh_match.group(1) if gh_match else None,
        "wrangler": wrangler_match.group(1) if wrangler_match else None,
        "rdflib": rdflib_match.group(1) if rdflib_match else None,
        "worker_build": worker_build_match.group(1) if worker_build_match else None,
        "lean4": lean_match.group(1) if lean_match else None,
        "sccache": sccache_match.group(1) if sccache_match else None,
    }


def export_pins(dest_dir, supervisor_path=None):
    commits = {}
    for sha in PINNED_COMMITS:
        tree = _git("rev-parse", "--verify", "--end-of-options", sha + "^{tree}").strip()
        files = {}
        for line in _git("ls-tree", "-r", sha, "--", *PINNED_PATHS).splitlines():
            meta, path = line.split("\t", 1)
            mode, obj_type, blob_sha = meta.split(" ")
            files[path] = {"mode": mode, "type": obj_type, "oid": blob_sha}
        commits[sha] = {"tree": tree, "files": files}
    release = _gh_json("repos/Epiphytic/tixology/releases/tags/v1.51.0")
    assets = sorted(
        (
            {
                "name": a["name"],
                "size": number(a["size"]),
                "digest": a["digest"],
            }
            for a in release["assets"]
        ),
        key=lambda a: a["name"],
    )
    sup_file = Path(supervisor_path) if supervisor_path else Path.home() / ".local/state/epiphytic-ci/supervisor.json"
    sup = json.loads(sup_file.read_text(encoding="utf-8"))
    tools_151 = _extract_pinned_tools("9364ce76bb4c81d827d8e2d71e71e262a5422dd4")
    pins = {
        "schema_version": 1,
        "captured_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commits": commits,
        "toolchains": {
            "v1_51_0": tools_151,
            "mutable_packages": None,
            "gap": "Live apt-get and npm installs during job execution were not frozen as lock digests.",
        },
        "release_v1_51_0": {
            "tag": release["tag_name"],
            "target_commitish": release["target_commitish"],
            "created_at": timestamp(release["created_at"]),
            "published_at": timestamp(release["published_at"]),
            "assets": assets,
        },
        "runners": {
            "laptop_ci": {
                "architecture": sup["architecture"],
                "platform": sup["platform"],
                "supervisor_cpu_count": number(sup["cpu_count"]),
                "supervisor_memory_mib": number(sup["memory_mib"]),
                "job_limits": sup["job_limits"],
                "max_ready_listeners": number(sup["max_ready_listeners"]),
                "poll_seconds": number(sup["poll_seconds"]),
                "discovery_seconds": number(sup["discovery_seconds"]),
                "runner_version": sup["runner_release"]["version"],
                "runner_sha256": sup["runner_release"]["sha256"],
                "tart_version": sup["tart_actual_version"],
            },
            "bel_ci": {
                "job_limits": None,
                "runner_version": None,
                "gap": "Organization runner API returned HTTP 403 and bel-ci supervisor config is not readable from this host.",
            },
        },
        "cost_rates": {
            "rates": None,
            "gap": "Approved hardware depreciation, power meters, maintenance, reserved capacity, and CAD FX rates are not supplied.",
        },
    }
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "pins.json").write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def verify_billing(rows):
    for row in rows:
        gross = Decimal(row["gross_usd"])
        discount = Decimal(row["discount_usd"])
        net = Decimal(row["net_usd"])
        if abs((gross - discount) - net) > Decimal("0.0000001"):
            raise ValueError(
                f"billing arithmetic mismatch on {row['date']} {row['sku']}: "
                f"{gross} - {discount} != {net}"
            )


def verify_digests(evidence_dir, manifest_path):
    evidence_dir = Path(evidence_dir)
    manifest = Path(manifest_path).read_text(encoding="utf-8")
    expected = {}
    for line in manifest.splitlines():
        match = re.fullmatch(r"\|\s*`([^`]+)`\s*\|\s*`([0-9a-f]{64})`\s*\|", line.strip())
        if match:
            name, digest = match.groups()
            if name in expected:
                raise ValueError(f"duplicate digest entry for {name}")
            expected[name] = digest
    if not expected:
        raise ValueError(f"no SHA-256 entries found in {manifest_path}")
    actual_files = {p.name: p for p in evidence_dir.iterdir()}
    missing = sorted(set(expected) - set(actual_files))
    extra = sorted(set(actual_files) - set(expected))
    if missing or extra:
        raise ValueError(f"evidence file mismatch: missing={missing} extra={extra}")
    verified = {}
    for name in sorted(expected):
        digest = sha256(actual_files[name].read_bytes()).hexdigest()
        if digest != expected[name]:
            raise ValueError(f"SHA-256 mismatch for {name}: got {digest}, expected {expected[name]}")
        verified[name] = digest
    return verified


def report():
    from report import read as read_historical

    telemetry = _read_csv(EVIDENCE / "case_study_telemetry.csv")
    historical_jobs = read_historical("jobs")
    verify_case_study_telemetry(telemetry, historical_jobs)

    attempts = _read_csv(EVIDENCE / "live_attempts.csv")
    jobs = _read_csv(EVIDENCE / "live_jobs.csv")
    actual, carried = live_executions(attempts, jobs)

    billing = _read_csv(EVIDENCE / "billing_2026_12.csv")
    verify_billing(billing)
    verify_pins(EVIDENCE / "pins.json")
    verified_digests = verify_digests(EVIDENCE, EVIDENCE.parent / "evidence.md")

    print("case_study_telemetry", len(telemetry),
          "linux-arm64", sum(1 for r in telemetry if r["pool"] == "linux-arm64"),
          "macos-arm64", sum(1 for r in telemetry if r["pool"] == "macos-arm64"))
    admit_c = [float(r["admit_minus_start_s"]) for r in telemetry]
    step0_c = [float(r["step0_minus_admit_s"]) for r in telemetry]
    retire_c = [float(r["retire_minus_end_s"]) for r in telemetry]
    print("case_study_deltas admit", f"{min(admit_c):.2f}..{max(admit_c):.2f}",
          "step0", f"{min(step0_c):.2f}..{max(step0_c):.2f}",
          "retire", f"{min(retire_c):.2f}..{max(retire_c):.2f}")

    print("live_attempts", len(attempts), "live_jobs", len(jobs), "carried_excluded", carried)
    for att in attempts:
        subset = [j for j in actual if j["run"] == att["run"] and j["attempt"] == att["attempt"]]
        totals = {}
        for j in subset:
            d = duration(dict(j, assigned=int(j["assigned"])))
            if d is not None:
                totals[j["pool"]] = totals.get(j["pool"], 0) + d
        print(att["run"], att["attempt"], att["outcome"], dict(sorted(totals.items())), sum(totals.values()))

    admit_l = [float(j["admit_minus_start_s"]) for j in jobs if j["admit_minus_start_s"]]
    print("live_admissions", len(admit_l), f"{min(admit_l):.3f}..{max(admit_l):.3f}")

    storage_18_24 = sum(
        Decimal(r["quantity"])
        for r in billing
        if r["sku"] == "Actions storage" and "2026-12-18" <= r["date"][:10] <= "2026-12-24"
    )
    print("billing_rows", len(billing), "storage_dec18_24_gbh", str(storage_18_24))

    for name, digest in verified_digests.items():
        print("sha256", name, digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("report")
    p_live = sub.add_parser("export-live")
    p_live.add_argument("source", type=Path)
    p_live.add_argument("--dest", type=Path, default=EVIDENCE)
    p_bill = sub.add_parser("export-billing")
    p_bill.add_argument("--dest", type=Path, default=EVIDENCE)
    p_pins = sub.add_parser("export-pins")
    p_pins.add_argument("--dest", type=Path, default=EVIDENCE)
    p_pins.add_argument("--supervisor", type=Path, default=None)
    args = parser.parse_args()
    if args.command == "export-live":
        export_live(args.source, args.dest)
    elif args.command == "export-billing":
        export_billing(args.dest)
    elif args.command == "export-pins":
        export_pins(args.dest, args.supervisor)
    else:
        report()


if __name__ == "__main__":
    main()
