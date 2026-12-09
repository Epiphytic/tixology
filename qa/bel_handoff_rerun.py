"""Check the GitHub job records for the Bel handoff incident and its exact retry."""

import argparse
import json
from pathlib import Path

RUN = 48305185804
REVISION = "2ce0253e594954abd88a54e89bab1063a27a3f40"
LABELS = {"self-hosted", "Linux", "X64", "bel-ci"}
HANDOFF_STEP = "Exercise worker handoffs on SQLite and local workerd"
CLEANUP_STEPS = (
    "Post Run actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020",
    "Post Run actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
    "Stop containers",
    "Complete runner",
)


def check_identity(job, job_id, attempt):
    if (
        job["id"] != job_id
        or job["run_id"] != RUN
        or job["run_attempt"] != attempt
        or job["head_sha"] != REVISION
        or set(job["labels"]) != LABELS
    ):
        raise ValueError(f"Expected recorded Bel job {job_id} from attempt {attempt}")
    runner = job["runner_name"]
    if (runner or job["status"] == "completed") and not (runner or "").startswith("bel-ci-"):
        raise ValueError(f"Job {job_id} does not identify a Bel runner")


def check_steps(job, cleanup_outcome):
    expected_names = (HANDOFF_STEP, *CLEANUP_STEPS)
    steps = sorted(job["steps"], key=lambda step: step["number"])
    relevant = [step for step in steps if step["name"] in expected_names]
    expected = [
        (HANDOFF_STEP, "success"),
        *((name, cleanup_outcome) for name in CLEANUP_STEPS),
    ]
    if [(step["name"], step["conclusion"]) for step in relevant] != expected:
        raise ValueError(f"Unexpected handoff or cleanup evidence for job {job['id']}")


def assess(original, retry):
    check_identity(original, 148307604785, 1)
    if (original["status"], original["conclusion"]) != ("completed", "failure"):
        raise ValueError("Expected the original job failure")
    check_steps(original, "skipped")

    check_identity(retry, 148325371060, 2)
    status, conclusion = retry["status"], retry["conclusion"]
    if status in ("queued", "in_progress") and conclusion is None:
        return "pending"
    if status != "completed" or not isinstance(conclusion, str) or not conclusion:
        raise ValueError("Invalid retry status or conclusion")
    if conclusion != "success":
        return "failed"
    check_steps(retry, "success")
    return "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path, help="GitHub REST job record for 148307604785")
    parser.add_argument("retry", type=Path, help="GitHub REST job record for 148325371060")
    args = parser.parse_args()
    try:
        result = assess(
            json.loads(args.original.read_text(encoding="utf-8")),
            json.loads(args.retry.read_text(encoding="utf-8")),
        )
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    print(json.dumps({"rerun": result, "repair_qualification": "outside_rerun_scope"}))
    return {"passed": 0, "failed": 1, "pending": 3}[result]


if __name__ == "__main__":
    raise SystemExit(main())
