"""Check signed ticket lint and templates on disposable SQLite and workerd hosts."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from run import native, worker

PROJECT = "lint-fixture"


def exercise(origin, cli, root, profile):
    env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
    env.update(HOME=str(root), XDG_CONFIG_HOME=str(root / "config"),
               XDG_STATE_HOME=str(root / "state"), TIXOLOGY_ORIGIN=origin,
               TIXOLOGY_PROJECT=PROJECT, TIXOLOGY_RECOVERY_BUDGET_MS="0")

    def invoke(*args, actor=1, body=None, code=0, offline=False):
        command_env = {**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}"}
        if offline:
            command_env.pop("TIXOLOGY_SECRET_KEY")
            command_env.pop("TIXOLOGY_ORIGIN")
        result = subprocess.run([cli, *args], capture_output=True, text=True, cwd=root,
                                input=json.dumps(body) if body is not None else "",
                                env=command_env, timeout=90)
        assert result.returncode == code, (args, result.returncode, result.stdout, result.stderr)
        return result.stdout

    def post(route, body):
        return json.loads(invoke("request", "POST", route, "--json", "-", body=body))

    def create(ticket, document, branch="/task/scope/members/"):
        post("/nodes", {"id": ticket, "path": f"{branch}{ticket}/",
                        "title": "Lint fixture", "document": document})

    def lint(*args, code=0):
        return json.loads(invoke("lint", *args, actor=2, code=code))

    template = json.loads(invoke("template", "bug", offline=True))
    assert template == {
        "ticket_schema_version": 1, "issue_type": "bug", "draft": True,
        "reproduction": [], "expected_behavior": "", "actual_behavior": "",
    }
    recipient = invoke("pubkey", actor=2).strip()
    invoke("bootstrap")
    post("/grants", {"id": "lint-reader", "parent_id": "root-task", "recipient": recipient,
                     "branch": "/task/scope/", "actions": ["read"]})
    create("a-bug", {"issue_type": "bug", "reproduction": ["  "],
                     "expected_behavior": False, "draft": False})
    create("b-draft", template)
    create("c-feature", {"issue_type": "feature", "acceptance_criteria": ["Show the result"]})
    create("d-epic", {"issue_type": "epic"})
    create("e-decision", {"issue_type": "decision"}, "/task/scope/other/")
    create("f-legacy", {"description": "Unstructured record"}, "/task/scope/other/")
    create("g-completed", {"issue_type": "bug"})
    create("h-hidden", {"issue_type": "bug"}, "/task/hidden/")
    post("/phases", {"id": "scope", "path": "/task/scope/members/"})
    post("/phases/scope/accept", {"tasks": ["a-bug", "b-draft", "c-feature", "d-epic", "g-completed"]})
    lease = post("/tasks/g-completed/claim", {"lease_seconds": 60})
    post("/tasks/g-completed/complete", {"token": lease["token"]})

    bug = lint("a-bug", code=4)
    assert [(f["field"], f["code"]) for f in bug["findings"]] == [
        ("actual_behavior", "missing"), ("expected_behavior", "malformed"), ("reproduction", "empty"),
    ], bug
    assert all(f["fix"] for f in bug["findings"])
    assert lint("b-draft")["drafts_skipped"] == 1
    assert lint("b-draft", "--include-drafts", code=4)["checked"] == 1
    feature = lint("c-feature")
    assert feature["findings"] == []
    candidates = feature["duplicates"]["c-feature"]["matches"]
    assert "a-bug" in {item["id"] for item in candidates}
    assert {"h-hidden", "c-feature", "g-completed"}.isdisjoint(item["id"] for item in candidates)
    assert lint("f-legacy")["findings"] == []
    assert lint("g-completed", code=4)["checked"] == 1
    assert invoke("lint", "h-hidden", actor=2, code=1) == ""
    assert invoke("lint", "a-bug", "--phase", "scope", actor=2, code=2) == ""

    def issues(report):
        return {(f["ticket"], f["field"]) for f in report["findings"]}

    phase = lint("--phase", "scope", code=4)
    assert phase["checked"] == 3 and phase["drafts_skipped"] == 1, phase
    assert issues(phase) == issues(bug) | {("d-epic", "success_criteria")}, phase
    open_set = lint(code=4)
    assert open_set["checked"] == 5 and open_set["drafts_skipped"] == 1
    assert issues(open_set) == issues(phase) | {("e-decision", "rationale")}, open_set
    assert lint(code=4) == open_set
    with_completed = lint("--include-completed", code=4)
    assert with_completed["checked"] == 6
    assert issues(with_completed) - issues(open_set) == {("g-completed", field) for _, field in issues(bug)}

    rules = root / "rules.json"
    rules.write_text(json.dumps({"project": PROJECT, "types": {"bug": [
        {"field": "impact", "format": "text", "fix": "Describe customer impact."},
    ]}}))
    custom_template = json.loads(invoke("template", "bug", "--rules", rules, offline=True))
    assert custom_template == {"ticket_schema_version": 1, "issue_type": "bug", "draft": True, "impact": ""}
    assert lint("a-bug", "--rules", rules, code=4)["findings"] == [
        {"ticket": "a-bug", "type": "bug", "field": "impact", "code": "missing",
         "fix": "Describe customer impact."},
    ]
    assert lint("d-epic", "--rules", rules, code=4)["findings"] == lint("d-epic", code=4)["findings"]
    assert invoke("lint", "--project", "other", "--rules", rules, actor=2, code=2) == ""

    for i in range(profile):
        create(f"profile-{i:04}", {**template, "draft": False, "reproduction": "Reproduce the fixture",
                                 "expected_behavior": "Expected", "actual_behavior": "Observed"})
    samples = []
    for _ in range(3):
        started = perf_counter()
        report = lint(code=4)
        samples.append((perf_counter() - started) * 1000)
        assert report["checked"] == 5 + profile and issues(report) == issues(open_set)
    print(f"unfinished={profile + 6} checked={profile + 5} elapsed_ms={[round(ms, 2) for ms in samples]}")

    preview = json.loads(invoke("add", "Lint fixture", "--parent", "c-feature",
                                "--idempotency-key", "cli-preview", "--dry-run"))
    assert preview["duplicates"]["matches"]
    result = json.loads(invoke("add", "CLI evidence", "--attach", "c-feature",
                               "--description", "Verified task evidence", "--idempotency-key", "cli-evidence"))
    assert result["mode"] == "attach" and result["id"] == "c-feature"
    repeat = json.loads(invoke("add", "CLI evidence", "--attach", "c-feature",
                               "--description", "Verified task evidence", "--idempotency-key", "cli-evidence"))
    assert result == repeat


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--host", choices=("native", "worker", "both"), default="both")
    parser.add_argument("--native-binary", type=Path)
    parser.add_argument("--profile", type=int, default=0)
    args = parser.parse_args()
    for name, host in (("native", native), ("worker", worker)):
        if args.host not in (name, "both"):
            continue
        extra = {"executable": args.native_binary.resolve()} if name == "native" and args.native_binary else {}
        with TemporaryDirectory(prefix="tix-ticket-lint-") as directory:
            print(f"{name}:", flush=True)
            with host(directory, **extra) as origin:
                exercise(origin, args.cli.resolve(), Path(directory), args.profile)


if __name__ == "__main__":
    main()
