"""Pass real signed approval witnesses from disposable local hosts to Rust.

Run with prebuilt Native and local workerd preview configurations for schema
78. This harness invokes private validation without adding an HTTP route.
"""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import tomllib
from unittest.mock import patch

from rdf_revision_index import project_db, schema_version
from run import ROOT, native, worker
from test_lifecycle_staged_admission import build_signer, signed
from workflow_rework_profile import TECHNICAL
from workflow_staged_follow_up_approval import (
    OPERATOR, PROJECT, REVIEWER, SignedStagedFollowUpApproval,
)


def seed_signed_witness(origin, signer, parent):
    def send(*args, **kwargs):
        return signed(origin, signer, *args, **kwargs)

    case = SignedStagedFollowUpApproval()
    case.seed(send)
    ancestor = "proposal-review-ancestor"
    leaf = "persisted-proposal-reviewer"
    send("POST", PROJECT + "/grants", {
        "id": ancestor, "parent_id": "root-task", "recipient": TECHNICAL,
        "branch": "/task/", "actions": ["read", "approve"], "delegable": True,
    }, expected=201)
    send("POST", PROJECT + "/grants", {
        "id": leaf, "parent_id": ancestor, "recipient": REVIEWER,
        "branch": "/task/", "actions": ["read", "approve"], "delegable": False,
    }, actor=5, expected=201)
    send("POST", PROJECT + "/phases/authority", {"grant": leaf}, expected=201)
    alternate = "intake-workflow-reviewer"
    send("POST", PROJECT + "/grants", {
        "id": alternate, "parent_id": "root-task", "recipient": REVIEWER,
        "branch": "/task/", "actions": ["read", "approve"], "delegable": False,
    }, expected=201)
    send("POST", PROJECT + "/phases/authority", {"grant": alternate}, expected=201)
    task, proposal, _, route, body = case.prepare(send, parent)
    body["review_grant_id"] = leaf
    receipt = send("POST", route, body, actor=2, raw=True)
    assert send("POST", route, body, actor=2, raw=True) == receipt
    evidence = json.loads(receipt)
    assert evidence["proposal_id"] == proposal["id"]
    assert evidence["credential_mechanism"] == "nostr"
    assert evidence["grant_id"] == leaf
    assert [entry["id"] for entry in evidence["authority_lineage"]] == [leaf, ancestor, "root-task"]
    return {
        "task": task, "proposal_id": proposal["id"], "proposal_digest": body["proposal_digest"],
        "review_event_id": evidence["signed_event_id"], "workflow_grant": alternate,
        "review_grant": leaf, "review_ancestor": ancestor, "reviewer": REVIEWER,
        "issuer": evidence["enrollment_issuer"],
        "operator": OPERATOR, "now_micros": evidence["reviewed_at"],
        "review_route": route, "review_body": body, "review_receipt_hex": receipt.hex(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-bin", type=Path, required=True)
    parser.add_argument("--worker-config", type=Path, required=True)
    args = parser.parse_args()
    config = args.worker_config.resolve(strict=True)
    settings = tomllib.loads(config.read_text())
    if "build" in settings or not (config.parent / settings["main"]).is_file():
        parser.error("Worker configuration must point to a prebuilt local shim")
    hosts = (
        ("SQLite", native, {"executable": args.native_bin.resolve(strict=True)}),
        ("workerd", worker, {"config": config}),
    )
    with TemporaryDirectory(prefix="signed-suggestion-witness-") as root:
        env = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
        env.update(
            XDG_CONFIG_HOME=root, XDG_STATE_HOME=root, CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(Path(root) / "registry"),
            WRANGLER_LOG_PATH=str(Path(root) / "wrangler.log"),
        )
        with patch.dict(os.environ, env, clear=True):
            signer = build_signer()
            fixtures = []
            for label, host, options in hosts:
                for parent in ("managed", "standalone"):
                    state = Path(root) / f"{label}-{parent}"
                    state.mkdir()
                    with host(state, **options) as origin:
                        fixture = seed_signed_witness(origin, signer, parent)
                    database = project_db(state)
                    with closing(sqlite3.connect(database)) as stored:
                        assert schema_version(stored) == 78
                    fixture.update(database=str(database), case=f"{label}/{parent}", parent=parent)
                    fixtures.append(fixture)
            manifest = Path(root) / "witnesses.json"
            manifest.write_text(json.dumps(fixtures))
            subprocess.run([
                "cargo", "test", "--locked", "--manifest-path", ROOT / "crates/domain/Cargo.toml",
                "--features", "workflow-role-preview", "--lib", "signed_persisted_witnesses",
                "--", "--ignored", "--nocapture",
            ], env={**env, "TIX_SIGNED_SUGGESTION_WITNESSES": str(manifest)}, check=True)


if __name__ == "__main__":
    main()
