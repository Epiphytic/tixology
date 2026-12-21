"""Run the isolated external-condition fixture against SQLite and local workerd."""
from argparse import ArgumentParser
from contextlib import closing
import os
import sqlite3
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from rdf_revision_index import project_db
from run import ROOT, native, suite_worker


def invoke(environment, source, destination, recovery, test):
    result = subprocess.run([
        "cargo", "test", "--locked", "--manifest-path", ROOT / "qa/Cargo.toml",
        "--test", "human_gates", "--", "--ignored", "--exact", test,
    ], env={**environment, "TIXOLOGY_TEST_URL": destination,
            "TIXOLOGY_TEST_SECOND_URL": source or "", "TIXOLOGY_GATE_RECOVERY": str(recovery)},
       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    lines = result.stdout.splitlines()
    if "running 1 test" not in lines or f"test {test} ... ok" not in lines:
        raise RuntimeError(f"expected exactly one passing human gate test: {test}")


def check_stale_sql(state):
    """Exercise pre-gate mutation statements against a stopped host's real database."""
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")
        lease = db.execute(
            "SELECT owner, token, expires_at FROM task_leases WHERE task_id = 'shared'"
        ).fetchone()
        assert lease is not None
        original = db.execute(
            "SELECT revision, policy, state FROM human_condition_gates WHERE task_id = 'shared'"
        ).fetchone()
        assert original[2] == "waiting"

        def blocked(sql, args=()):
            try:
                db.execute(sql, args)
            except sqlite3.IntegrityError as error:
                assert "human condition gate blocks" in str(error), error
            else:
                raise AssertionError(f"stale writer bypassed the human condition gate: {sql}")

        for status in ("waiting", "withdrawn"):
            db.execute("SAVEPOINT fixture")
            db.execute(
                "UPDATE human_condition_gates SET state = ?, policy = ? WHERE task_id = 'shared'",
                (status, original[1] if status == "waiting" else None),
            )
            blocked("UPDATE task_leases SET expires_at = expires_at + 60 WHERE task_id = 'shared'")
            blocked(
                "INSERT INTO task_state (task_id, completed_at) VALUES ('shared', 123) "
                "ON CONFLICT(task_id) DO UPDATE SET completed_at = excluded.completed_at"
            )
            blocked("UPDATE task_leases SET owner = 'another' WHERE task_id = 'shared'")
            db.execute("INSERT INTO task_state (task_id) VALUES ('shared') ON CONFLICT DO NOTHING")
            blocked("UPDATE task_state SET completed_at = 123 WHERE task_id = 'shared'")
            assert db.execute(
                "UPDATE task_leases SET expires_at = expires_at - 1 WHERE task_id = 'shared'"
            ).rowcount == 1, "shortening remains available"
            one = db.execute("DELETE FROM task_leases WHERE task_id = 'shared'").rowcount
            assert one == 1, "surrender remains available"
            blocked(
                "INSERT INTO task_leases (task_id, owner, token, expires_at, claimed_at, generation) "
                "VALUES ('shared', ?, ?, ?, 1, ?) ON CONFLICT(task_id) DO UPDATE SET "
                "owner = excluded.owner, token = excluded.token, expires_at = excluded.expires_at, "
                "generation = excluded.generation",
                (lease[0], lease[1], lease[2], "ab" * 32),
            )
            db.execute("ROLLBACK TO fixture")
            db.execute("RELEASE fixture")
        assert db.execute(
            "SELECT owner, token, expires_at FROM task_leases WHERE task_id = 'shared'"
        ).fetchone() == lease
        assert db.execute(
            "SELECT revision, policy, state FROM human_condition_gates WHERE task_id = 'shared'"
        ).fetchone() == original


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "worker"), help="run only this host (default: both)")
    args = parser.parse_args()
    hosts = {"native": ("SQLite", native), "worker": ("workerd", suite_worker())}
    selected = [hosts[args.host]] if args.host else hosts.values()
    environment = {name: value for name, value in os.environ.items() if not name.startswith("TIXOLOGY_")}
    with TemporaryDirectory(prefix="human-gates-") as temporary:
        root = Path(temporary)
        environment.update(
            XDG_CONFIG_HOME=temporary, XDG_STATE_HOME=temporary,
            CLOUDFLARE_CF_FETCH_ENABLED="false",
            CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
            WRANGLER_LOG_PATH=str(root / "wrangler.log"),
            npm_config_offline="true",
        )
        with patch.dict(os.environ, environment, clear=True):
            for label, host in selected:
                with TemporaryDirectory(dir=root) as source_state, TemporaryDirectory(dir=root) as destination_state:
                    recovery = root / f"{label}-recovery.json"
                    with host(source_state) as source, host(destination_state) as destination:
                        invoke(environment, source, destination, recovery,
                               "disconnected_human_gate_releases_once_and_retains_withdrawal_and_audit")
                    check_stale_sql(destination_state)
                    with host(destination_state) as destination:
                        invoke(environment, None, destination, recovery,
                               "recovers_historical_receipt_after_destination_restart")
                        print(f"{label}: isolated human condition checks passed", flush=True)


if __name__ == "__main__":
    main()
