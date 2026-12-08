"""Checks for the opt-in Beads worker."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "integrations/beads-sync/sync.py"
SPEC = importlib.util.spec_from_file_location("beads_sync", SCRIPT)
sync = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sync)


class SyncTests(unittest.TestCase):
    def test_disabled_and_default_make_no_calls(self):
        with TemporaryDirectory() as directory, patch.object(sync, "call") as call:
            path = Path(directory) / "project.json"
            self.assertEqual(sync.main(["--config", str(path)]), 0)
            path.write_text('{"enabled":false}')
            self.assertEqual(sync.main(["--config", str(path)]), 0)
            call.assert_not_called()

    def test_snapshot_replay_after_unavailable_tracker_and_uncertain_create(self):
        with TemporaryDirectory() as directory:
            config = {
                "enabled": True, "origin": "http://localhost:8080", "project": "-mirror",
                "scope": "/task/sync/", "tracker": directory, "prefix": "bd",
            }
            node = self.node("native", "/task/sync/native/", "Created elsewhere")
            outside = self.node("outside", "/task/private/outside/", "Outside scope")
            issues = {}
            writes = []
            state = {"available": False, "lost": True}

            def command(args, cwd, body=None):
                if args[0] == "tix":
                    self.assertIn("--project=-mirror", args)
                    if "export" in args:
                        return {"@graph": [node, outside]}
                    self.assertEqual(args[-3:], ["status", "--", "native"])
                    return {"id": "native", "path": "/task/sync/native/", "status": "completed"}
                self.assertEqual(Path(cwd), Path(directory))
                if not state["available"]:
                    raise sync.SyncError("tracker unavailable")
                if "list" in args:
                    return list(issues.values())
                options = dict(arg[2:].split("=", 1) for arg in args if arg.startswith("--") and "=" in arg)
                self.assertNotIn("credentials", str(args))
                writes.append(args)
                if "create" in args:
                    issue_id = options["id"]
                    self.assertNotIn(issue_id, issues)
                    issues[issue_id] = {
                        "id": issue_id, "title": options["title"], "status": "open",
                        "external_ref": options["external-ref"], "notes": "Keep this edit",
                    }
                    if state["lost"]:
                        state["lost"] = False
                        raise sync.SyncError("lost response")
                else:
                    issue = issues[args[-1]]
                    issue.update({key: options[key] for key in ("title", "status") if key in options})
                return {}

            with patch.object(sync, "call", side_effect=command):
                self.assertEqual(sync.poll(config)["failed"], 1)
                state["available"] = True
                self.assertEqual(sync.poll(config)["failed"], 1)
                self.assertEqual(sync.poll(config)["updated"], 1)
                self.assertEqual(sync.poll(config)["pending"], 0)
                issue, = issues.values()
                issue["title"] = "Independent Beads edit"
                self.assertEqual(sync.poll(config, check=True)["pending"], 1)
                self.assertEqual(issue["title"], "Independent Beads edit")
                self.assertEqual(sync.poll(config)["updated"], 1)
                self.assertEqual(issue["title"], "Created elsewhere")
                self.assertEqual(issue["status"], "closed")
                self.assertEqual(issue["notes"], "Keep this edit")
                self.assertEqual(len(writes), 3)

    def test_imported_issue_keeps_original_id(self):
        task = "import-" + sync.digest(
            b"tixology:import:beads:v1\0", "p", "/task/beads/", "tracker", "bd-11",
        )
        node = self.node(task, "/task/beads/" + task + "/", "Imported", {"id": "bd-11"})
        self.assertEqual(sync.target({"project": "p", "prefix": "bd"}, node)[0], "bd-11")
        node["urn:tixology:vocab:document"][0]["@value"] = json.dumps({"id": "bd-12"})
        with self.assertRaises(sync.SyncError):
            sync.target({"project": "p", "prefix": "bd"}, node)

    def test_duplicate_import_targets_fail_before_tracker_access(self):
        config = {"origin": "http://localhost", "project": "p", "scope": "/task/",
                  "tracker": "/unused", "prefix": "bd"}
        nodes = []
        for destination in ("/task/one/", "/task/two/"):
            task = "import-" + sync.digest(
                b"tixology:import:beads:v1\0", "p", destination, "tracker", "bd-11",
            )
            nodes.append(self.node(task, destination + task + "/", "Imported", {"id": "bd-11"}))
        with patch.object(sync, "call", return_value={"@graph": nodes}) as call:
            self.assertEqual(sync.poll(config)["failed"], 2)
            call.assert_called_once()

    def test_tracker_receives_no_tix_environment(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {
            "TIXOLOGY_SECRET_KEY": "fixture", "TIXOLOGY_LEASE_TOKEN": "fixture",
            "BEADS_DB": "/wrong/db", "BEADS_DOLT_PASSWORD": "tracker fixture",
        }):
            (Path(directory) / ".beads").mkdir()
            with patch.object(sync.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, stdout="[]",
            )) as run:
                self.assertEqual(sync.call(["bd", "list"], directory), [])
            env = run.call_args.kwargs["env"]
            self.assertFalse(any(key.startswith("TIXOLOGY_") for key in env))
            self.assertNotIn("BEADS_DB", env)
            self.assertEqual(env["BEADS_DIR"], str(Path(directory) / ".beads"))
            self.assertEqual(env["BEADS_DOLT_PASSWORD"], "tracker fixture")

    def test_batch_failure_does_not_block_later_tasks(self):
        config = {"origin": "http://localhost", "project": "p", "scope": "/task/sync/",
                  "tracker": "/unused", "prefix": "bd"}
        nodes = [self.node(f"task-{index}", f"/task/sync/task-{index}/", "Title") for index in range(51)]
        batch_sizes = []

        def command(args, cwd, body=None):
            if "export" in args:
                return {"@graph": nodes}
            if "list" in args:
                batch_sizes.append(len(args[-1].removeprefix("--id=").split(",")))
                if len(batch_sizes) == 1:
                    raise sync.SyncError("tracker lookup failed")
                return []
            return {"id": args[-1], "path": f"/task/sync/{args[-1]}/", "status": "open"}

        with patch.object(sync, "call", side_effect=command):
            self.assertEqual(sync.poll(config, check=True), {
                "current": 0, "updated": 0, "pending": 1, "failed": 50,
            })
        self.assertEqual(batch_sizes, [50, 1])

    @staticmethod
    def node(task, path, title, document=None):
        result = {
            "urn:tixology:vocab:" + key: [value]
            for key, value in {"id": task, "path": path, "title": title}.items()
        }
        result["urn:tixology:vocab:document"] = [
            {"@value": json.dumps(document or {"private": "credentials"})},
        ]
        return result


if __name__ == "__main__":
    unittest.main()
