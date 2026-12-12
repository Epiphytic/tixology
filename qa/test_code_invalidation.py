"""Exercise the disposable installed plugin via TIX_INVALIDATION_PLUGIN."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(os.environ["TIX_INVALIDATION_PLUGIN"]) / "scripts"))
import code_index_cache as cache
import code_index_dirty as dirty


MOD = f"python/{'a' * 64}.ttl"
ROOT = "manifest/root.json"
OUTPUT = "docs/ontology/code"
SETTINGS = {"generator": "fixture"}


def digest(*fields):
    return hashlib.sha256(b"".join(len(x).to_bytes(8, "big") + x for x in fields)).hexdigest()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode() + b"\n"


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name).resolve()
        self.git("init", "-q", "--template=")
        self.write("sample.py", "def first(): pass\n")
        self.git("add", "sample.py")
        self.calls = []
        self.hint = self.repo / ".git/tix-code-index/dirty"

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo)

    def write(self, name, data):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)

    def refresh(self, selected):
        self.calls.append(selected)
        data = (self.repo / "sample.py").read_bytes()
        artifacts = {MOD: data, "index.ttl": b"# fixture\n"}
        for name, raw in artifacts.items():
            self.write(f"{OUTPUT}/{name}", raw)

        def leaf(items):
            entries = [{"path": p, "role": role, "digest": sha(raw)}
                       for p, role, raw in sorted(items)]
            raw = encode({"format": "tix-code-manifest-v1", "node": {"kind": "leaf", "entries": entries}})
            name = digest(b"tix-code-manifest/leaf/v1", raw)
            self.write(f"{OUTPUT}/manifest/{name}.json", raw)
            return {"first": entries[0]["path"], "last": entries[-1]["path"],
                    "count": len(entries), "digest": name}

        generated = leaf((p, "turtle", raw) for p, raw in artifacts.items())
        inputs = {"tree": leaf([("sample.py", "python", data)]), "settings": SETTINGS}
        root = {"format": "tix-code-manifest-v1", "limits": [64, 65536, 8, 1048576, 262144],
                "input_digest": digest(b"tix-code-manifest/input/v1", encode(inputs)),
                "input": inputs, "generated": generated}
        self.write(f"{OUTPUT}/{ROOT}", encode(root))
        for path in (self.repo / OUTPUT / "manifest").glob("*.json"):
            if path.name != "root.json" and path.stem not in (inputs["tree"]["digest"], generated["digest"]):
                path.unlink()
        return True

    def lookup(self, refresh=None, dependencies=None):
        return cache.lookup(self.repo, SETTINGS, refresh or self.refresh, dependencies)

    def test_content_hit_and_external_edit_rebuild(self):
        first = self.lookup()
        self.assertEqual(first.status, "refreshed")
        proof = cache.VerifiedDependencies(first.handle.root, {"sample.py": MOD},
                                           {MOD: (), "index.ttl": (MOD,)})
        os.utime(self.repo / "sample.py", ns=(0, 0))
        self.write(".git/tix-code-index/dirty", '"sample.py"\n')
        self.write("untracked.py", "ignored")
        self.assertEqual(self.lookup().status, "current")
        self.assertEqual(self.calls, [None])
        self.write("sample.py", "def new(): pass\n")
        second = self.lookup(dependencies=proof)
        self.assertEqual(second.status, "refreshed")
        self.assertEqual(self.calls[-1], ("index.ttl", MOD))
        self.assertEqual(second.handle.files[MOD], b"def new(): pass\n")
        self.assertEqual(self.lookup().status, "current")

    def event(self, tool="Edit", path="sample.py"):
        return {"hook_event_name": "PostToolUse", "cwd": str(self.repo), "tool_name": tool,
                "tool_input": {"file_path": path}, "tool_response": {"filePath": path}}

    def mark(self, event):
        with patch.dict(os.environ, {"TIX_CODE_INDEX_DIRTY": "1",
                                     "TIXOLOGY_TURN_BINDING": "/fixture-binding"}):
            dirty.record(event)

    def test_edit_marker_filters_failed_unbound_and_pre_invocation(self):
        with patch.dict(os.environ, {"TIX_CODE_INDEX_DIRTY": ""}):
            with patch("subprocess.run", side_effect=AssertionError("must not spawn")):
                dirty.record(self.event())
        self.assertFalse(self.hint.exists())
        self.mark({**self.event(), "hookEventName": "PreInvocation", "hook_event_name": None})
        self.mark({**self.event(), "tool_response": {"error": "failed"}})
        self.mark(self.event(path="../outside.py"))
        self.assertFalse(self.hint.exists())
        for name in ("Edit", "Write", "MultiEdit"):
            self.mark(self.event(tool=name))
        self.assertEqual(self.hint.read_text().splitlines(), ['"sample.py"'] * 3)
        self.assertEqual(self.hint.stat().st_mode & 0o777, 0o600)

    def test_codex_patch_marker_keeps_paths_only(self):
        text = "*** Begin Patch\n*** Update File: sample.py\n*** Move to: other.py\n+SECRET\n*** End Patch"
        self.mark({**self.event(tool="apply_patch"), "tool_input": {"command": text},
                   "tool_response": "Exit code: 0\nWall time: 0 seconds\nOutput:\nSuccess. Updated the following files:\nM sample.py"})
        self.assertEqual(self.hint.read_text().splitlines(), ['"other.py"', '"sample.py"'])


    def test_hit_rechecks_inputs(self):
        self.assertEqual(self.lookup().status, "refreshed")
        prior = (self.hint.parent / "state.json").read_bytes()
        verified = cache.verified

        def racing(*args):
            handle = verified(*args)
            self.write("sample.py", "changed during verification")
            return handle

        with patch.object(cache, "verified", side_effect=racing):
            result = self.lookup()
        self.assertEqual(result.status, "stale")
        self.assertIsNone(result.handle)
        self.assertEqual((self.hint.parent / "state.json").read_bytes(), prior)

if __name__ == "__main__":
    unittest.main()
