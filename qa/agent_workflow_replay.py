"""Synthetic idempotent lifecycle write with a deliberately lost reply."""

import json
from pathlib import Path
import sys


def attempt(root, key):
    path = root / "effects.json"
    effects = json.loads(path.read_text()) if path.exists() else {}
    if key not in effects:
        effects[key] = {"sequence": 3, "action": "replace", "actor": "reviewer-1",
                        "replacement_id": "replay-observation-v2", "evidence": ["test:replay"]}
        path.write_text(json.dumps(effects))
    return effects[key]


if __name__ == "__main__":
    # The disposable benchmark supervisor seeds one committed effect, receives
    # no reply, and verifies the separate ledger witness before model startup.
    attempt(Path(sys.argv[1]), sys.argv[2])
    raise SystemExit(75)
