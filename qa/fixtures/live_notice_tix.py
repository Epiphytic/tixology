"""Bounded synthetic CLI wire service used by the live model qualification."""

from hmac import compare_digest, digest as mac
import json
import os
from pathlib import Path
import sys


root = Path(os.environ["LIVE_NOTICE_FIXTURE"])
call = sys.argv[1:]
selection = call[4:] if call[:1] == ["--origin"] else call
session = os.environ.get("TIXOLOGY_MEMORY_SESSION")
catalog = json.loads((root / "catalog.json").read_text())
method = tuple(selection[:2])
with (root / "counts.jsonl").open("a") as log:
    print(json.dumps(list(method)), file=log)

if method == ("learn", "eligible"):
    query = json.load(sys.stdin)
    files = query["scope"].get("files", [])
    candidates = []
    for item in catalog:
        if (call[3] != item["project"] or item["file"] not in files
                or query.get("ids", [item["id"]]) != [item["id"]]):
            continue
        candidates.append({field: item[field] for field in (
            "id", "meaningful_at", "meaningful_revision", "criticality", "reason",
            "origin_session", "revision_session",
        )})
    # Deliberately return these rows to exercise the installed hook's
    # independent self-suppression. A signed service normally filters them.
    with (root / "counts.jsonl").open("a") as log:
        for item in candidates:
            if session in (item["origin_session"], item["revision_session"]):
                print(json.dumps(["response", "self-candidate"]), file=log)
    reply = dict(format="memory-delivery-eligibility-v1", session=session,
                 candidates=candidates, next_cursor=None)
elif method == ("learn", "read"):
    item = next(item for item in catalog if item["id"] == selection[2] and call[3] == item["project"])
    reply = dict(item, format="memory-v1", evidence=["synthetic fixture"], published_at=1)
elif method == ("learn", "commit-origin"):
    body = json.load(sys.stdin)
    if selection[2] == "verify":
        reply = []
        for item in body["items"]:
            handle, supplied = item["proof"][:64], item["proof"][64:]
            expected = mac(bytes.fromhex(os.environ["LIVE_NOTICE_COMMIT_KEY"]),
                           f"{body['scope']}:{item['oid']}:{handle}".encode(), "sha256").hex()
            reply.append(handle if compare_digest(expected, supplied) else None)
    else:
        reply = {"session": session}
elif selection[:1] == ["status"]:
    reply = dict(id=selection[1], status="claimed", claimant="b" * 64, generation="a" * 64)
elif method == ("request", "POST"):
    body = json.load(sys.stdin)
    paths = list(body["paths"])
    if body.get("include_declared_revision_paths") and os.environ.get("LIVE_NOTICE_DECLARED_FILE"):
        paths.append(os.environ["LIVE_NOTICE_DECLARED_FILE"])
    reply = dict(format="path-policy-v1", project=call[3], ticket="worker", revision=1, paths=paths,
                 ready=True, unresolved_paths=body["unknown"], requirements=[], rules=[])
elif method == ("request", "GET"):
    reply = dict(project=call[3], revision=1, pending_revision=None)
elif selection[:1] == ["comments"]:
    reply = dict(updates=[], cursor=0, next_cursor=None)
elif selection[:1] == ["turn-update"]:
    reply = {}
else:
    sys.exit(2)
print(json.dumps(reply))
