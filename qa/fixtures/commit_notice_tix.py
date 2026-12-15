"""Test-only Tix protocol stand-in. All credentials and signatures are synthetic."""

import hashlib
import hmac
import json
import os
import sys

body = json.load(sys.stdin)
args = sys.argv[1:]


def proof(handle, oid):
    text = f"{body['scope']}:{oid}".encode()
    return hmac.new(handle.encode(), text, hashlib.sha256).hexdigest()


if args[:2] == ["learn", "commit-origin"]:
    if args[2] == "session":
        print(json.dumps({"session": os.environ["TIXOLOGY_MEMORY_SESSION"]}))
    elif args[2] == "sign":
        handle = os.environ["TIXOLOGY_MEMORY_SESSION"]
        print(json.dumps({"session": handle, "proofs": [
            handle + proof(handle, item["oid"]) for item in body["items"]
        ]}))
    elif args[2] == "verify":
        output = []
        for item in body["items"]:
            handle, signature = item["proof"][:64], item["proof"][64:]
            output.append(handle if hmac.compare_digest(signature, proof(handle, item["oid"])) else None)
        print(json.dumps(output))
    else:
        sys.exit(2)
elif args[4:6] == ["request", "POST"]:
    ticket = args[6].split("/")[2]
    deny = "removed" in body["paths"]
    result = dict(format="path-policy-v1", project=args[3], ticket=ticket, revision=body["revision"],
                  paths=body["paths"], rules=[], ready=True, unresolved_paths=False,
                  requirements=[dict(effect="forbid", kind="permission", action="read")] if deny else [])
    print(json.dumps(result))
else:
    sys.exit(2)
