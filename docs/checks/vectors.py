# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Offline vectors only. The test private keys are public knowledge."""
import json
from datetime import datetime
from base64 import b64encode, b64decode
from hashlib import sha256
from pathlib import Path

from bech32 import bech32_decode, bech32_encode, convertbits
from coincurve import PrivateKey
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).parent
SCHEMA = json.loads((ROOT / "v1.schema.json").read_text())
MEDIA = "application/vnd.in-toto+json"
KEY = PrivateKey.from_int(1)


def npub(key):
    return bech32_encode("npub", convertbits(key.public_key_xonly.format(), 8, 5))


def canonical(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode()


def digest(payload):
    return sha256(f"DSSEv1 {len(MEDIA)} {MEDIA} {len(payload)} ".encode() + payload).digest()


def seal(statement, key=KEY):
    raw = canonical(statement)
    sig = key.sign_schnorr(digest(raw), aux_randomness=bytes(32))
    return dict(payloadType=MEDIA, payload=b64encode(raw).decode(),
                signatures=[dict(keyid=key.public_key_xonly.format().hex(), sig=b64encode(sig).decode())])


def require(ok):
    if not ok:
        raise ValueError("invalid check vector")


def verify(request, envelope):
    """Exercise the fixed fixture assignment, without granting admission."""
    def validate(name, value):
        Draft202012Validator(SCHEMA["$defs"][name], format_checker=FormatChecker()).validate(value)

    validate("request", request)
    validate("envelope", envelope)
    require(len(canonical(envelope)) <= 16384)
    signed, = envelope["signatures"]
    require(signed["keyid"] == KEY.public_key_xonly.format().hex())
    raw = b64decode(envelope["payload"], validate=True)
    sig = b64decode(signed["sig"], validate=True)
    require(len(raw) <= 8192 and KEY.public_key_xonly.verify(sig, digest(raw)))
    def reject_float(_):
        raise ValueError("expected an integer")

    statement = json.loads(raw, parse_float=reject_float)
    json.loads(canonical(request), parse_float=reject_float)
    require(raw == canonical(statement))
    validate("run", statement)
    run = statement["predicate"]
    require(run["listener"] == npub(KEY) and run["generation"] == 1)
    require(run["request_sha256"] == sha256(canonical(request)).hexdigest())
    for field in request.keys() - {"checks", "version", "state"}:
        require(request[field] == run[field])
    check = run["check"]
    require(check in request["checks"])
    require(len({c["check_id"] for c in request["checks"]}) == len(request["checks"]))
    require(statement["subject"] == [dict(name=run["archive"]["manifest"],
                                          digest=dict(sha256=run["archive"]["sha256"]))])
    for name in ("started_at", "stopped_at"):
        datetime.strptime(run[name], "%Y-%m-%dT%H:%M:%SZ")
    require(run["started_at"] <= run["stopped_at"])
    code = run["result_code"]
    require(run["signal"] is None or run["exit_code"] is None)
    if run["container"] == "unstarted":
        require(code in ("timeout", "cancelled", "infrastructure_error"))
        require(run["exit_code"] is None and run["signal"] is None)
    if not run["archive"]["complete"]:
        require(code == "infrastructure_error")
    if code == "passed":
        require(run["exit_code"] == 0)
    review = run["review"]
    if check["kind"] == "command":
        require(review is None)
        if code == "infrastructure_error" and run["archive"]["complete"]:
            require(run["exit_code"] is None and run["signal"] is None)
        if code == "failed":
            require(run["signal"] or run["exit_code"])
        return
    for field in ("author", "reviewer"):
        prefix, data = bech32_decode(check[field])
        require(prefix == "npub" and len(convertbits(data, 5, 8, False) or []) == 32)
    require(review is not None and check["author"] != check["reviewer"])
    require(check["reviewer"] == run["listener"])
    verdict = review["verdict"]
    expected = {field: check[field] for field in ("harness", "harness_version", "model")}
    if review["observed"] != expected:
        require(verdict == "execution_failure")
        if review["observed"] is not None:
            require(code == "infrastructure_error")
    if verdict == "approved":
        require(code == "passed" and review["blocking"] == 0)
    elif verdict == "execution_failure":
        require(code in ("timeout", "cancelled", "infrastructure_error"))
    else:
        require(code == "failed" and run["exit_code"] == 0)


def fixtures():
    common = dict(project="example", ticket="task/1", revision=1, repository="example/repo",
                  head="a"*40, tree="c"*40, request_id="req-1",
                  plan_sha256="d"*64, policy_sha256="e"*64)
    checks = [dict(kind="command", check_id="unit", version="1", argv=["cargo", "test", "--locked"]),
              dict(kind="pr_review", check_id="review", version="1", pr=7, base="b"*40,
                   diff_sha256="1"*64, author=npub(PrivateKey.from_int(2)), reviewer=npub(KEY),
                   harness="claude-code", model="claude-opus-5-6", harness_version="2.1.356",
                   prompt_sha256="2"*64)]
    request = dict(common, version=1, state="ready_for_ci", checks=checks)
    envelopes = []
    for i, check in enumerate(checks):
        manifest = f"archive/run-{i}"
        content = str(i)*64
        run = dict(common, request_sha256=sha256(canonical(request)).hexdigest(), check=check,
                   run_id=f"run-{i}", attempt=1, listener=npub(KEY), generation=1,
                   container=f"worker-{i}", image="sha256:"+"3"*64,
                   devcontainer=dict(repository="example/image", commit="d"*40,
                                     version="1", platform="linux/amd64"),
                   started_at="2026-01-01T00:00:00Z", stopped_at="2026-01-01T00:01:00Z",
                   exit_code=0, signal=None, result_code="passed",
                   archive=dict(manifest=manifest, sha256=content, complete=True),
                   error_tail=[], truncated=False, summary="Approved" if i else "Tests passed",
                   review=dict(verdict="approved", blocking=0, advisory=1,
                               observed={k: check[k] for k in ("harness", "harness_version", "model")})
                   if i else None)
        envelopes.append(seal(dict(_type="https://in-toto.io/Statement/v1",
                                   predicateType="https://tixology.org/check/v1",
                                   subject=[dict(name=manifest, digest=dict(sha256=content))],
                                   predicate=run)))
    return request, envelopes


if __name__ == "__main__":
    request, envelopes = fixtures()
    print(json.dumps(dict(request=request, envelopes=envelopes), indent=2))
