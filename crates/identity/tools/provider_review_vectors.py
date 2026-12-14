# /// script
# requires-python = ">=3.11"
# dependencies = ["securesystemslib==1.4.0", "coincurve==21.0.0"]
# ///
"""Generate disposable review evidence for the provider consumer tests."""

import argparse
from copy import deepcopy
import json
from pathlib import Path

from coincurve import PrivateKey
from decision_vectors import envelope
from provider_model import canonical, digest

DESTINATION = Path(__file__).resolve().parents[1] / "tests/fixtures/provider-review-v1.json"
NOW = 1797239000


def vectors():
    context = dict(project="fixture", workflow_digest="e" * 64, policy_digest="f" * 64,
                   ticket="fixture-ticket", revision=1, artifact_event="d" * 64,
                   repository="example/project", base="b" * 40, head="a" * 40,
                   action="review", operation_id="fixture-independent-review", environment="test")
    subject = dict(name="fixture.bin", digest=dict(sha256="c" * 64))
    native = dict(decision="approve", score_hundredths=825, blocking_findings=[], rationale="Reviewed the exact artifact.",
                  links=["https://github.com/example/project/pull/12#pullrequestreview-9"])
    results = []
    for number, grant in [(1, "first-grant"), (1, "renewed-grant"), (2, "other-reviewer")]:
        signer = PrivateKey.from_int(number)
        public = signer.public_key_xonly.format().hex()
        scope = dict(context=context, grant=grant, upstream_receipt_digest=digest(canonical(native)))
        authority = dict(subject=subject, scope=scope, signer=public, provider_version="fixture-v1",
                         valid_from=NOW - 100, valid_until=NOW + 3600)
        vote = dict(decision="approve", issued_at=NOW - 30, expires_at=NOW + 1800, receipt=grant)
        statement = {"_type": "https://in-toto.io/Statement/v1", "subject": [subject],
                     "predicateType": "https://tixology.dev/attestations/decision/v1",
                     "predicate": dict(scope=scope, provider=public, provider_version="fixture-v1", vote=vote)}
        signed = envelope(statement, signer)
        results.append(dict(authority=authority, envelope=signed))
    other_pr = deepcopy(native)
    other_pr["links"] = ["https://github.com/example/project/pull/13"]
    scope = dict(context=context, grant="wrong-pr-grant", upstream_receipt_digest=digest(canonical(other_pr)))
    authority = dict(results[0]["authority"], scope=scope)
    statement["predicate"] = dict(scope=scope, provider=authority["signer"], provider_version="fixture-v1", vote=vote)
    return dict(report=native, results=results, other_pr=dict(report=other_pr, authority=authority, envelope=envelope(statement, PrivateKey.from_int(1))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    data = json.dumps(vectors(), indent=2).encode() + b"\n"
    if parser.parse_args().write:
        DESTINATION.write_bytes(data)
    elif data != DESTINATION.read_bytes():
        raise SystemExit("provider review fixtures differ")


if __name__ == "__main__":
    main()
