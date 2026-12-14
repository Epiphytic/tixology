# /// script
# requires-python = ">=3.11"
# dependencies = ["securesystemslib==1.4.0", "coincurve==21.0.0"]
# ///
"""Regenerate the test-only Tix DSSE vectors with independent implementations."""

import argparse
from base64 import b64encode, urlsafe_b64encode
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from coincurve import PrivateKey, PublicKeyXOnly
from securesystemslib.dsse import Envelope

PAYLOAD_TYPE = "application/vnd.in-toto+json"
OUT = Path(__file__).resolve().parents[1] / "tests/fixtures/decision-v1.json"


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def envelope(artifact, key, encoding=b64encode, formatted=False):
    payload = json.dumps(artifact, ensure_ascii=False, indent=2).encode() if formatted else compact(artifact)
    preauth = Envelope(payload, PAYLOAD_TYPE, {}).pae()
    message = sha256(preauth).digest()
    signature = key.sign_schnorr(message, aux_randomness=bytes(32))
    assert PublicKeyXOnly(key.public_key_xonly.format()).verify(signature, message)
    assert not PublicKeyXOnly(key.public_key_xonly.format()).verify(signature, sha256(message).digest())
    return dict(payloadType=PAYLOAD_TYPE, payload=encoding(payload).decode(), signatures=[dict(
        keyid=key.public_key_xonly.format().hex(), sig=encoding(signature).decode(),
    )])


def vectors():
    trusted = PrivateKey.from_int(1)
    unrelated = PrivateKey.from_int(2)
    subject = dict(name="tix-fixture-é.bin", digest=dict(sha256="a" * 64))
    context = dict(project="fixture-project", workflow_digest="b" * 64, policy_digest="c" * 64,
                   ticket="fixtures/decision", revision=7, artifact_event="d" * 64,
                   repository="fixture/repository", base="e" * 40, head="f" * 40,
                   action="integrate", operation_id="fixture-op", environment="test")
    scope = dict(context=context, grant="fixture-grant", upstream_receipt_digest="0" * 64)
    pubkey = trusted.public_key_xonly.format().hex()
    authority = dict(subject=subject, scope=scope, signer=pubkey, provider_version="fixture-v1",
                     valid_from=100, valid_until=200)
    vote = dict(decision="approve", issued_at=120, expires_at=150, receipt="fixture-receipt")
    statement = {"_type": "https://in-toto.io/Statement/v1", "subject": [subject],
                 "predicateType": "https://tixology.dev/attestations/decision/v1",
                 "predicate": dict(scope=scope, provider=pubkey, provider_version="fixture-v1", vote=vote)}
    good = envelope(statement, trusted)
    alternative = envelope(statement, trusted, lambda data: urlsafe_b64encode(data).rstrip(b"="), True)
    alternative["signatures"][0]["keyid"] = unrelated.public_key_xonly.format().hex()
    wrong_subject = deepcopy(statement)
    wrong_subject["subject"][0]["digest"]["sha256"] = "3" * 64
    substituted = deepcopy(good)
    substituted["payload"] = b64encode(compact(wrong_subject)).decode()
    wrong_type = deepcopy(good)
    wrong_type["payloadType"] = "application/json"
    untrusted = envelope(statement, unrelated)
    untrusted["signatures"][0]["keyid"] = pubkey
    wrong_scope = deepcopy(statement)
    wrong_scope["predicate"]["scope"]["context"]["environment"] = "alternate-fixture"
    return dict(authority=authority, now=120, statement=statement, vectors=[
        dict(name=name, envelope=vector) for name, vector in [
            ("valid", good), ("valid-original-bytes-and-hint", alternative), ("substituted-payload", substituted),
            ("wrong-type", wrong_type), ("untrusted-issuer", untrusted),
            ("signed-wrong-subject", envelope(wrong_subject, trusted)),
            ("signed-wrong-scope", envelope(wrong_scope, trusted)),
        ]
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    bytes_ = json.dumps(vectors(), ensure_ascii=False, indent=2).encode() + b"\n"
    if parser.parse_args().write:
        OUT.write_bytes(bytes_)
    elif OUT.read_bytes() != bytes_:
        raise SystemExit("independently generated decision vectors differ")


if __name__ == "__main__":
    main()
