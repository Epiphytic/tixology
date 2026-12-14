"""Common bounded JSON and outcome types for provider evidence."""

from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
import json
import re

MAX_JSON = 4 * 1024 * 1024


@dataclass(frozen=True)
class Observation:
    outcome: str
    reason: str
    observed_at: int = 0
    expires_at: int = 0
    summary: dict = field(default_factory=dict)
    review_credit: bool = False


def canonical(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True,
                      allow_nan=False).encode()


def digest(data):
    return sha256(data).hexdigest()


def fields(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() <= set(required) | set(optional):
        raise ValueError("invalid evidence fields")


def token(value, label):
    if not isinstance(value, str) or not value.strip() or len(value.encode()) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"invalid {label}")
    return value


def number(value, label):
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError(f"invalid {label}")
    return value


def hex_id(value, lengths, label):
    if not isinstance(value, str) or len(value) not in lengths or not re.fullmatch(r"[0-9a-f]+", value):
        raise ValueError(f"invalid {label}")
    return value


def instant(value):
    timepoint = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timepoint.utcoffset() is None:
        raise ValueError("provider timestamp has no timezone")
    return int(timepoint.timestamp())


def read_json(data):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def unsupported_constant(_):
        raise ValueError("non-finite JSON number")

    if len(data) > MAX_JSON:
        raise ValueError("provider response exceeds size limit")
    return json.loads(data, object_pairs_hook=object_pairs, parse_constant=unsupported_constant)
