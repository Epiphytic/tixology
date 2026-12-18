#!/usr/bin/env python3
"""Read one source version advertised in the current signed worker intake."""

import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

from intake import CONTEXT, MAX_INTAKE_BYTES, RDF_STAGE_PROTOCOL, RDF_STAGE_READ
from tix_command import tix_binary

MAX_PARTS = 64
# Match the single-publication limit in crates/domain/src/imports/stage.rs.
MAX_BYTES = 5 * 1024 * 1024 // 2
READ_SECONDS = 120


def selected_source(destination, source):
    path = Path(os.environ[CONTEXT])
    if not path.is_absolute():
        raise ValueError("the claim context path must be absolute")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077):
            raise ValueError("a private claim context is required")
        content = stream.read(MAX_INTAKE_BYTES + 1)
    if len(content) > MAX_INTAKE_BYTES:
        raise ValueError("claim context exceeds its size limit")
    entries = json.loads(content)["intake"]["project_ontologies"]
    matches = [entry for entry in entries if entry.get("destination") == destination
               and entry.get("source") == source]
    if len(matches) != 1:
        raise ValueError("the exact source is unavailable in this claim context")
    return matches[0]


def read_source(source):
    delivery = source.get("delivery")
    if not isinstance(delivery, dict) or delivery.get("protocol") != RDF_STAGE_PROTOCOL:
        raise ValueError("the source does not advertise staged RDF reads")
    parts, size, version = delivery["parts"], delivery["bytes"], source["version"]
    if (delivery.get("route") != RDF_STAGE_READ or type(parts) is not int or not 0 <= parts <= MAX_PARTS
            or type(size) is not int or not 0 <= size <= MAX_BYTES or bool(parts) != bool(size)
            or type(version) is not int or version < 1):
        raise ValueError("invalid staged RDF delivery metadata")
    binary = tix_binary()
    deadline = time.monotonic() + READ_SECONDS
    data = bytearray()
    for index in range(parts):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("staged RDF read exceeded its time limit")
        query = {field: source[field] for field in ("destination", "source", "version")}
        query["part"] = index
        response = subprocess.run(
            [binary, "request", "POST", RDF_STAGE_READ, "--json", "-"],
            input=json.dumps(query), text=True, capture_output=True, check=True,
            timeout=min(15, remaining),
        )
        page = json.loads(response.stdout)
        expected_next = index + 1 if index + 1 < parts else None
        if (not isinstance(page, dict) or any(page.get(key) != value for key, value in query.items())
                or "next_part" not in page or page["next_part"] != expected_next
                or not isinstance(page.get("turtle"), str)):
            raise ValueError("staged RDF page does not match the selected source version")
        data.extend(page["turtle"].encode("utf-8"))
        if len(data) > size:
            raise ValueError("staged RDF read exceeds the declared size")
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", required=True)
    parser.add_argument("source")
    args = parser.parse_args()
    try:
        sys.stdout.buffer.write(read_source(selected_source(args.destination, args.source)))
    except (OSError, ValueError, AttributeError, TypeError, KeyError, subprocess.SubprocessError):
        sys.exit("Tixology could not read the selected staged ontology. Verify your current scope and retry.")
