"""Exercise the exact staged publication envelope on disposable signed hosts."""
import argparse
from contextlib import closing
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import struct
from tempfile import TemporaryDirectory

from rdf_publication_profile import summarize
from rdf_revision_index import (
    DESTINATION, OPERATOR, ROUTE, SECRET, build_signer, manifest, native, pack,
    project_db, signed_post, validate, worker,
)
from rdf_stage_proposal import signed_get

BINDING = {"destination": DESTINATION, "source": "boundary"}
READ = "/imports/rdf-neighborhood"
QUERY = {"root": "urn:root", "direction": "outgoing", "depth": 2,
         "predicates": ["urn:p"], "page_size": 64}
LIMIT = 48 * 1024
BRANCH = [f"urn:b:{i:02}" for i in range(63)]


def literal(i, length):
    prefix = f'<urn:s:{i}> <urn:p> "'.encode()
    suffix = b'" .\n'
    padding = length - len(prefix) - len(suffix)
    if padding < 0:
        raise ValueError("insufficient padding")
    return prefix + b"x" * padding + suffix


def fill(start, count, size):
    width, extra = divmod(size, count)
    return [literal(start+i, width + (i < extra)) for i in range(count)]


def fixture(over=None):
    # 64 entities on page one. Only the first child has a traversable edge.
    lines = [f"<urn:root> <urn:p> <{iri}> .\n".encode() for iri in BRANCH]
    lines.append(b"<urn:b:00> <urn:p> <urn:end> .\n")
    lines.extend(f'<{iri}> <urn:p> "leaf" .\n'.encode() for iri in BRANCH[1:] + ["urn:end"])
    # 79 count-limited parts, then 48 or 49 byte-limited parts, then the tail.
    short = 79 * 256
    long = 48 + (over == "parts")
    tail = 16 * 1024 + (over == "bytes")
    budget = 5 * 1024 * 1024 - long * LIMIT - 16 * 1024
    lines.extend(fill(len(lines), short-len(lines), budget - sum(map(len, lines))))
    lines.extend(literal(short+i, LIMIT) for i in range(long))
    lines.extend(fill(short+long, 20480 + (over == "statements") - short - long, tail))
    return pack(lines)


def snapshot(db):
    # Include existing committed receipts and open reservations, even for a
    # failed request against a different source. Never emit database contents.
    tables = ("rdf_stages", "rdf_stage_validation", "rdf_stage_parts", "rdf_transfer_payload_parts",
              "rdf_index_revisions", "rdf_index_parts", "rdf_publications", "import_graphs",
              "rdf_neighborhood_sessions")
    return tuple(sorted(db.execute(f"SELECT * FROM {table}")) for table in tables)


def reject(post, capture, route, payload, status, message):
    before = capture()
    reply = post(route, payload, status)
    if reply.get("error") != message:
        raise ValueError("unexpected rejection reason")
    after = capture()
    if after != before:
        raise ValueError("rejection changed stored state")


def readback(post, parts):
    h = sha256()
    for i, part in enumerate(parts):
        binding = {**BINDING, "version": 1}
        page = post(ROUTE + "/read", {**binding, "part": i})
        content = page["turtle"].encode()
        if (content != part or any(page[k] != v for k, v in binding.items())
                or page["next_part"] != (i + 1 if i + 1 < len(parts) else None)):
            raise ValueError("wrong signed part bytes or continuation")
        h.update(content)
    return h.hexdigest()


def query(post):
    first = post(READ, QUERY)
    if (first.get("complete", True) is not True or first["sha256"] is not None
            or not re.fullmatch("[a-f0-9]{64}", first["cursor"] or "")
            or len(first["entities"]) != 64):
        raise ValueError("incomplete first page")
    last = post(READ, {**QUERY, "cursor": first["cursor"]})
    actual = [(e["depth"], e["iri"]) for e in first["entities"] + last["entities"]]
    expected = [(0, QUERY["root"]), *((1, iri) for iri in BRANCH), (2, "urn:end")]
    if (last.get("complete", True) is not True or last["cursor"] is not None or actual != expected
            or not re.fullmatch("[a-f0-9]{64}", last["sha256"] or "")):
        raise ValueError("incorrect depth-two traversal")
    return last["sha256"]


def begin(source, parts):
    return {**BINDING, "source": source, "expected_version": 0, "manifest": manifest(parts)}


def upload(post, source, parts, times):
    opened = post(ROUTE, begin(source, parts))
    path = f"{ROUTE}/{opened['id']}"
    if opened["missing"] != list(range(len(parts))):
        raise ValueError("expected new transfer")
    for number, part in enumerate(parts):
        reply = post(f"{path}/parts/{number}", part, samples=times)
        if reply["missing"] != list(range(number + 1, len(parts))):
            raise ValueError("wrong accepted part set")
    return path


def part_checks(post, deny):
    large = literal(1, LIMIT + 1)
    many = b"".join(fill(0, 257, 16384))
    for body in (large, many):
        deny(ROUTE, begin("invalid", [body]), 400, "invalid staged RDF manifest")

    # The descriptor cannot legally advertise 257. Bind the actual length
    # and digest to isolate count validation from byte/digest mismatch.
    exact = literal(400, LIMIT)
    request = begin("count", [many, exact])
    data = bytearray.fromhex(request["manifest"])
    struct.pack_into(">I", data, 20, 256)
    stage = post(ROUTE, {**request, "manifest": data.hex()})
    path = f"{ROUTE}/{stage['id']}"
    deny(path + "/parts/1", large, 413, "request body too large")
    if post(path + "/parts/1", exact)["missing"] != [0]:
        raise ValueError("oversize part left a receipt")
    deny(path + "/parts/0", many, 400, "RDF part statement count does not match manifest")
    return path


def exercise(origin, signer, state):
    post = partial(signed_post, origin, signer)
    post("/bootstrap", {"recipient": OPERATOR}, 201)
    caps = signed_get(origin, signer, ROUTE, SECRET)
    if (caps["max_parts"], caps["max_bytes"], caps["max_statements"], caps["max_part_bytes"],
            caps["manifest_wire"]["max_statements_per_part"]) != (128, 5 * 1024 * 1024, 20480, LIMIT, 256):
        raise ValueError("unexpected advertised staging limits")

    timings = {"part": [], "advance": [], "commit": [], "read": []}
    parts = fixture()
    path = upload(post, BINDING["source"], parts, timings["part"])
    validate(partial(post, samples=timings["advance"]), path + "/commit")
    receipt = post(path + "/commit", {}, samples=timings["commit"])
    if receipt["version"] != 1 or receipt["state"] != "committed" or receipt["active"] is not True:
        raise ValueError("missing publication")
    checksum = readback(partial(post, samples=timings["read"]), parts)
    neighborhood = query(post)
    with closing(sqlite3.connect(f"{project_db(state).as_uri()}?mode=ro", uri=True)) as db:
        deny = partial(reject, post, partial(snapshot, db))
        for change in [{"depth": 3}, {"page_size": 65}]:
            deny(READ, {**QUERY, **change}, 400, "invalid RDF neighborhood query")
        # Abort only after the last snapshot. Asynchronous GC of an aborted
        # transfer would otherwise race comparisons for subsequent requests.
        pending = [part_checks(post, deny)]
        for variant in ("parts", "bytes", "statements"):
            excess = fixture(variant)
            message = "RDF publication exceeds staged limits"
            deny(ROUTE, {**begin(variant, excess), "mode": "proposal"}, 413, message)
            transfer = upload(post, variant, excess, None)
            for action in ("advance", "commit"):
                deny(f"{transfer}/{action}", {}, 413, message)
            pending.append(transfer)
        for transfer in pending:
            if post(transfer + "/abort", {})["state"] != "aborted":
                raise ValueError("failed to abort transfer")
        if db.execute("SELECT count(*) FROM rdf_stages WHERE version IS NULL AND expires_at>unixepoch()").fetchone() != (0,):
            raise ValueError("failed upload retained an open reservation")
    if post(path + "/commit", {}) != receipt or readback(post, parts) != checksum or query(post) != neighborhood:
        raise ValueError("failed requests changed committed result")
    return dict(parts=len(parts), statements=sum(p.count(b"\n") for p in parts),
                wire_bytes=sum(map(len, parts)), sha256=checksum, neighborhood_sha256=neighborhood,
                ms={label: summarize(times) for label, times in timings.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    hosts = {"native": partial(native, release=True, executable=args.native),
             "workerd": partial(worker, config=args.worker_config)}
    signer = build_signer()
    for name in [args.host] if args.host else hosts:
        with TemporaryDirectory(prefix="tix-staging-bounds-") as directory:
            state = Path(directory) / "state"
            with hosts[name](state) as origin:
                result = exercise(origin, signer, state)
        print(json.dumps(dict(host=name, **result), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
