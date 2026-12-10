"""Run one signed Geas qualification workload through both production handlers."""

import argparse
import gzip
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile

from rdflib.compare import isomorphic

from geas_fixture import build, json_bytes, read_graph, sha256, verify_evidence, verify_pin


QA = Path(__file__).resolve().parent
ROOT = QA.parent
NATIVE = ROOT / "crates/native"
IDENTITY = ROOT / "crates/identity"
WORKER = ROOT / "crates/worker"
ORIGIN = "https://geas-qualification.invalid"
PROJECT = "/projects/geas-qualification"
DESTINATION = "/spec/geas/"
MAX_BODY = 64 * 1024
REQUEST_LIMIT = {"error": "request body too large"}
GRAPH_LIMIT = {"error": "RDF graph exceeds processing limits"}
CREATED = {"created": 1, "updated": 0, "skipped": 0}
SKIPPED = {"created": 0, "updated": 0, "skipped": 1}
SEED = "<urn:tix:test:s> <urn:tix:test:p> <urn:tix:test:o> .\n"


def envelope(source, turtle, **options):
    return {"destination": DESTINATION, "source": source, "format": "turtle",
            "content": turtle, **options}


def prefixed_triples(count):
    return "@prefix : <urn:tix:test:> .\n" + "".join(f":s{i} :p :o .\n" for i in range(count))


def expanded_limit_graph(over):
    # A 1,024-triple graph with 256 expanded bytes per triple. Only the last
    # object grows in the over-limit case, while the HTTP input stays small.
    base = "urn:tix:test:"
    skeleton = f"<{base}s0000> <{base}p> <{base}o> .\n"
    long_base = base + "p" * (256 - len(skeleton))
    return (f"@prefix : <{base}> .\n@prefix long: <{long_base}> .\n"
            + "".join(f":s{i:04} long:p :o .\n" for i in range(1023))
            + f":s1023 long:p :{'oo' if over else 'o'} .\n")


def cases(turtle, operator, samples):
    requests = []

    def post(label, route, payload, status, expected=None, *, timing=None, capture=False):
        body = json_bytes(payload).decode()
        requests.append({"label": label, "route": route, "body": body,
                         "status": status, "expected": expected, "timing": timing, "capture": capture})

    def import_rdf(label, source, graph, status=200, expected=CREATED, **options):
        post(label, "/imports", envelope(source, graph, **options), status, expected)

    def export_rdf(label, source, *, timing=None):
        post(label, "/exports/turtle", {"mode": "import", "destination": DESTINATION, "source": source},
             200, timing=timing, capture=True)

    post("bootstrap", "/bootstrap", {"recipient": operator}, 201)
    expected = read_graph(turtle)
    compact = expected.serialize(format="turtle")
    # The pinned Geas export contains no blank nodes. Use its declared namespaces
    # to keep the reordered triples within the one-request size limit.
    namespaces = expected.namespace_manager
    statements = [" ".join(term.n3(namespaces) for term in triple) + " .\n" for triple in expected]
    declarations = "".join(f"@prefix {prefix}: <{iri}> .\n"
                           for prefix, iri in sorted(namespaces.namespaces()))
    reordered = declarations + "".join(sorted(statements, reverse=True))
    if not isomorphic(expected, read_graph(reordered)):
        raise ValueError("reordered Turtle changed the Geas graph")
    if not isomorphic(expected, read_graph(compact)):
        raise ValueError("compact Turtle changed the Geas graph")
    import_rdf("compact-geas", "compact-geas", compact)
    export_rdf("compact-export", "compact-geas")
    import_rdf("geas-without-prefixes", "geas-without-prefixes", expected.serialize(format="nt"),
               413, REQUEST_LIMIT)
    for index in range(samples + 1):
        source = f"fluoridation-{index:03}"
        body = envelope(source, turtle)
        for operation, result in (("create", CREATED), ("replay", SKIPPED)):
            post(f"geas-{operation}-{index}", "/imports", body, 200, result,
                 timing=f"geas-{operation}" if index else None)
        if index == 0:
            import_rdf("geas-replay-compact", source, compact, expected=SKIPPED)
            export_rdf("geas-export-first", source)
            import_rdf("geas-replay-reordered", source, reordered, expected=SKIPPED)
            import_rdf("geas-reject-changed", source, reordered + SEED, status=409, expected=None)
            export_rdf("geas-export-after-replays", source)
    for index in range(samples):
        export_rdf(f"geas-export-warm-{index}", "fluoridation-000", timing="geas-export-warm")

    for size in (MAX_BODY - 1, MAX_BODY, MAX_BODY + 1):
        source = f"body-{size}"
        padding = size - len(json_bytes(envelope(source, SEED + "#")))
        import_rdf(source, source, SEED + "#" + "a" * padding,
                   200 if size <= MAX_BODY else 413, CREATED if size <= MAX_BODY else REQUEST_LIMIT)
        assert len(requests[-1]["body"].encode()) == size

    for count in (1_000, 2_048, 2_049, 10_000, 100_000):
        source = f"triples-{count}"
        turtle_input = prefixed_triples(count)
        if len(json_bytes(envelope(source, turtle_input))) > MAX_BODY:
            status, result = 413, REQUEST_LIMIT
        else:
            status, result = (200, CREATED) if count <= 2_048 else (413, GRAPH_LIMIT)
        import_rdf(source, source, turtle_input, status, result)
    for count in (256, 257):
        source = f"blanks-{count}"
        blank_graph = "@prefix : <urn:tix:test:> .\n" + "".join(f"_:b{i} :p :o .\n" for i in range(count))
        import_rdf(source, source, blank_graph, 200 if count == 256 else 413,
                   CREATED if count == 256 else GRAPH_LIMIT)
    import_rdf("expanded-262144", "expanded", expanded_limit_graph(False))
    import_rdf("expanded-262145", "expanded", expanded_limit_graph(True), 413, GRAPH_LIMIT, policy="trust_import")
    export_rdf("expanded-after-rejected-replacement", "expanded")

    for index in range(257):
        node = f"local-{index:03}"
        post(node, "/nodes", {"id": node, "title": node, "path": f"{DESTINATION}{node}/"}, 201)
    for count in (256, 257):
        references = "@prefix n: <urn:tixology:node:geas-qualification:> .\n" + "".join(
            f"<urn:tix:test:s> <urn:tix:test:p> n:local-{index:03} .\n" for index in range(count)
        )
        import_rdf(f"local-refs-{count}", "local-refs", references,
                   200 if count == 256 else 413, CREATED if count == 256 else GRAPH_LIMIT,
                   policy="trust_import")
    export_rdf("local-refs-after-rejected-replacement", "local-refs")
    return requests


def assess(host, requests, responses, fixture):
    if len(responses) != len(requests):
        raise ValueError(f"{host}: expected {len(requests)} responses, got {len(responses)}")
    timings = {}
    limits = {}
    original = read_graph(fixture.turtle)
    for sent, response in zip(requests, responses):
        label = sent["label"]
        status, body = response["status"], response["body"]
        if label != response["label"] or status != sent["status"]:
            raise ValueError(f"{host}: {label} returned status {status}, expected {sent['status']}")
        if sent["expected"] is not None and json.loads(body) != sent["expected"]:
            raise ValueError(f"{host}: {label} returned an unexpected receipt")
        if sent["timing"]:
            timings.setdefault(sent["timing"], []).append(response["elapsed_ms"])
        if label == "geas-without-prefixes" or re.match(r"(body|triples|blanks|expanded|local-refs)-\d", label):
            limits[label] = {"request_bytes": len(sent["body"].encode()), "status": status,
                             "ms": round(response["elapsed_ms"], 3)}
        if not sent["capture"]:
            continue
        if response["mime"] != "text/turtle":
            raise ValueError(f"{host}: {label} did not return Turtle")
        if response["version"] != "1":
            raise ValueError(f"{host}: {label} did not return the original graph version")
        actual = read_graph(body)
        if label.startswith(("geas-export", "compact-export")):
            if not isomorphic(actual, original):
                raise ValueError(f"{host}: {label} changed the Geas graph")
            verify_evidence(actual, fixture)
        elif label == "expanded-after-rejected-replacement":
            if not isomorphic(actual, read_graph(expanded_limit_graph(False))):
                raise ValueError(f"{host}: expanded graph changed after rejection")
        elif label == "local-refs-after-rejected-replacement" and len(actual) != 256:
            raise ValueError(f"{host}: local references changed after rejection")
    first = next(result for result in responses if result["label"] == "geas-export-first")
    exported = first["body"].encode()
    return {"cases": len(responses), "limits": limits,
            "geas_export": {"bytes": len(exported), "sha256": sha256(exported),
                            "first_ms": round(first["elapsed_ms"], 3)},
            "ms": {label: {"samples": len(values), "p50": round(statistics.median(values), 3),
                           "p95": round(sorted(values)[math.ceil(0.95 * len(values)) - 1], 3)}
                   for label, values in timings.items()}}


def sign_requests(signer, turtle, samples):
    # Disposable test identity. Never use a configured signer or print headers.
    signer_env = {"TIXOLOGY_SECRET_KEY": f"{1:064x}"}
    operator = subprocess.check_output([signer, "pubkey"], env=signer_env, text=True).strip()
    requests = cases(turtle, operator, samples)
    for request in requests:
        target = PROJECT + request["route"]
        signature = subprocess.check_output([signer, "sign", "POST", ORIGIN + target],
                                            env=signer_env, input=request["body"].encode())
        request.update(target=target, authorization=signature.decode().strip())
    return {"origin": ORIGIN, "operator": operator, "requests": requests}


def run_native(directory, vectors, env):
    output = directory / "native-results.json"
    subprocess.run(["cargo", "test", "--locked", "--release", "--manifest-path", NATIVE / "Cargo.toml",
                    "--bin", "tixology-native", "geas_qualification::signed_fixture", "--", "--ignored", "--exact"],
                   check=True, env={**env, "TIX_GEAS_VECTORS": str(vectors), "TIX_GEAS_RESULTS": str(output)},
                   stdout=subprocess.DEVNULL)
    return json.loads(output.read_bytes())


def run_worker(workerd, directory, env):
    for path in (QA / "fixtures/geas-workerd.capnp", QA / "fixtures/geas-workerd.mjs",
                 WORKER / "build/index.js", WORKER / "build/index_bg.wasm"):
        shutil.copyfile(path, directory / path.name)
    (directory / "geas-storage").mkdir()
    log = subprocess.check_output([workerd, "test", "geas-workerd.capnp"], env=env, cwd=directory, text=True)
    prefix = "GEAS_RESULT "
    return [json.loads(line.split(prefix, 1)[1]) for line in log.splitlines() if prefix in line]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("geas_checkout", type=Path)
    parser.add_argument("--workerd", default="workerd")
    parser.add_argument("--samples", type=int, default=20)
    options = parser.parse_args()
    if not 1 <= options.samples <= 100:
        parser.error("--samples must be between 1 and 100")

    env = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR", "CARGO_NET_OFFLINE") if name in os.environ}
    subprocess.run(["cargo", "build", "--locked", "--release", "--manifest-path", IDENTITY / "Cargo.toml"],
                   check=True, env=env)
    subprocess.run(["cargo", "test", "--locked", "--release", "--manifest-path", NATIVE / "Cargo.toml",
                    "--bin", "tixology-native", "--no-run"], check=True, env=env)
    with tempfile.TemporaryDirectory(prefix="tix-geas-qualification-") as temp:
        directory = Path(temp).resolve()
        fixture = build(options.geas_checkout, directory)
        verify_pin(fixture)
        signer = IDENTITY / "target/release/tixology-sign"
        signed = sign_requests(signer, fixture.turtle.decode(), options.samples)
        requests = signed["requests"]
        vectors = directory / "geas-requests.json"
        with open(vectors, "wb", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
            stream.write(json_bytes(signed))
        native = assess("native", requests, run_native(directory, vectors, env), fixture)
        worker = assess("workerd", requests, run_worker(options.workerd, directory, env), fixture)
        if native["geas_export"]["sha256"] != worker["geas_export"]["sha256"]:
            raise ValueError("native and workerd exported different Geas snapshots")
        wasm = (WORKER / "build/index_bg.wasm").read_bytes()
        shim = (WORKER / "build/index.js").read_bytes()
        expected = read_graph(fixture.turtle)
        request_sizes = {item["label"]: len(item["body"].encode()) for item in requests}
        sizes = {"geas_turtle": len(fixture.turtle), "geas_envelope": request_sizes["geas-create-0"],
                 "compact_envelope": request_sizes["compact-geas"],
                 "corpus_bytes": sum((fixture.checkout / path).stat().st_size for path in fixture.source_files.values()),
                 "expanded": len(expected.serialize(format="nt").encode()),
                 "worker_wasm_and_shim": len(wasm) + len(shim),
                 "worker_wasm_and_shim_gzip": len(gzip.compress(wasm + shim, mtime=0))}
        print(json.dumps({"sizes": sizes, "native": native, "workerd": worker}, indent=2))


if __name__ == "__main__":
    main()
