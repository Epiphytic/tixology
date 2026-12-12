"""Run with host, schema 93 predecessor and candidate executable or prebuilt TOML."""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from rdf_revision_index import ROUTE, manifest, validate_signed
from schema_registry import COMPANY, KEY, OPERATOR, PUBLISH, READ, build_signer, native, signed_post, worker


def exercise(open_host, old, new, state, signer):
    binding = {"destination": KEY["scope"], "source": "legacy"}
    graph = b"<urn:original> <urn:p> <urn:o> .\n"
    lookup = {**KEY, "branch": KEY["scope"]}
    export = {**binding, "mode": "import"}

    def publish(origin, source):
        stage = signed_post(origin, signer, ROUTE, {
            **binding, "source": source, "manifest": manifest([graph]),
            "expected_version": 0, "policy": "trust_import",
        })["id"]
        path = f"{ROUTE}/{stage}"
        signed_post(origin, signer, path + "/parts/0", graph)
        validate_signed(origin, signer, path + "/commit")
        assert signed_post(origin, signer, path + "/commit", {})["version"] == 1

    with open_host(state, old) as origin:
        signed_post(origin, signer, "/bootstrap", {"recipient": OPERATOR}, 201)
        publish(origin, binding["source"])
        signed_post(origin, signer, READ, lookup, 404)
        assert signed_post(origin, signer, "/exports/turtle", export) == graph
    with open_host(state, new) as origin:
        assert signed_post(origin, signer, "/exports/turtle", export) == graph
        receipt = signed_post(origin, signer, PUBLISH, {**KEY, "turtle": COMPANY})
        publish(origin, "unconfigured")
    with open_host(state, old) as origin:
        signed_post(origin, signer, "/exports/turtle", export, 500)
    with open_host(state, new) as origin:
        assert signed_post(origin, signer, READ, lookup) == {**receipt, "turtle": COMPANY}
        for source in ("legacy", "unconfigured"):
            assert signed_post(origin, signer, "/exports/turtle", {**export, "source": source}) == graph


if __name__ == "__main__":
    host, previous, current = sys.argv[1:]
    start = {"native": lambda s, p: native(s, executable=p),
             "workerd": lambda s, p: worker(s, config=p)}[host]
    with TemporaryDirectory() as temp:
        exercise(start, Path(previous).resolve(), Path(current).resolve(), Path(temp), build_signer())
    print(host, "schema upgrade passed")
