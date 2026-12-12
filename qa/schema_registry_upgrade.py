"""Run with host, predecessor and current binaries or TOMLs. Append predecessor version 94 to 96, default 93."""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from rdf_revision_index import ROUTE, manifest, validate_signed
from schema_registry import COMPANY, KEY, OPERATOR, PUBLISH, READ, build_signer, native, signed_post, worker


def exercise(open_host, old, new, state, signer, previous_version):
    binding = {"destination": KEY["scope"], "source": "legacy"}
    graph = b"<urn:original> <urn:p> <urn:o> .\n"
    lookup = {**KEY, "branch": KEY["scope"]}
    preview = {**lookup, "id": "upgrade", "step": 0}
    activation = {**lookup, "mode": "enforce", "expected_generation": 0, "id": "call", "preview": "upgrade"}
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
        if previous_version >= 94:
            saved = signed_post(origin, signer, PUBLISH, {**KEY, "turtle": COMPANY})
            if previous_version >= 95:
                assert signed_post(origin, signer, "/schemas/preview", preview)["complete"]
                if previous_version == 96:
                    original = signed_post(origin, signer, "/schemas/activate", activation)
            else:
                signed_post(origin, signer, "/schemas/preview", preview, 404)
        else:
            signed_post(origin, signer, READ, lookup, 404)
        assert signed_post(origin, signer, "/exports/turtle", export) == graph
    with open_host(state, new) as origin:
        assert signed_post(origin, signer, "/exports/turtle", export) == graph
        receipt = signed_post(origin, signer, PUBLISH, {**KEY, "turtle": COMPANY})
        if previous_version >= 94:
            assert receipt == saved
            report = signed_post(origin, signer, "/schemas/preview", preview)
            assert report["digest"] == saved["digest"] and report["done"] and report["complete"]
            assert report["subjects"] == 1 and report["findings"] == 0
        if previous_version >= 95:
            pin = signed_post(origin, signer, "/schemas/activate", activation)
            if previous_version == 96:
                assert pin == original
            assert pin == {**lookup, "mode": "enforce", "generation": 1, "digest": saved["digest"]}
        publish(origin, "unconfigured")
    with open_host(state, old) as origin:
        signed_post(origin, signer, "/exports/turtle", export, 500)
    with open_host(state, new) as origin:
        assert signed_post(origin, signer, READ, lookup) == {**receipt, "turtle": COMPANY}
        if previous_version >= 94:
            signed_post(origin, signer, "/schemas/preview", preview, 409)
        if previous_version >= 95:
            assert signed_post(origin, signer, "/schemas/effective", {"branch": KEY["scope"]}) == {"pin": pin}
        if previous_version == 96:
            assert signed_post(origin, signer, "/schemas/activate", activation) == original
        for source in ("legacy", "unconfigured"):
            assert signed_post(origin, signer, "/exports/turtle", {**export, "source": source}) == graph


if __name__ == "__main__":
    host, previous, current, *version = sys.argv[1:]
    assert version in ([], ["94"], ["95"], ["96"])
    start = {"native": lambda s, p: native(s, executable=p),
             "workerd": lambda s, p: worker(s, config=p)}[host]
    with TemporaryDirectory() as temp:
        exercise(start, Path(previous).resolve(), Path(current).resolve(), Path(temp), build_signer(), int(version[0]) if version else 93)
    print(host, "schema upgrade passed")
