"""Verify both directions of the schema 98 staged-validation upgrade."""

from functools import partial
from pathlib import Path
from sys import argv
from tempfile import TemporaryDirectory

from schema_stage_enforce import ACT, build_signer, native, setup, signed_post, upload, validate, worker


def exercise(old, current, state, signer):
    good = b"<urn:x> <urn:p> <urn:o> .\n"
    with old(state) as origin:
        post = partial(signed_post, origin, signer)
        post(ACT, setup(post))
        route = upload(post, "legacy", good)
        validate(post, route)
        post(route, {}, 422)
    with current(state) as origin:
        post = partial(signed_post, origin, signer)
        post(route, {}, 409)
        validate(post, route)
        rejected = upload(post, "bad", b"<urn:x> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:research:Claim> .\n")
        validate(post, rejected)
        post(rejected, {}, 422)
    with old(state) as origin:
        post = partial(signed_post, origin, signer)
        for path in (route, rejected):
            post(path, {}, 422)
    with current(state) as origin:
        post = partial(signed_post, origin, signer)
        post(rejected, {}, 422)
        result = post(route, {})
        assert result["version"] == 1
        assert post(route, {}) == result


if __name__ == "__main__":
    name, before, after = argv[1:]
    def host(path):
        if name == "native":
            return partial(native, executable=Path(path).resolve())
        assert name == "workerd"
        return partial(worker, config=Path(path).resolve())

    with TemporaryDirectory() as directory:
        exercise(host(before), host(after), Path(directory) / "state", build_signer())
    print(name, "stage upgrade passed")
