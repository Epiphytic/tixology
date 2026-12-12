"""Use P9L_CLI for signed local patch decisions in a disposable project."""
from functools import partial
import json
import os
from pathlib import Path
import subprocess

from rdf_revision_index import PROJECT, SECRET
from schema_enforce import BRANCH, run, signed_post
from schema_proposal import reviewer
from schema_stage_enforce import setup


def exercise(host, state, signer):
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        setup(post)
        reviewer(post, signer, 2)

        def cli(*args, key=SECRET, data=None):
            return json.loads(subprocess.check_output(
                [Path(os.environ["P9L_CLI"]).resolve(), *args], cwd=state.parent,
                input=json.dumps(data).encode() if data else b"", timeout=30,
                env={"HOME": str(state.parent), "TIXOLOGY_SECRET_KEY": key,
                     "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": PROJECT.split("/")[-1]}))

        graph = "<urn:claim> <urn:evidence> <urn:citation> ."
        binding = {"source": "notes", "destination": BRANCH}
        for version, (add, retract) in enumerate([(graph, ""), ("", graph)]):
            change = {**binding, "kind": "ontology_patch", "expected_version": version,
                      "add": add, "retract": retract}
            pid = cli("suggest", "-", key=f"{2:064x}", data=change)["id"]
            shown = cli("approvals", "show", pid)
            assert shown["id"] == pid and shown["outcome"] == "pending"
            receipt = cli("approve", pid)
            assert receipt["outcome"] == "approved" and cli("approve", pid) == receipt
            exported = post("/exports/turtle", {**binding, "mode": "import"})
            assert exported.strip() == add.encode()


if __name__ == "__main__":
    run(exercise)
