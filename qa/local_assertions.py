"""Exercise reviewed local assertions through signed host requests."""
from functools import partial
from hashlib import sha256

from schema_enforce import ACT, BRANCH, CLAIM, run, signed_post, validate
from schema_proposal import reviewer
from schema_stage_enforce import setup, upload


def exercise(host, state, signer):
    with host(state) as origin:
        post = partial(signed_post, origin, signer)
        pin = setup(post)
        author = reviewer(post, signer, 2)
        other = reviewer(post, signer, 3)

        def patch(source, add="", retract="", version=0, status=201, send=author):
            return send("/proposals", {"kind": "ontology_patch", "destination": BRANCH,
                        "source": source, "expected_version": version,
                        "add": add, "retract": retract}, status)

        def approve(proposal, status=200, send=post):
            return send(f"/proposals/{proposal['id']}/approve", {}, status)

        prefix = "x" * 230
        large = f"@prefix p: <urn:{prefix}> . " + " ".join(
            f'p:s{i:04} <urn:p> "v" .' for i in range(1024))
        patch("large", large, status=413)
        pending = patch("a", CLAIM)
        post(ACT, {**pin, "mode": "warn"})
        assert patch("warn", CLAIM, send=post)["warnings"] == {"complete": True, "count": 1}
        assert "warnings" not in patch("warn", CLAIM)
        schema = post(ACT, {**pin, "expected_generation": 1, "id": "two"})
        approve(pending, 422)
        assert patch("a", CLAIM, status=422) == {"error": "graph write rejected"}

        evidence = "<urn:item> <urn:research:evidence> <urn:citation> ."
        cited = CLAIM + " " + evidence
        rival = cited.replace("text", "other")
        binding = {"destination": BRANCH, "source": "a"}
        imported = {**binding, "format": "turtle", "content": rival, "policy": "trust_import"}
        refresh = {**imported, "source": "upstream"}
        post("/imports", refresh)
        patch("upstream", evidence, version=1, status=409)
        old = {"kind": "ontology_edit", "edits": [{**binding, "expected_version": 0, "content": rival}]}
        replacement = author("/proposals", old, 201)
        commit = upload(post, "a", b"<urn:s> <urn:p> <urn:o> .\n")
        validate(post, commit)
        first = patch("a", cited)
        stale = patch("a", rival)
        second = patch("b", rival, send=other)
        approve(first, 403, author)
        receipt = approve(first)
        assert receipt == approve(first) and receipt["outcome"] == "approved"
        assert receipt["proposer"] == first["proposer"] != receipt["reviewer"]
        assert approve(stale)["outcome"] == approve(replacement)["outcome"] == "stale"
        # An obsolete upload conflicts until the host reaps it.
        stale_stage = post(commit, {}, (404, 409))
        if "conflicts" in stale_stage:
            assert stale_stage["conflicts"] == [{"id": "a", "reason": "RDF source version changed"}]
        staged = upload(post, "a", b"<urn:b> <urn:p> <urn:o> .\n", 1)
        validate(post, staged)
        post(staged, {}, 409)
        post("/imports", imported, 409)
        old["edits"][0]["expected_version"] = 1
        author("/proposals", old, 409)
        assert approve(second, send=author)["resulting_revisions"][0]["schema"] is None
        assert post("/imports", {**refresh, "content": cited})["updated"] == 1

        def export(source):
            return post("/exports/turtle", {**binding, "source": source, "mode": "import"})

        graph = export("a")
        assert b'"text"' in graph and b'"other"' in export("b")
        assert receipt["resulting_revisions"] == [{**binding, "version": 1,
                "sha256": sha256(graph).hexdigest(), "schema": schema}]
        patch("a", retract=evidence, version=1, status=422)
        patch("a", evidence, version=1, status=409)
        patch("a", version=1, status=400)
        patch("a", evidence, evidence, 1, 400)
        patch("z", retract=evidence, status=409)
        patch("z", "[] <urn:p> <urn:o> .", status=400)
        relation = "<urn:b> <urn:tixology:relation:supersedes> <urn:a> ."
        change = patch("b", relation, version=1)
        post("/grants/user3/revoke", {})
        approve(change, 404, other)
        assert approve(change)["outcome"] == "approved"
        assert relation.encode() in export("b")
        empty = approve(patch("a", retract=cited, version=1))
        assert empty["resulting_revisions"][0]["version"] == 2 and not export("a")
        post("/imports/rdf-mirror/delete", {**binding, "expected_version": 2}, 409)
        post("/imports", imported, 409)
        assert approve(patch("a", cited, version=2))["resulting_revisions"][0]["version"] == 3


if __name__ == "__main__":
    run(exercise)
