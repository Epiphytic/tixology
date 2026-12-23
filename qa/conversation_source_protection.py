"""Exercise the private conversation-retention lookup on local workerd."""
import argparse
from contextlib import nullcontext
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
import json
from time import perf_counter
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from run import worker
from signing import authorize, build_signer
from workspace_artifacts import workerd_config


# The temporary Worker only exercises the deployed class and fixture clock.
HARNESS = """
import outer, {Project as RealProject} from "./build/worker/shim.mjs";

export class Project extends RealProject {
  constructor(ctx, env) {
    super(ctx, env);
    this.fixtureStorage = ctx.storage;
  }
  async fetch(request) {
    if (new URL(request.url).pathname === "/test-protection-state") {
      const [variant, artifact] = await request.json();
      const sql = this.fixtureStorage.sql;
      const skew = variant === "skew";
      const expiry = skew ? Math.floor(Date.now() / 1000) + 300 : 100;
      sql.exec("DELETE FROM deployment_conversation_attachments");
      sql.exec("DELETE FROM deployment_conversations");
      sql.exec(`INSERT INTO deployment_conversations
        (key,id,origin,generation,human,agent,expires_at,retention_seconds,purged,cancelled)
        VALUES ('thread','thread','https://example.test',1,'owner','agent',?,60,?,?)`, expiry,
        Number(variant === "purged"), Number(variant === "cancelled"));
      sql.exec(`INSERT INTO deployment_conversation_attachments
        (conversation,id,source_project,artifact,prepared_until,sha256,owner,detached,retained)
        VALUES ('thread','link','source',?,?,?,'owner',?,?)`,
        artifact, skew ? expiry - 60 : variant === "pending" ? 80 : null,
        variant === "pending" || skew ? null : "digest",
        Number(variant === "detached"), Number(variant === "delegated"));
      return Response.json(true);
    }
    return super.fetch(request);
  }
}

export default class extends outer {
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path !== "/test-source-protection") return super.fetch(request);
    const {target, operation, input} = await request.json();
    return this.env.PROJECTS.get(this.env.PROJECTS.idFromName(target)).fetch(
      "https://project.internal/" + operation,
      {method:"POST", body:JSON.stringify(input)},
    );
  }
}
"""


def test(origin):
    artifact = "a" * 32
    deployment = "/v1/deployment"
    route = "attachment-source-protection"

    def call(path, body, status=200, signer=None):
        expected = (status,) if isinstance(status, int) else status
        data = json.dumps(body).encode()
        headers = {"Content-Type":"application/json"}
        if signer:
            headers["Authorization"] = authorize(signer, origin, "POST", path, data)
        request = Request(origin + path, data=data, headers=headers, method="POST")
        try:
            with urlopen(request, timeout=10) as response:
                assert response.status in expected
                return json.load(response)
        except HTTPError as error:
            assert error.code in expected, (path, error.code, error.read())
            return None

    def internal(operation, value, status=200, target=deployment):
        return call("/test-source-protection", {
            "target":target, "operation":operation, "input":value,
        }, status)

    def protected(project="source", now=79):
        return internal(route, [project, artifact, now])

    began = perf_counter()
    assert protected() is False
    for state, clock, expected in (
        ("pending",79,True), ("pending",80,False), ("committed",99,True),
        ("committed",100,False), ("cancelled",99,True), ("detached",99,False),
        ("purged",99,False), ("delegated",99,True),
    ):
        assert internal("test-protection-state", [state, artifact])
        assert protected(now=clock) is expected, state
    assert protected(project="other") is False
    assert internal("test-protection-state", ["skew", artifact])
    assert protected(now=10**12) is True, "fast caller must not expire a live reservation"
    assert internal(route, ["source", artifact, 79], status=404, target="wrong-do") is None
    elapsed = perf_counter() - began
    signer = build_signer()
    for path in (f"/{route}", f"/v1/deployment/{route}", f"/projects/source/{route}"):
        call(path, ["source", artifact, 79], status=(401, 403, 404))
        call(path, ["source", artifact, 79], status=(401, 403, 404), signer=signer)
    print(f"workerd: 11 protection lookups in {elapsed:.3f}s with routing and state setup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    settings = nullcontext(args.worker_config.resolve()) if args.worker_config else workerd_config()
    with settings as base, TemporaryDirectory() as state:
        with NamedTemporaryFile(mode="w", suffix=".mjs", dir=base.parent) as entry:
            with NamedTemporaryFile(mode="w", suffix=".toml", dir=base.parent) as config:
                entry.write(HARNESS)
                entry.flush()
                source = base.read_text().replace(
                    '[build]\ncommand = "worker-build --release --locked"\n', "",
                )
                config.write(source.replace("build/worker/shim.mjs", Path(entry.name).name))
                config.flush()
                with worker(Path(state), config=Path(config.name)) as origin:
                    test(origin)
