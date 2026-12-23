# /// script
# requires-python = ">=3.11"
# dependencies = ["coincurve==21.0.0", "bech32==1.2.0", "jsonschema==4.25.1"]
# ///
"""Exercise signed archive exchange through disposable CLI identities and hosts."""
import argparse
from contextlib import nullcontext
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from time import perf_counter

from run import native, worker
from workspace_artifacts import OPERATOR, build_signer, signed, workerd_config

SIZE = 1024 * 1024 + 37
SOURCE = "/projects/source"
DESTINATION = "/projects/destination"
ARTIFACT = "5" * 32
DENIED = "6" * 32
REFERENCE = "7" * 32


def exchange(origin, args, fixture):
    signer = build_signer()
    isolated = fixture / "private"
    isolated.mkdir(mode=0o700)
    env = {"PATH":"/usr/bin:/bin", **dict.fromkeys(
        ("HOME","XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME","XDG_RUNTIME_HOME"), str(isolated)
    )}

    def identity(actor):
        return run([signer,"pubkey"], env={**env,"TIXOLOGY_SECRET_KEY":f"{actor:064x}"},
                   capture_output=True,text=True,check=True,timeout=10).stdout.strip()

    def request(method, route, body=None, status=200):
        return signed(origin, signer, method, route, body, expect=status)

    def cli(actor, project, *arguments, denied=False, broker=False):
        command = [str(args.cli.resolve()),"--origin",origin,"--project",project,"artifact",*map(str,arguments)]
        child_env = dict(env)
        if broker:
            child_env.update(TIX_TEST_SESSION_PROFILE="exchange-fixture",TIX_TEST_SESSION_KEY=str(actor),
                             TIXOLOGY_ORIGIN=origin,TIXOLOGY_PROJECT=project,
                             TIX_TEST_SESSION_COMMAND=json.dumps(command))
            command = [str(args.broker.resolve()),"--exact","session::tests::isolated_exact_claim_session","--nocapture"]
        else:
            child_env["TIXOLOGY_SECRET_KEY"] = f"{actor:064x}"
        result = run(command, cwd=isolated, env=child_env,capture_output=True,text=True,timeout=45)
        if denied:
            assert result.returncode != 0, (arguments,result.stdout)
            return result.stderr
        assert result.returncode == 0, (arguments,result.returncode,result.stderr,result.stdout)
        # Inspect the broker's committed object independently of the test harness output.
        return json.loads(result.stdout) if not broker and result.stdout.strip() else None

    for project in (SOURCE, DESTINATION):
        request("POST", project + "/bootstrap", {"recipient":OPERATOR}, 201)
    request("POST", DESTINATION + "/nodes",
            {"id":"ticket","title":"Artifact exchange","path":"/task/exchange/original/"}, 201)
    request("POST", DESTINATION + "/nodes",
            {"id":"reuse-ticket","title":"Archive reuse","path":"/task/exchange/reuse/"}, 201)
    request("POST", DESTINATION + "/imports", {
        "destination":"/spec/exchange/","source":"specification","format":"turtle",
        "content":'<urn:exchange> <urn:kind> "fixture" .',"policy":"trust_import",
    })
    for actor in (2, 3, 4):
        actions = ["read","write"] if actor in (2,3) else ["read"]
        for project, tree, branch in (
            (SOURCE,"task","/task/"),
            (DESTINATION,"task","/task/exchange/"),
            (DESTINATION,"spec","/spec/exchange/"),
        ):
            request("POST", project + "/grants", {
                "id":f"exchange-{actor}-{tree}","parent_id":f"root-{tree}",
                "recipient":identity(actor),"branch":branch,"actions":actions,"delegable":False,
            }, 201)

    marker = b"Headless archive transfer fixture\n"
    data = (marker * ((SIZE + len(marker) - 1) // len(marker)))[:SIZE]
    input_file = fixture / "source.txt"
    input_file.write_bytes(data)
    checksum = sha256(data).hexdigest()
    flags = ("--media-type","text/plain","--provenance","exchange fixture","--retention-policy","workspace")
    began = perf_counter()
    cli(2,"source","upload",ARTIFACT,input_file,*flags,broker=True)
    upload_seconds = perf_counter() - began
    created = cli(3,"source","inspect",ARTIFACT)
    assert (created["id"], created["sha256"], created["size"]) == (ARTIFACT, checksum, SIZE)
    cli(2,"destination","attach","ticket","ticket-copy","source",ARTIFACT,broker=True)
    cli(2,"destination","attach-graph","graph-copy","source",ARTIFACT,
        "/spec/exchange/","specification","1",broker=True)

    assert ARTIFACT in {item["id"] for item in cli(3,"source","list")["artifacts"]}
    assert cli(3,"source","inspect",ARTIFACT)["sha256"] == checksum
    assert cli(3,"destination","resolve","ticket","ticket-copy")["artifact"]["id"] == ARTIFACT
    assert cli(3,"destination","resolve-graph","graph-copy")["artifact"]["id"] == ARTIFACT
    assert len(cli(3,"destination","list-links","--node","ticket")["links"]) == 1
    assert len(cli(3,"destination","list-links","--destination","/spec/exchange/",
                   "--graph-source","specification","--graph-version","1")["links"]) == 1
    downloaded = fixture / "retrieved.txt"
    began = perf_counter()
    cli(3,"source","download",ARTIFACT,downloaded)
    download_seconds = perf_counter() - began
    assert downloaded.read_bytes() == data

    assert cli(4,"source","inspect",ARTIFACT)["sha256"] == checksum
    upload_denial = cli(4,"source","upload",DENIED,input_file,*flags,denied=True)
    assert "HTTP 403" in upload_denial, upload_denial
    cli(4,"destination","attach","ticket","denied","source",ARTIFACT,denied=True)
    cli(4,"source","inspect",DENIED,denied=True)
    cli(3,"destination","attach","reuse-ticket","reused","source",ARTIFACT)
    cli(3,"destination","detach","ticket","ticket-copy")
    cli(3,"destination","detach-graph","graph-copy")
    assert cli(3,"destination","list-links","--node","ticket")["links"] == []
    assert cli(3,"destination","list-links","--destination","/spec/exchange/",
               "--graph-source","specification","--graph-version","1")["links"] == []
    assert cli(3,"destination","resolve","reuse-ticket","reused")["artifact"]["sha256"] == checksum
    assert cli(3,"source","inspect",ARTIFACT)["sha256"] == checksum

    url = "https://example.invalid/fixture"
    cli(2,"source","create",REFERENCE,url,"inert reference")
    assert cli(3,"source","inspect",REFERENCE)["url"] == url
    missing = fixture / "url-output"
    reason = cli(3,"source","download",REFERENCE,missing,denied=True)
    assert "no downloadable archive bytes" in reason and not missing.exists(), reason

    request("POST", SOURCE + "/grants/exchange-3-task/revoke", {})
    cli(3,"source","inspect",ARTIFACT,denied=True)
    cli(3,"destination","resolve","reuse-ticket","reused",denied=True)
    revoked = fixture / "revoked-output"
    cli(3,"source","download",ARTIFACT,revoked,denied=True)
    assert not revoked.exists()
    assert cli(2,"source","inspect",ARTIFACT)["sha256"] == checksum
    print(f"{args.host}: {len(data)} bytes, broker upload {upload_seconds:.3f}s, verified download {download_seconds:.3f}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=["sqlite","workerd"])
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--broker", type=Path, required=True, help="Compiled tix binary test harness")
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="artifact-exchange-") as directory:
        fixture = Path(directory).resolve()
        (fixture/"state").mkdir()
        (fixture/"archive").mkdir(mode=0o700)
        config = workerd_config() if args.host == "workerd" and not args.worker_config else nullcontext(args.worker_config)
        with config as settings:
            host = partial(native,executable=args.native,environment={
                "TIXOLOGY_LOCAL_CI_ARCHIVE_DIR":str(fixture/"archive")
            }) if args.host == "sqlite" else partial(worker,config=settings)
            with host(fixture/"state") as origin:
                exchange(origin,args,fixture)
