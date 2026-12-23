"""Exercise personal projects on disposable signed deployment hosts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import perf_counter

from iam_requests import COLD, ORIGIN, fixture_principal, signed
from run import native, suite_worker
from signing import build_signer

HOME = "/v1/deployment/home"


def exercise(launch, directory, options, signer):
    def send(listener, route, actor, body=None, expect=200):
        return signed(listener, signer, "POST", route, body, actor=actor, expect=expect)

    with launch(directory, **options) as listener:
        owner, device, other = [fixture_principal(signer, n) for n in (1, 2, 4)]
        send(listener, "/v1/deployment/epochs", 3, {"id": "human", "recipient": owner}, 201)
        send(listener, HOME, 7, expect=403)
        send(listener, HOME, 1, expect=403)
        send(listener, HOME + "/enroll", 3, {"owner": owner})
        start = perf_counter()
        with ThreadPoolExecutor(max_workers=8) as pool:
            homes = list(pool.map(lambda _: send(listener, HOME, 1), range(16)))
        print(f"16 opens, 8 concurrent, {perf_counter() - start:.3f}s", flush=True)
        home = homes[0]
        assert all(row == home for row in homes) and home["project"].startswith("home-")
        assert home["owner"] == owner
        project = "/projects/" + home["project"]
        grants = send(listener, project + "/bootstrap", 1, expect=201)["grants"]
        grant = next(row["id"] for row in grants if row["branch"] == "/task/")
        check = project + f"/workspace/mount/{grant}?scope=/task/"
        signed(listener, signer, "GET", check, actor=1)
        signed(listener, signer, "GET", check, actor=7, expect=404)
        denied = send(listener, project + "/bootstrap", 3, expect=404)
        assert denied == send(listener, "/projects/home-" + "0" * 32 + "/bootstrap", 3, expect=404)
        send(listener, "/v1/deployment/grants", 1, {
            "id": "other", "parent_id": "human", "recipient": other, "project": "other-project",
            "branch": "/task/", "actions": ["read"],
        }, 201)
        send(listener, HOME, 4, expect=403)
        send(listener, HOME + "/enroll", 3, {"owner": other})
        assert send(listener, HOME, 4)["project"] != home["project"]
        send(listener, project + "/bootstrap", 4, expect=404)
        send(listener, "/v1/deployment/devices/prepare", 1, {"device": device}, 201)
        send(listener, "/v1/deployment/devices/prove", 2, {"owner": owner})
        send(listener, f"/v1/deployment/devices/{device}/enroll", 1, {
            "id": "device", "parent_id": "human", "recipient": device,
            "project": "other-project", "branch": "/task/", "actions": ["read"],
        }, 201)
        send(listener, HOME, 2, expect=403)
        send(listener, HOME + f"/devices/{device}", 4, expect=404)
        send(listener, HOME + f"/devices/{device}", 1)
        assert send(listener, HOME, 2) == home
        send(listener, project + "/bootstrap", 2, expect=201)
    with launch(directory, **options) as listener:
        assert send(listener, HOME, 2) == home
        send(listener, "/v1/deployment/grants", 1, {
            "id": "independent", "parent_id": "human", "recipient": device,
            "project": "other-project", "branch": "/task/", "actions": ["read"],
        }, 201)
        send(listener, "/v1/deployment/grants/device/revoke", 1, {})
        send(listener, HOME, 2, expect=403)
        send(listener, project + "/bootstrap", 2, expect=404)
        assert send(listener, HOME, 1) == home


def exercise_cli(launch, directory, options_for_host, signer, cli):
    import iam_requests

    with launch(directory, **{key: value for key, value in options_for_host.items() if key != "advertised_origin"}) as listener:
        iam_requests.ORIGIN = listener
        owner = fixture_principal(signer, 1)
        signed(listener, signer, "POST", "/v1/deployment/epochs",
               {"id": "owner", "recipient": owner}, actor=3, expect=201)

        def run(actor, *args, succeeds=True):
            env = {key: value for key, value in os.environ.items() if not key.startswith("TIXOLOGY_")}
            env.update(TIXOLOGY_SECRET_KEY=f"{actor:064x}")
            result = subprocess.run([cli, "--origin", listener, "home", *map(str, args)],
                                    env=env, capture_output=True, text=True, timeout=15)
            assert (result.returncode == 0) == succeeds, (result.returncode, result.stderr)
            return json.loads(result.stdout) if succeeds else None

        run(3, "enroll", owner)
        home = run(1)
        assert run(1) == home and home["public_key"] == owner
        run(7, succeeds=False)

        directory = directory / "mounts"
        directory.mkdir(mode=0o700)
        path = "/projects/" + home["project"]
        grants = signed(listener, signer, "POST", path + "/bootstrap", expect=201)["grants"]
        grant = next(row["id"] for row in grants if row["branch"] == "/task/")
        options = ("--mount-directory", directory)
        mounted = run(1, *options, "attach", "personal", "cycle", listener,
                      home["project"], "/task/", grant)
        assert len(mounted["mounts"]) == 1
        assert run(1, *options) == mounted
        run(1, *options, "attach", "personal", "cycle", listener,
            home["project"], "/task/", grant, succeeds=False)
        run(1, *options, "attach", "personal", "hidden", listener,
            home["project"], "/task/", "missing", succeeds=False)
        assert run(1, *options, "detach", "personal", "cycle")["mounts"] == []

        remote_directory = directory.parent / "remote"
        remote_directory.mkdir()
        with launch(remote_directory, **{
            key: value for key, value in options_for_host.items() if key != "advertised_origin"
        }) as remote:
            iam_requests.ORIGIN = remote
            signed(remote, signer, "POST", "/v1/deployment/epochs",
                   {"id": "remote-epoch", "recipient": owner}, actor=3, expect=201)
            signed(remote, signer, "POST", "/projects/tracked/bootstrap", expect=201)
            target = signed(remote, signer, "POST", "/v1/deployment/grants", {
                "id": "link-read", "parent_id": "remote-epoch", "recipient": owner,
                "project": "tracked", "branch": "/task/allowed/", "actions": ["read"],
            }, expect=201)["roots"]["task"]
            mounted = run(1, *options, "attach", "community", "markets", remote,
                          "tracked", "/task/allowed/", target)
            assert mounted["mounts"][0]["binding"]["origin"] == remote
            run(1, *options, "attach", "community", "hidden", remote,
                "tracked", "/task/", target, succeeds=False)
            signed(remote, signer, "POST", "/v1/deployment/grants/link-read/revoke", {})
            assert run(1, *options)["mounts"] == []
        iam_requests.ORIGIN = listener


def exercise_worker_authority_error(launch, directory, signer):
    worker_dir = Path(__file__).resolve().parents[1] / "crates/worker"
    config = (worker_dir / "wrangler.toml").read_text().split("[build]", 1)[0]
    with NamedTemporaryFile(mode="w", suffix=".toml", dir=worker_dir) as settings:
        # The built Worker has no PROJECTS binding in this fixture.
        settings.write(config)
        settings.flush()
        with launch(directory, cold_root=COLD, advertised_origin=ORIGIN,
                    config=Path(settings.name)) as listener:
            path = "/projects/home-" + "0" * 32 + "/bootstrap"
            reply = signed(listener, signer, "POST", path, expect=503)
            assert reply == {"error": "private workspace unavailable"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True, choices=["sqlite", "workerd"])
    parser.add_argument("--native", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    options = {"cold_root": COLD, "advertised_origin": ORIGIN}
    if args.host == "sqlite":
        launch = native
        if args.native:
            options["executable"] = args.native
    else:
        launch = suite_worker()
        if args.worker_config:
            options["config"] = args.worker_config
    signer = build_signer()
    with TemporaryDirectory() as temp:
        exercise(launch, Path(temp), options, signer)
    if args.host == "workerd" and not args.worker_config:
        with TemporaryDirectory() as temp:
            exercise_worker_authority_error(launch, Path(temp), signer)
    if args.cli:
        with TemporaryDirectory() as temp:
            exercise_cli(launch, Path(temp), options, signer, args.cli)
