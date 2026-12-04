"""Deploy a published release bundle to an existing Terraform-managed dev Worker."""

import base64
import json
import os
from pathlib import Path
import re
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from release import RELEASE_TAG


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url, token=None, body=None):
    headers = {"Accept": "application/json", "User-Agent": "tixology-dev-release"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    with build_opener(NoRedirect).open(Request(url, data=data, headers=headers), timeout=30) as response:
        return json.load(response)


def current_release(tag, sha, github):
    release = github("releases/latest")
    if release["tag_name"] != tag:
        print(f"Skipping {tag}. GitHub's latest release is {release['tag_name']}.")
        return False
    if release["draft"] or release["prerelease"] or not RELEASE_TAG.fullmatch(tag):
        raise ValueError("Expected a published stable release")
    obj = github(f"git/ref/tags/{tag}")["object"]
    while obj["type"] == "tag":
        obj = github("git/tags/" + obj["sha"])["object"]
    if obj["type"] != "commit" or obj["sha"] != sha:
        raise ValueError("Release tag resolves to a different commit")
    return True


def serving_versions(cf, worker):
    deployments = cf(f"scripts/{worker}/deployments")["deployments"]
    # Cloudflare returns the current deployment first.
    return deployments[0]["versions"] if deployments else []


def deploy(tag, sha, hostname, worker, bundle, github, cf, sleep=time.sleep):
    if not current_release(tag, sha, github):
        return None
    if not re.fullmatch(r"[a-z0-9-]{1,63}", worker) or not re.fullmatch(r"[a-z0-9.-]+", hostname):
        raise ValueError("Set a dev Worker name and hostname")
    versions = serving_versions(cf, worker)
    if len(versions) != 1 or versions[0]["percentage"] != 100:
        raise ValueError("Expected one active dev Worker version serving 100% of traffic")
    version_id = versions[0]["version_id"]
    versions_path = f"workers/{worker}/versions"
    active = cf(f"{versions_path}/{version_id}")
    bindings = {binding["name"]: binding for binding in active["bindings"]}
    if bindings["TIXOLOGY_ORIGIN"].get("text") != f"https://{hostname}":
        raise ValueError("Dev hostname differs from the existing Worker origin")
    root = bindings["TIXOLOGY_COLD_ROOT"]["text"]
    if not re.fullmatch(r"[a-f0-9]{64}", root):
        raise ValueError("Expected a configured dev cold root")
    if (bindings["PROJECTS"].get("class_name") != "Project" or
            active["exports"]["Project"]["storage"] != "sqlite"):
        raise ValueError("Expected the Terraform-managed SQLite Project namespace")
    annotations = {"workers/tag": tag, "workers/message": sha}
    prior = active.get("annotations") or {}
    running = prior.get("workers/tag", "")
    if match := RELEASE_TAG.fullmatch(running):
        if tuple(map(int, match.groups())) > tuple(map(int, RELEASE_TAG.fullmatch(tag).groups())):
            print(f"Skipping {tag}. Dev already serves {running}.")
            return None
    if all(prior.get(k) == v for k, v in annotations.items()):
        print(f"{tag} already serves dev. Checking HTTPS.")
        return root

    # Copy the runtime options exposed by the Worker Versions API. Bindings inherit
    # from the serving version explicitly, including secrets whose values are redacted.
    fields = ("compatibility_date", "compatibility_flags", "exports", "limits",
              "cache_options", "containers", "placement", "usage_model")
    payload = {k: active[k] for k in fields if active.get(k) is not None}
    if active.get("assets") or active.get("package_dependencies") or active["main_module"] != "index.js":
        raise ValueError("Unsupported module layout. Apply the infrastructure change locally first.")
    payload.update(main_module="index.js", annotations=annotations,
                   bindings=[{"name": name, "type": "inherit", "version_id": version_id}
                             for name in bindings])
    payload["modules"] = [
        {"name": name, "content_type": mime,
         "content_base64": base64.b64encode((bundle / name).read_bytes()).decode()}
        for name, mime in (("index.js", "application/javascript+module"),
                           ("index_bg.wasm", "application/wasm"))
    ]
    if not current_release(tag, sha, github):
        return None
    if serving_versions(cf, worker) != versions:
        raise RuntimeError("Serving version changed during deployment. Rerun to inherit current settings.")
    result = cf(f"{versions_path}?deploy=true", payload)
    for attempt in range(12):
        versions = serving_versions(cf, worker)
        if (len(versions) == 1 and versions[0]["version_id"] == result["id"]
                and versions[0]["percentage"] == 100):
            print(f"Deployed {tag} at {sha} as Worker version {result['id']}.")
            return root
        if attempt < 11:
            sleep(5)
    raise RuntimeError("Dev Worker did not route 100% of traffic to the new version")


def verify_https(hostname, root, probe=request, sleep=time.sleep):
    for attempt in range(12):
        try:
            status = probe(f"https://{hostname}/v1/deployment")
            if status.get("cold_root") == root:
                print("Dev HTTPS verified the configured cold root.")
                return
        except (HTTPError, URLError, TimeoutError, ValueError):
            pass
        if attempt < 11:
            sleep(5)
    raise RuntimeError("Dev HTTPS did not report its configured cold root")


def main():
    env = os.environ
    account = env["CLOUDFLARE_ACCOUNT_ID"]
    if not re.fullmatch(r"[a-f0-9]{32}", account):
        raise ValueError("Configure the dev environment Cloudflare account ID")

    def github(path):
        url = f"https://api.github.com/repos/{env['GITHUB_REPOSITORY']}/{path}"
        return request(url, env["GH_TOKEN"])

    def cloudflare(path, payload=None):
        url = f"https://api.cloudflare.com/client/v4/accounts/{account}/workers/{path}"
        response = request(url, env["CLOUDFLARE_API_TOKEN"], payload)
        if not response["success"]:
            raise ValueError("Cloudflare rejected the Worker request")
        return response["result"]

    hostname = env["DEV_HOSTNAME"]
    root = deploy(env["TAG"], env["GITHUB_SHA"], hostname, env["DEV_WORKER_NAME"],
                  Path("worker-bundle"), github, cloudflare)
    if root:
        verify_https(hostname, root)


if __name__ == "__main__":
    main()
