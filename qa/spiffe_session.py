"""Exercise native JWT and mTLS CLI profiles with identities from a live SPIFFE Workload API."""

import argparse
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile


def exercise(cli, native, workload_id, bundle_path):
    bundle = json.loads(bundle_path.read_text())
    domain = workload_id.removeprefix("spiffe://").split("/", 1)[0]
    auth = {
        "profiles": {
            "work": {
                "kind": "jwt_svid",
                "trust_domain": domain,
                "audience": "tix-workloads",
                "jwks": bundle,
            }
        }
    }
    operator = {"TIXOLOGY_SECRET_KEY": "1".zfill(64)}
    env = {k: v for k, v in os.environ.items() if not k.startswith("TIXOLOGY_")}
    pub = subprocess.check_output(
        [cli, "pubkey"], env=env | operator, text=True
    ).strip()
    with tempfile.TemporaryDirectory(prefix="tix-spiffe-qa-") as tmp:
        directory = Path(tmp)
        ca = directory / "server.pem"
        key = directory / "server.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key,
                "-out",
                ca,
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        trust = directory / "client-ca.pem"
        import base64

        trust.write_text(
            "".join(
                ssl.DER_cert_to_PEM_cert(base64.b64decode(k["x5c"][0]))
                for k in bundle["keys"]
                if k.get("use") == "x509-svid"
            )
        )
        tls = {
            "listen": "127.0.0.1:0",
            "server_cert": str(ca),
            "server_key": str(key),
            "trust_domains": {domain: str(trust)},
        }
        server = subprocess.Popen(
            [native, "--port", "0", "--db-dir", tmp],
            stdout=subprocess.PIPE,
            text=True,
            env=env
            | {
                "TIXOLOGY_OPERATOR": pub,
                "TIXOLOGY_FEDERATED_AUTH_CONFIG": json.dumps(auth),
                "TIXOLOGY_X509_CONFIG": json.dumps(tls),
            },
        )
        try:
            address = server.stdout.readline().strip()
            assert address
            api = "http://" + address
            mtls = "https://" + server.stdout.readline().strip().removeprefix("TLS ")
            env.update(
                TIXOLOGY_ORIGIN=api, TIXOLOGY_PROJECT="alpha", XDG_CONFIG_HOME=tmp
            )

            def call(args, extra=None, body=None, success=True):
                p = subprocess.run(
                    [cli, *args],
                    input=json.dumps(body) if body else None,
                    env=env | (extra or {}),
                    text=True,
                    capture_output=True,
                    timeout=10,
                )
                assert (p.returncode == 0) == success, (args, p.returncode, p.stderr)
                return p.stdout

            pr = call(["spiffe-principal", workload_id, "alpha"]).strip()
            call(["bootstrap"], operator)
            call(
                ["request", "POST", "/nodes", "--json", "-"],
                operator,
                {"id": "task", "title": "Workload task", "path": "/task/work/"},
            )
            call(
                ["delegate", "-"],
                operator,
                {
                    "id": "worker",
                    "parent_id": "root-task",
                    "branch": "/task/work/",
                    "recipient": pr,
                    "actions": ["read", "claim", "write"],
                },
            )
            profiles = directory / "tixology/profiles"
            profiles.mkdir(parents=True)
            (profiles / "reader.json").write_text(
                json.dumps(
                    dict(
                        kind="jwt-svid",
                        origin=api,
                        server_profile="work",
                        audience="tix-workloads",
                        spiffe_id=workload_id,
                    )
                )
            )
            (profiles / "writer.json").write_text(
                json.dumps(
                    dict(
                        kind="x509-svid",
                        origin=mtls,
                        server_ca=str(ca),
                        spiffe_id=workload_id,
                    )
                )
            )
            assert (
                json.loads(call(["--profile", "reader", "read", "task"]))["title"]
                == "Workload task"
            )
            call(["--profile", "reader", "claim-next"], success=False)
            claimed = json.loads(
                call(["--profile", "writer", "--origin", mtls, "claim-next"])
            )
            assert claimed["task"]["id"] == "task"
            print(
                "SPIRE Workload API issued a JWT-SVID for a scoped read and an X.509-SVID for an mTLS claim."
            )
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("spiffe_id")
    parser.add_argument(
        "bundle", type=Path, help="public SPIFFE trust-domain bundle in JSON format"
    )
    args = parser.parse_args()
    exercise(args.cli.resolve(), args.native.resolve(), args.spiffe_id, args.bundle)
