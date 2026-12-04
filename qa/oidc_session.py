"""Exercise the CLI with a disposable HTTPS OpenID Provider, browser and OS keychain.

macOS creates a disposable keychain. On Linux run inside an unlocked, disposable
Secret Service session. Requires Python cryptography and openssl.
"""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qsl, urlencode, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def unb64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def jwk(key):
    p = key.public_key().public_numbers()
    return {
        "crv": "P-256",
        "kty": "EC",
        "x": b64(p.x.to_bytes(32)),
        "y": b64(p.y.to_bytes(32)),
    }


def jwt(key, typ, claims):
    message = ".".join(
        b64(packed(v)) for v in [{"alg": "ES256", "kid": "qa", "typ": typ}, claims]
    )
    r, s = decode_dss_signature(key.sign(message.encode(), ec.ECDSA(hashes.SHA256())))
    return message + "." + b64(r.to_bytes(32) + s.to_bytes(32))


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Authorization codes stay out of test logs.

    def respond(self, status, data, headers=None):
        self.send_response(status)
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(packed(data))

    def do_GET(self):
        state = self.server
        target = urlsplit(self.path)
        if target.path == "/.well-known/openid-configuration":
            return self.respond(
                200,
                {
                    "issuer": state.issuer,
                    "authorization_endpoint": state.issuer + "/authorize",
                    "token_endpoint": state.issuer + "/token",
                    "jwks_uri": state.issuer + "/keys",
                },
            )
        if target.path == "/keys":
            return self.respond(200, {"keys": [state.public]})
        if target.path == "/authorize":
            q = dict(parse_qsl(target.query))
            assert q["client_id"] == "test-client" and q["audience"] == "qa-api"
            assert q["code_challenge_method"] == "S256" and q["response_type"] == "code"
            code = secrets.token_urlsafe(16)
            state.codes[code] = q
            return self.respond(
                302,
                {},
                {
                    "Location": q["redirect_uri"]
                    + "?"
                    + urlencode({"code": code, "state": q["state"]})
                },
            )
        self.respond(404, {})

    def do_POST(self):
        state = self.server
        if self.path != "/token":
            return self.respond(404, {})
        params = dict(
            parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode())
        )
        h, c, sig = self.headers["DPoP"].split(".")
        header, claims = json.loads(unb64(h)), json.loads(unb64(c))
        pk = header["jwk"]
        public = ec.EllipticCurvePublicNumbers(
            *(int.from_bytes(unb64(pk[k])) for k in ("x", "y")), ec.SECP256R1()
        ).public_key()
        raw = unb64(sig)
        public.verify(
            encode_dss_signature(int.from_bytes(raw[:32]), int.from_bytes(raw[32:])),
            (h + "." + c).encode(),
            ec.ECDSA(hashes.SHA256()),
        )
        assert claims["htu"] == state.issuer + "/token" and claims["htm"] == "POST"
        assert "ath" not in claims and claims["jti"] not in state.proofs
        state.proofs.add(claims["jti"])
        if claims.get("nonce") != state.nonce:
            return self.respond(
                400, {"error": "use_dpop_nonce"}, {"DPoP-Nonce": state.nonce}
            )
        state.nonce = secrets.token_urlsafe(16)
        now = int(time.time())
        if params["grant_type"] == "authorization_code":
            q = state.codes.pop(params["code"])
            assert params["redirect_uri"] == q["redirect_uri"]
            assert (
                b64(hashlib.sha256(params["code_verifier"].encode()).digest())
                == q["code_challenge"]
            )
        else:
            if (
                params["refresh_token"] != state.refresh
                or state.mode == "refresh-failed"
            ):
                return self.respond(400, {"error": "invalid_grant"})
            q = None
            state.refreshes += 1
        state.refresh = secrets.token_urlsafe(20)
        thumb = b64(hashlib.sha256(packed(pk)).digest())
        access_claims = {
            "iss": state.issuer,
            "aud": "qa-api",
            "sub": "workload-subject",
            "iat": now - 1,
            "exp": now + (7 if q else 180),
            "cnf": {"jkt": thumb},
        }
        if state.mode == "downgrade":
            del access_claims["cnf"]
        if state.mode == "wrong-audience":
            access_claims["aud"] = "other"
        access = jwt(state.key, "at+jwt", access_claims)
        tokens = {
            "token_type": "Bearer" if state.mode == "downgrade" else "DPoP",
            "access_token": access,
            "refresh_token": state.refresh,
        }
        if q:
            tokens["id_token"] = jwt(
                state.key,
                "JWT",
                {
                    "iss": state.issuer,
                    "aud": ["test-client", "extra"],
                    "azp": "bad" if state.mode == "wrong-azp" else "test-client",
                    "sub": "browser-subject",
                    "iat": now,
                    "exp": now + 120,
                    "nonce": q["nonce"],
                    "at_hash": b64(hashlib.sha256(access.encode()).digest()[:16]),
                },
            )
        self.respond(200, tokens)


@contextmanager
def provider(directory):
    ca = directory / "issuer.pem"
    key = directory / "tls.key"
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
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(ca, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        server.issuer = f"https://127.0.0.1:{server.server_port}"
        server.key = ec.generate_private_key(ec.SECP256R1())
        server.public = {**jwk(server.key), "kid": "qa", "use": "sig"}
        server.codes, server.proofs = {}, set()
        server.nonce, server.mode, server.refreshes = (
            secrets.token_urlsafe(16),
            "normal",
            0,
        )
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server, ca
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def keychain(directory):
    if sys.platform != "darwin":
        yield {}
        return
    path = directory / "test.keychain-db"
    password = secrets.token_urlsafe(16)
    subprocess.run(["security", "create-keychain", "-p", password, path], check=True)
    try:
        subprocess.run(
            ["security", "unlock-keychain", "-p", password, path], check=True
        )
        yield {"TIXOLOGY_KEYCHAIN": str(path)}
    finally:
        subprocess.run(["security", "delete-keychain", path], check=True)


def exercise(cli, native):
    with tempfile.TemporaryDirectory(prefix="tix-oidc-qa-") as tmp:
        directory = Path(tmp)
        with provider(directory) as (issuer, ca), keychain(directory) as storage:
            env = {k: v for k, v in os.environ.items() if not k.startswith("TIXOLOGY_")}
            env.update(
                storage,
                XDG_CONFIG_HOME=tmp,
                TIXOLOGY_PROJECT="alpha",
                PATH=tmp + os.pathsep + env["PATH"],
            )
            browser = directory / ("open" if sys.platform == "darwin" else "xdg-open")
            browser.write_text(
                '#!/bin/sh\nexec curl -sS --noproxy "*" -L --cacert "$QA_ISSUER_CA" "$1" >/dev/null\n'
            )
            browser.chmod(0o700)
            env["QA_ISSUER_CA"] = str(ca)
            operator = {**env, "TIXOLOGY_SECRET_KEY": "1".zfill(64)}
            pub = subprocess.check_output(
                [cli, "pubkey"], env=operator, text=True
            ).strip()
            config = {
                "profiles": {
                    "test": {
                        "kind": "oidc",
                        "issuer": issuer.issuer,
                        "audience": "qa-api",
                        "jwks": {"keys": [issuer.public]},
                    }
                }
            }
            server = subprocess.Popen(
                [native, "--port", "0", "--db-dir", tmp],
                stdout=subprocess.PIPE,
                text=True,
                env={
                    **env,
                    "TIXOLOGY_OPERATOR": pub,
                    "TIXOLOGY_FEDERATED_AUTH_CONFIG": json.dumps(config),
                },
            )
            try:
                address = server.stdout.readline().strip()
                assert address
                env["TIXOLOGY_ORIGIN"] = operator["TIXOLOGY_ORIGIN"] = (
                    "http://" + address
                )
                path = directory / "tixology/profiles"
                path.mkdir(parents=True)
                (path / "alice.json").write_text(
                    json.dumps(
                        {
                            "kind": "oidc",
                            "server_profile": "test",
                            "origin": env["TIXOLOGY_ORIGIN"],
                            "issuer": issuer.issuer,
                            "client_id": "test-client",
                            "audience": "qa-api",
                            "dpop": True,
                            "issuer_ca": str(ca),
                        }
                    )
                )

                def call(args, credentials=env, data=None, ok=True):
                    p = subprocess.run(
                        [cli, *args],
                        env=credentials,
                        input=json.dumps(data) if data else None,
                        text=True,
                        capture_output=True,
                        timeout=20,
                    )
                    assert (p.returncode == 0) == ok, (args, p.returncode, p.stderr)
                    return p.stdout

                login = ["--profile", "alice", "login"]
                worker = ["--profile", "alice"]
                for mode in ["wrong-azp", "wrong-audience", "downgrade"]:
                    issuer.mode = mode
                    call(login, ok=False)
                issuer.mode = "normal"
                principal = call(
                    ["jwt-principal", issuer.issuer, "workload-subject", "alpha"]
                ).strip()
                assert json.loads(call(login)) == {
                    "credential": "dpop",
                    "principal": principal,
                }
                call(["bootstrap"], operator)
                call(
                    ["request", "POST", "/nodes", "--json", "-"],
                    operator,
                    {"id": "task", "path": "/task/test/", "title": "OIDC login"},
                )
                call(
                    ["delegate", "-"],
                    operator,
                    {
                        "id": "individual",
                        "parent_id": "root-task",
                        "branch": "/task/test/",
                        "recipient": principal,
                        "actions": ["read", "claim", "write"],
                    },
                )
                binding = directory / "turn.json"
                env["XDG_STATE_HOME"] = str(directory / "state")
                result = json.loads(
                    call(worker + ["claim-next", "--turn-binding", str(binding)])
                )
                assert result["task"]["id"] == "task" and "token" not in result
                env["TIXOLOGY_TURN_BINDING"] = str(binding)
                call(worker + ["heartbeat", "task"])
                assert issuer.refreshes == 1
                call(worker + ["logout"])
                call(worker + ["read", "task"], ok=False)
                call(login)
                issuer.mode = "refresh-failed"
                call(worker + ["read", "task"], ok=False)
                call(worker + ["logout"])
                print(
                    "OIDC login, PKCE, nonce retry, verified API principal, DPoP claim, refresh rotation and logout passed."
                )
            finally:
                server.terminate()
                server.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("native", type=Path)
    args = parser.parse_args()
    exercise(args.cli.resolve(), args.native.resolve())
