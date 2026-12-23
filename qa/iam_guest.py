"""Run inside the isolated IAM guest, with a private Secret Service."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread


def send(data):
    print(json.dumps(data), flush=True)


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        length = int(self.headers.get("Content-Length", 0))
        assert 0 <= length <= 65536
        send({"method": self.command, "path": self.path, "auth": self.headers["Authorization"],
              "body": self.rfile.read(length).decode()})
        response = json.loads(input())
        data = response["body"].encode()
        self.send_response(response["status"])
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


def serve(port):
    origin = f"http://localhost:{port}"
    with TemporaryDirectory() as home, HTTPServer(("127.0.0.1", port), Fixture) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for line in sys.stdin:
                request = json.loads(line)
                if not request:
                    break
                cmd = ["/workspace/target/debug/tix", "--origin", origin, "--project", "iam-cross",
                       "--profile", request["profile"], *request["args"]]
                result = subprocess.run(cmd, cwd=home, input=request["input"], text=True,
                                        capture_output=True, timeout=25)
                answer = {"exit": result.returncode}
                if result.returncode == 0:
                    answer["result"] = json.loads(result.stdout)
                    if "--handoff-file" in cmd:
                        proof = json.loads((Path(home) / "handoff").read_text())
                        answer["link"] = proof["approval_url"]
                        answer["code"] = proof["code"]
                        for secret in (proof["code"], proof["approval_url"].split("#access=")[1]):
                            assert secret not in result.stdout + result.stderr
                send(answer)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    serve(int(sys.argv[1]))
