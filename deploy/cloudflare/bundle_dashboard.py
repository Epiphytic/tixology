"""Package only reviewed browser files. Worker Wasm imports are compiled, not raw bytes."""
from base64 import b64encode
import json
from pathlib import Path
import sys

FILES = {
    "text/html; charset=utf-8": ["index.html"],
    "text/css": ["dashboard.css"],
    "text/javascript": ["dashboard.mjs", "client-worker.mjs", "explorer.mjs", "platform.mjs", "status.mjs",
                        "session.mjs", "selection.mjs", "auth.js", "graph.js", "platform.js", "status.js"],
    "application/wasm": ["auth_bg.wasm", "graph_bg.wasm", "platform_bg.wasm", "status_bg.wasm"],
}

ENTRY = """
import Worker from "./index.js";
export { Project } from "./index.js";
export default class extends Worker {
    fetch(request) {
        return serve(request, assets) ?? super.fetch(request);
    }
}
"""


def bundle(source, output):
    assets = {}
    for mime, names in FILES.items():
        for name in names:
            path = "/dashboard/" + ("" if name == "index.html" else name)
            assets[path] = [mime, b64encode((source / name).read_bytes()).decode("ascii")]
    handler = Path(__file__).with_name("onboarding.mjs").read_text()
    output.write_text(handler + "\nconst assets = " + json.dumps(assets) + ";\n" + ENTRY)


if __name__ == "__main__":
    bundle(Path(sys.argv[1]), Path(sys.argv[2]))
