"""Real Tix verification against the disposable receipt host. No GitHub calls."""
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github/scripts"))
from tix_shadow import verify_attempt, Refused


def report_check(origin, request, assignment, attempt, listener, image, dev, now, outcome):
    pin = {key: request[key] for key in ("project", "ticket", "revision", "repository",
                                        "head", "tree", "request_id")}
    pin.update(check_id="check", run_id=assignment["run"])
    trust = dict(check_id="check", request_sha256=assignment["request_sha256"], attempt=attempt,
                 listener_key=listener, generation=1, image=image, devcontainer=dev,
                 issued_at_ms=assignment["issued_at"], expires_at_ms=assignment["expires_at"],
                 admitted_at_ms=now, independent_reviewer=False, error_tail_limit=10)
    with tempfile.TemporaryDirectory() as home:
        path = Path(home) / "trust.json"
        path.write_text(json.dumps(trust))
        path.chmod(0o600)
        env = dict(HOME=home, PATH=os.defpath, TIXOLOGY_SECRET_KEY=f"{1:064x}",
                   XDG_CONFIG_HOME=home+"/config", XDG_STATE_HOME=home+"/state")
        command = [os.environ["TIX_SHADOW_TEST_CLI"], "--origin", origin]
        try:
            actual = verify_attempt(pin, command, path, env)
        except Refused:
            if outcome is not None:
                raise
        else:
            assert actual == outcome
        print("Shadow reporter validated", outcome, flush=True)
