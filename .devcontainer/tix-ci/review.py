"""Accept only the public review protocol from the pinned native supervisor."""
import os
from pathlib import Path
import selectors
import subprocess
import time

import runner

require = runner.require


class Session:
    def __init__(self, archive, attempt, secrets):
        self.archive = archive
        self.attempt = attempt
        self.secrets = secrets
        self.started = False
        self.identity = self.decision = self.outcome = None

    def accept(self, event):
        require(self.outcome is None)
        kind = event["kind"]
        def fields(value, names):
            require(set(value) == set(names.split()))
        if kind == "verified_test":
            fields(event,"kind reference")
            fields(event["reference"],"check_id head tree manifest_sha256 receipt_sha256")
            require(not self.started)
        elif kind == "started":
            fields(event,"kind attempt")
            require(not self.started and event["attempt"] == self.attempt)
            self.started = True
        elif kind == "observed":
            fields(event,"kind identity")
            fields(event["identity"],"harness harness_version model")
            require(self.started and self.identity is None)
            self.identity = event["identity"]
        elif kind == "completed":
            fields(event,"kind decision")
            fields(event["decision"],"verdict summary advisory blocking")
            require(self.identity and self.decision is None)
            require(not any(secret in event["decision"]["summary"].encode() for secret in self.secrets))
            self.decision = event["decision"]
        elif kind == "outcome":
            fields(event,"kind result_code observed decision exit_code signal started_at_ms stopped_at_ms")
            require(event["observed"] == self.identity and event["decision"] == self.decision
                    and event["started_at_ms"] <= event["stopped_at_ms"])
            if event["result_code"] in ("passed","failed"):
                require(self.decision is not None)
            else:
                require(self.decision is None and event["result_code"] in
                        ("infrastructure_error","cancelled","timeout"))
            self.outcome = event
        elif kind == "diagnostic":
            fields(event,"kind code exit_code signal")
            require(event["code"] in ("invalid_scope","stale_reservation","cancelled","review_deadline",
                                      "duplicate_attempt","unsupported_harness","native_process_failed",
                                      "invalid_native_output"))
        else:
            raise ValueError("unexpected public event")
        data = runner.lock.encode(event)
        require(len(data) <= 16384 and not any(secret in data for secret in self.secrets))
        self.archive.emit("diagnostic" if kind=="diagnostic" else "stdout",data+b"\n")

    def finish(self):
        require(self.outcome is not None)
        outcome = self.outcome
        result = dict(self.decision or dict(verdict="execution_failure",blocking=0,advisory=0,
                                            summary="Review did not complete"))
        summary = result.pop("summary")
        require(not any(secret in summary.encode() for secret in self.secrets))
        result["observed"] = self.identity
        return dict(result=outcome["result_code"],review=result,summary=summary,
                    exit_code=outcome["exit_code"],signal=outcome["signal"],
                    container="native-review")


def run(host,offer,pins,archive):
    from driver import save
    cfg = host.config
    state = Path(cfg["state"])
    a = offer["assignment"]
    live = state/"review-status.json"
    approved = pins["approved"]
    require(set(pins) == {"approved","input","admitted_tests"}
            and approved["head"] == offer["request"]["head"])

    def refresh():
        now = time.time_ns()//1_000_000
        status = host.broker("current",offer)
        current = status["state"]
        require(current in ("current","stale","cancelled"))
        if status["head"] != approved["head"] or status["base"] != approved["base"]:
            current = "stale"
        if not host.current(offer):
            current = "cancelled"
        require(time.time_ns()//1_000_000 < now+4000)
        save(live,dict(run_id=a["run"],request_sha256=a["request_sha256"],
                       check_id=a["binding"]["check"],attempt=offer["attempt"],
                       generation=a["generation"],head=approved["head"],base=approved["base"],
                       state=current,valid_until_ms=min(a["expires_at"],now+9000)))
        return current=="current"

    credential = host.broker("credential",offer)
    require(credential["oauth_token"])
    session = Session(archive,offer["attempt"],[credential["oauth_token"].encode()])
    body = dict(pins,signed=host.signed,credential=credential,journal=str(state),live_state=str(live))
    body["input"] = dict(pins["input"],request=runner.lock.encode(offer["request"]).decode())
    encoded = runner.lock.encode(body)
    require(len(encoded)<=4*1024*1024)
    try:
        next_check = refresh_by(refresh,initial=True)
        command = [cfg["agentd"],"--root",cfg["root"],"review-run"]
        with subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,env={"PATH":os.environ["PATH"]},
                              cwd=state,bufsize=0) as child:
            try:
                pump(child,encoded,session,refresh,a["expires_at"],next_check)
                require(child.wait(timeout=3)==0)
            except BaseException:
                live.unlink(missing_ok=True)
                if child.stdin and not child.stdin.closed:
                    child.stdin.close()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                raise
        result = session.finish()
        if result["result"] in ("passed","failed"):
            require(refresh())
        return result
    finally:
        live.unlink(missing_ok=True)


def refresh_by(refresh,initial=False):
    start = time.monotonic()
    current = refresh()
    require((current or not initial) and time.monotonic()-start <= 4)
    return start+2


def pump(child,data,session,refresh,expires,next_check):
    pending = bytearray()
    offset = count = 0
    with selectors.DefaultSelector() as watch:
        for pipe,events in ((child.stdin,selectors.EVENT_WRITE),(child.stdout,selectors.EVENT_READ)):
            os.set_blocking(pipe.fileno(),False)
            watch.register(pipe,events)
        while True:
            require(time.time_ns()//1_000_000 < expires)
            if time.monotonic()>=next_check:
                next_check = refresh_by(refresh)
            for key,_ in watch.select(.25):
                if key.fileobj is child.stdin:
                    offset += os.write(key.fd,data[offset:offset+4096])
                    if offset == len(data):
                        watch.unregister(child.stdin)
                        child.stdin.close()
                    continue
                block = os.read(key.fd,16384)
                if not block:
                    require(not pending and offset == len(data))
                    return
                pending.extend(block)
                while b"\n" in pending:
                    line,_,pending = pending.partition(b"\n")
                    count += 1
                    require(count<=40)
                    session.accept(runner.lock.parse(line.decode()))
                require(len(pending)<=16384)
