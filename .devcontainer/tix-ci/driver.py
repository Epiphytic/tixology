"""One serial CI listener slot. The host supplies trusted service adapters."""
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

if __name__ == "__main__":
    import sys
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import runner
import shadow

require = runner.require


def digest(value):
    return sha256(runner.lock.encode(value)).hexdigest()


def remaining(assignment):
    return (assignment["expires_at"] - time.time_ns() // 1_000_000) // 1000


def authorize(host, offer):
    a = offer["assignment"]
    b = a["binding"]
    request = offer["request"]
    execution = offer["execution"]
    require(a["actor"] == host.actor and a["listener"] == host.listener
            and a["audience"] == host.audience and a["generation"] == host.generation
            and re.fullmatch("[a-f0-9]{64}", a["run"])
            and b["project"] == request["project"] == host.project
            and a["request_sha256"] == digest(request)
            and b["policy_sha256"] == request["policy_sha256"]
            and b["platform"] == execution["devcontainer"]["platform"]
            and b["image"] == execution["image"] and remaining(a) > 10)
    checks = [c for c in request["checks"] if c["check_id"] == b["check"]]
    require(len(checks) == 1)
    if checks[0]["kind"] == "pr_review":
        require(host.review_enabled is True and checks[0]["reviewer"] == a["actor"])
    else:
        require(checks[0]["kind"] == "command" and host.review_enabled is not True)
    return dict(b, request_check=checks[0], run=a["run"], approval=execution["approval"],
                execution_sha256=offer["execution_sha256"])


def save(path, entry):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(runner.lock.encode(entry))
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp,path)
        finally:
            tmp.unlink(missing_ok=True)
    sync(path.parent)


def sync(root):
    fd = os.open(root,os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def reconcile(host, path, entry):
    a = entry["assignment"]
    if entry.get("guest"):
        runner.recover(*entry["guest"])
        entry.pop("guest")
        save(path,entry)
    result = None
    if entry["phase"] != "claim":
        if remaining(a) >= 0:
            try:
                if "receipt" in entry:
                    result = host.submit(entry["receipt"])
                    require(result["run_id"] == a["run"] and result["outcome"] == entry["result"])
                else:
                    host.fail(a)
            except subprocess.CalledProcessError:
                # A transport error alone cannot prove operator cancellation.
                if "request" not in entry or not host.terminal(a,entry["request"]):
                    raise
        host.finish(a)
    path.unlink()
    sync(path.parent)
    return result


def tick(root, host, *, shadow_timing=False):
    """Poll only after resolving the previous run, even after host restart."""
    metadata = root.lstat()
    require(root.is_dir() and not root.is_symlink()
            and metadata.st_uid == os.getuid() and not metadata.st_mode & 0o077)
    with (root/"slot.lock").open("a") as slot:
        fcntl.flock(slot,fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = root/"attempt.json"
        if path.exists():
            return reconcile(host,path,runner.lock.parse(path.read_text()))
        offer = host.ready()
        if offer["assignment"] is None:
            return None
        binding = authorize(host,offer)
        a = offer["assignment"]
        is_review = binding["request_check"]["kind"] == "pr_review"
        if is_review:
            approved = host.qualify(offer)
        else:
            source,bundle,image_id,tools = host.source(offer)
            binding.update(remaining=remaining(a),tools=tools)
            runner.prepare(source,bundle,binding)
        signed = host.sign_assignment(offer)
        entry = dict(assignment=a,phase="claim",request=offer["request"])
        save(path,entry)
        require(host.claim(signed)["assignment"] == a)
        entry["phase"] = "reserve"
        save(path,entry)
        with shadow.observe(root, offer, shadow_timing) as mark:
            host.reserve(signed)
            mark("assigned")
            host.running(a)
            entry["phase"] = "running"
            save(path,entry)

            # Throttle only the command stream. Never reuse a pre-create poll
            # after journaling the container or across review refreshes.
            next_poll = 0
            def record(run,image,cid):
                nonlocal next_poll
                next_poll = 0
                require(run == a["run"] and image == image_id)
                entry["guest"] = [run,image,cid]
                save(path,entry)

            exhausted = False
            def cancelled():
                nonlocal exhausted, next_poll
                exhausted = remaining(a) <= 10
                if exhausted:
                    return True
                now = time.monotonic()
                if now < next_poll:
                    return False
                if not host.current(offer):
                    return True
                next_poll = time.monotonic() + 1
                return False

            binding["remaining"] = remaining(a)
            archive = host.archive(offer)
            mark("started")
            try:
                if is_review:
                    result = host.run_review(offer,approved,archive)
                else:
                    result = runner.run(source,bundle,binding,image_id,archive.emit,cancelled,record)
                    if exhausted and result["result"] == "cancelled":
                        result["result"] = "timeout"
            except BaseException:
                mark("finished")
                raise
            mark("finished",result["result"])
            entry.pop("guest",None)
            evidence = archive.finish()
            receipt = host.seal(offer,result,evidence)
            require(receipt["run_id"] == a["run"])
            entry.update(receipt=receipt,result=result["result"])
            save(path,entry)
            response = reconcile(host,path,entry)
            mark("released")
            return response


class Archive:
    """Match known literals before any upload, including across pipe reads."""
    def __init__(self, assignment, post, literals):
        self.scope = dict(run_id=assignment["run"],generation=assignment["generation"])
        self.post = post
        self.position = 0
        self.literals = sorted(set(literals),key=len,reverse=True)
        require(len(self.literals) <= 64 and all(isinstance(s,bytes) and 1 <= len(s) <= 4096
                                               for s in self.literals))
        self.pending = b""
        self.sources = []
        self.closed = False
        self.buffer = bytearray()
        self.stream = None

    def emit(self, stream, data):
        require(not self.closed and stream in ("stdout","stderr","tool","diagnostic"))
        for offset in range(0,len(data),16384):
            block = data[offset:offset+16384]
            self.pending += block
            self.sources.extend([stream]*len(block))
            self._flush(False)

    def _flush(self, final):
        import base64
        def upload():
            body = dict(self.scope, action="append",position=self.position,stream=self.stream,
                        data=base64.b64encode(self.buffer).decode("ascii"))
            reply = self.post("/ci/log",body)
            require(reply["next_position"] == self.position + 1)
            self.position += 1
            self.buffer.clear()

        def send(stream, data):
            if stream != self.stream and self.buffer:
                upload()
            self.stream = stream
            i = 0
            while i < len(data):
                size = min(len(data)-i,16384-len(self.buffer))
                self.buffer.extend(data[i:i+size])
                i += size
                if len(self.buffer) == 16384:
                    upload()

        if not self.pending:
            if final and self.buffer:
                upload()
            return
        offset = 0
        stream = self.sources[0]
        out = bytearray()
        limit = len(self.pending)
        if self.literals and not final:
            limit -= len(self.literals[0])-1
        while offset < limit:
            if stream != self.sources[offset]:
                send(stream,out)
                stream = self.sources[offset]
                out.clear()
            for secret in self.literals:
                if self.pending.startswith(secret,offset):
                    out.extend(b"[REDACTED]")
                    offset += len(secret)
                    break
            else:
                out.append(self.pending[offset])
                offset += 1
        send(stream,out)
        if final and self.buffer:
            upload()
        self.pending = self.pending[offset:]
        del self.sources[:offset]

    def finish(self):
        require(not self.closed)
        self._flush(True)
        body = dict(self.scope,action="finish",chunks=self.position,complete=True)
        reply = self.post("/ci/log",body)
        require(reply["archive"]["complete"] is True)
        self.closed = True
        return reply


def statement(offer,out,proof,start,stop):
    from datetime import datetime, timezone
    import signal

    def utc(seconds):
        return datetime.fromtimestamp(seconds,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    a,req = offer["assignment"],offer["request"]
    check, = [c for c in req["checks"] if c["check_id"] == a["binding"]["check"]]
    archive = proof["archive"]
    predicate = {k:v for k,v in req.items() if k not in ("state","version","checks")}
    predicate.update(request_sha256=a["request_sha256"], check=check, run_id=a["run"],
                     attempt=offer["attempt"],listener=a["actor"],generation=a["generation"],
                     container=out["container"],image=a["binding"]["image"],
                     devcontainer=offer["execution"]["devcontainer"],
                     started_at=utc(start), stopped_at=utc(stop), exit_code=out["exit_code"],
                     signal=(out["signal"] if isinstance(out.get("signal"),str) else
                             signal.Signals(out["signal"]).name if out.get("signal") else None),
                     result_code=out["result"],archive=archive,error_tail=list(proof["error_tail"]),
                     truncated=proof["truncated"],summary="Command "+out["result"],review=None)
    if check["kind"] == "pr_review":
        review = out["review"]
        verdict = review["verdict"]
        require(check["reviewer"] == a["actor"] and archive["complete"] is True)
        if verdict == "execution_failure":
            require(out["result"] in ("cancelled","timeout","infrastructure_error"))
        else:
            require(review["observed"] == {k:check[k] for k in ("harness","harness_version","model")}
                    and out["exit_code"] == 0 and not out.get("signal"))
            if verdict == "approved":
                require(out["result"] == "passed" and review["blocking"] == 0)
            else:
                require(verdict in ("changes_requested","inconclusive") and out["result"] == "failed")
        require(0 < len(out["summary"]) <= 1024)
        predicate.update(summary=out["summary"],review=review)
    document = {"_type":"https://in-toto.io/Statement/v1","predicateType":"https://tixology.org/check/v1",
                "subject":[dict(name=archive["manifest"],digest=dict(sha256=archive["sha256"]))],
                "predicate":predicate}
    while len(runner.lock.encode(document)) > 8192:
        require(predicate["error_tail"])
        predicate["error_tail"].pop(0)
        predicate["truncated"] = True
    return document


class Host:
    """All paths, pins and signer profiles come from private operator config."""
    def __init__(self, config):
        self.config = config
        self.review_enabled = "review_broker" in config
        self.listener,self.generation,self.actor,self.audience,self.project = (
            config[k] for k in ("listener","generation","actor","audience","project"))

    def call(self, args, body=None):
        env = {k:v for k,v in os.environ.items() if k in {
            "PATH","HOME","USER","LANG","DBUS_SESSION_BUS_ADDRESS","XDG_RUNTIME_DIR",
            "XDG_CONFIG_HOME","XDG_STATE_HOME","TMPDIR"}}
        io = dict(input=runner.lock.encode(body)) if body is not None else dict(stdin=subprocess.DEVNULL)
        raw = subprocess.check_output(args,env=env, **io,
                                      timeout=15,stderr=subprocess.DEVNULL,cwd=self.config["state"])
        return runner.lock.parse(raw.decode())

    def request(self, method, route, body=None):
        cfg = self.config
        args = [cfg["tix"],"--origin",cfg["origin"],"--project",self.project,
                "--profile",cfg["profile"],"request",method,route]
        return self.call(args + (["--json","-"] if body is not None else []),body)

    def post(self, route, body):
        return self.request("POST",route,body)

    def control(self, action, **fields):
        cfg = self.config
        status = self.call([cfg["agentd"],"--root",cfg["root"],"ci-listener",self.listener],
                           dict(action=action,**fields))
        require(status["generation"] == self.generation and status["id"] == self.listener)
        return status

    def ready(self):
        if not self.control("status")["accepts_assignments"]:
            return {"assignment":None}
        return self.post("/ci/ready",dict(listener=self.listener,generation=self.generation))

    def sign_assignment(self, offer):
        cfg = self.config
        a = offer["assignment"]
        def sign(role, profile):
            return self.call([cfg["tix"],"--profile",profile,"ci","sign-assignment",
                              "--role",role,"--enrollment",cfg["enrollment"]],a)
        self.signed = dict(assignment=a,issuer=sign("issuer",cfg["issuer_profile"]),
                           listener=sign("listener",cfg["profile"]))
        return self.signed

    def claim(self, signed):
        return self.post("/ci/claim",signed)

    def reserve(self, signed):
        status = self.control("reserve",signed=signed)
        require(signed["assignment"]["run"] in status["operations"])

    def update(self,a,state):
        self.post("/ci/update",dict(run_id=a["run"],generation=a["generation"],state=state))

    def running(self,a):
        self.update(a,"running")
        self.start = int(time.time())

    def fail(self,a):
        if remaining(a) >= 0:
            self.update(a,"infrastructure_error")

    def finish(self,a):
        if a["run"] in self.control("status")["operations"]:
            self.control("finish",assignment=a)

    def broker(self,action,offer):
        return self.call([self.config["review_broker"],action],offer)

    def qualify(self,offer):
        return self.broker("qualify",offer)

    def run_review(self,offer,approved,archive):
        import review
        return review.run(self,offer,approved,archive)

    def source(self,offer):
        pins = self.config["source"]
        req = offer["request"]
        for field in ("repository","head","tree","plan_sha256"):
            require(req[field] == pins[field])
        require(offer["execution"]["approval"] == pins["approval"])
        return Path(pins["path"]),Path(pins["bundle"]),pins["image_id"],pins["tools"]

    def current(self,offer):
        a,req = offer["assignment"],offer["request"]
        if a["run"] not in self.control("status")["operations"]:
            return False
        status = self.dispatch(req)
        return status["state"] != "superseded" and any(
            c["run_id"] == a["run"] and c["state"] == "running" for c in status["checks"])

    def terminal(self,a,req):
        status = self.dispatch(req)
        for check in status["checks"]:
            if check["run_id"] == a["run"]:
                if check["state"] == "cancelled":
                    # Recovery has stopped the guest. Acknowledge before re-polling.
                    self.update(a,"cancelled")
                    return True
                return status["state"] == "superseded" or check["state"] in (
                    "passed","failed","expired","infrastructure_error")
        return True  # A newer attempt replaced this run, or the request was superseded.

    def dispatch(self,req):
        for key in ("ticket","request_id"):
            require(re.fullmatch("[a-zA-Z0-9_-]{1,128}",req[key]))
        return self.request("GET","/tasks/"+req["ticket"]+"/ci/requests/"+req["request_id"]+"/dispatch")

    def archive(self,offer):
        # v1 checks prohibit runtime credentials. Only public inputs are approved.
        return Archive(offer["assignment"],self.post,[])

    def seal(self,offer,result,proof):
        cfg = self.config
        doc = statement(offer,result,proof,self.start,int(time.time()))
        body = dict(assignment=self.signed,request=offer["request"],attempt=offer["attempt"],statement=doc)
        envelope = self.call([cfg["tix"],"--profile",cfg["profile"],"ci","sign-receipt",
                              "--enrollment",cfg["enrollment"]],body)
        return dict(run_id=offer["assignment"]["run"],archive_key_version=proof["archive_key_version"],
                    envelope=runner.lock.encode(envelope).decode())

    def submit(self,receipt):
        return self.post("/ci/receipts",receipt)


def load_host(path):
    from urllib.parse import urlsplit
    import stat
    metadata = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISREG(metadata.st_mode)
            and metadata.st_uid == os.getuid() and not metadata.st_mode & 0o077
            and metadata.st_size <= 65536)
    cfg = runner.lock.parse(path.read_text())
    require(cfg["profile"] != cfg["issuer_profile"])
    url = urlsplit(cfg["origin"])
    require(url.scheme == "https" and url.hostname and url.username is None
            and url.path in ("","/") and not url.query and not url.fragment)
    for name in ("state","root","enrollment","agentd","tix"):
        require(Path(cfg[name]).is_absolute())
    if "review_broker" in cfg:
        require("source" not in cfg and Path(cfg["review_broker"]).is_absolute())
    else:
        for name in ("path","bundle"):
            require(Path(cfg["source"][name]).is_absolute())
    return Host(cfg)


def main():
    import argparse
    import sys
    parser = argparse.ArgumentParser(description="Poll one enrolled CI command slot")
    parser.add_argument("config",type=Path)
    parser.add_argument("--once",action="store_true")
    parser.add_argument("--shadow-timing", action="store_true",
                        help="Append private listener events and slot seconds in the state directory")
    args = parser.parse_args()
    host = load_host(args.config)
    root = Path(host.config["state"])
    while True:
        try:
            result = tick(root,host,shadow_timing=args.shadow_timing)
            if result:
                print(json.dumps(result),flush=True)
        except Exception as exc:
            # Do not print request bodies, child command lines or log fragments.
            print("CI poll failed ("+type(exc).__name__+"). Check the local journal and listener state.",
                  file=sys.stderr,flush=True)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(5)


if __name__ == "__main__":
    raise SystemExit(main())
