"""One serial CI listener slot. The host supplies trusted service adapters."""
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile
import time

import runner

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
    require(len(checks) == 1 and checks[0]["kind"] == "command")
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
    if "receipt" in entry:
        result = host.submit(entry["receipt"])
        require(result["run_id"] == a["run"] and result["outcome"] == entry["result"])
    elif entry["phase"] != "claim":
        host.fail(a)
    if entry["phase"] != "claim":
        host.finish(a)
    path.unlink()
    sync(path.parent)
    return result


def tick(root, host):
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
        source,bundle,image_id,tools = host.source(offer)
        binding.update(remaining=remaining(a),tools=tools)
        runner.prepare(source,bundle,binding)
        signed = host.sign_assignment(offer)
        entry = dict(assignment=a,phase="claim")
        save(path,entry)
        require(host.claim(signed)["assignment"] == a)
        entry["phase"] = "reserve"
        save(path,entry)
        host.reserve(signed)
        host.running(a)
        entry["phase"] = "running"
        save(path,entry)

        def record(run,image,cid):
            require(run == a["run"] and image == image_id)
            entry["guest"] = [run,image,cid]
            save(path,entry)

        def cancelled():
            return remaining(a) <= 10 or not host.current(offer)

        binding["remaining"] = remaining(a)
        archive = host.archive(offer)
        result = runner.run(source,bundle,binding,image_id,archive.emit,cancelled,record)
        entry.pop("guest",None)
        evidence = archive.finish()
        receipt = host.seal(offer,result,evidence)
        require(receipt["run_id"] == a["run"])
        entry.update(receipt=receipt,result=result["result"])
        save(path,entry)
        return reconcile(host,path,entry)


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

    def emit(self, stream, data):
        require(not self.closed and stream in ("stdout","stderr","tool","diagnostic"))
        for offset in range(0,len(data),16384):
            block = data[offset:offset+16384]
            self.pending += block
            self.sources.extend([stream]*len(block))
            self._flush(False)

    def _flush(self, final):
        import base64
        def send(stream, data):
            for i in range(0,len(data),16384):
                body = dict(self.scope, action="append",position=self.position,stream=stream,
                            data=base64.b64encode(data[i:i+16384]).decode("ascii"))
                reply = self.post("/ci/log",body)
                require(reply["next_position"] == self.position + 1)
                self.position += 1

        if not self.pending:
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
