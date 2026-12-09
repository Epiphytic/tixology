"""Issue a fresh pair of scoped role identities for a verified ordinary claim."""
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

import project_routing as project

import retained_admission
import review_artifact

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ROOT=Path(__file__).resolve().parent
DATA=ROOT/"project-routing"
REPO=Path.home()/"repos"/"tixology"
TARGET=("--origin","https://tix.dev.epiphytic.org","--project","tixology")
HEX=re.compile(r"[0-9a-f]{64}")
ID=re.compile(r"[a-z0-9-]+")
PATH=re.compile(r"/task/(?:[A-Za-z0-9_.-]+/)+")
SOURCE="7575a02996045798cd12669df475e1678e544396"
PROTECTED={"native-build-pool","workflow-handoffs","rdf-publication"}
ANCESTOR_POLICY={"workflow-handoffs-2a":"/task/workflow-handoffs/2/workflow-handoffs-2a/"}
ENV={k:v for k,v in os.environ.items() if not k.startswith("TIXOLOGY_")}
os.umask(0o077)

class GrantNotFound(RuntimeError):
    """The service confirmed that the exact grant does not exist."""

def read(path):
    return json.loads(path.read_text())

def write(path,value):
    pending=path.with_suffix(".next")
    pending.write_text(json.dumps(value)+"\n")
    pending.replace(path)

def event(kind,**fields):
    with (DATA/"routing-metrics.ndjson").open("a") as log:
        print(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(),event=kind,**fields)),file=log)

def command(args,payload=None,cwd=REPO):
    proc=subprocess.run([project.TIX,*args],cwd=cwd,env=ENV,capture_output=True,text=True,timeout=28,
                       input=None if payload is None else json.dumps(payload))
    if proc.returncode:
        if (args[-3:-1] == ["request", "POST"] and args[-1].endswith("/revoke")
                and re.search(r'^\s*(?:tix: )?HTTP 404(?: Not Found)?\s*\n\{"error":"grant not found"\}\s*$',
                              proc.stderr, re.MULTILINE)):
            raise GrantNotFound()
        raise RuntimeError("signed role routing call failed")
    return proc.stdout

def signed(*args,payload=None):
    return json.loads(command([*TARGET,"session","run","--no-prompt","--",project.TIX,*args],payload))

def binding_matches(binding,scope,state,node,owner,*,detached=False):
    ticket=binding.get("ticket","")
    path=scope.get("path","")
    claim=binding.get("claim","")
    generation=scope.get("generation","")
    return (
        bool(ID.fullmatch(ticket)) and ticket not in PROTECTED
        and bool(PATH.fullmatch(path)) and not any(x in {".",".."} for x in path.split("/"))
        and bool(HEX.fullmatch(claim)) and bool(HEX.fullmatch(generation))
        and scope.get("source") in project.plugin_sources() and scope.get("mode")=="structured"
        and binding.get("project")==scope.get("project")=="tixology"
        and scope.get("ticket")==node.get("id")==state.get("id")==ticket
        and node.get("tree")=="task" and node.get("path")==state.get("path")==path
        and scope.get("claim")==claim and bool(HEX.fullmatch(owner))
        and (state.get("status") in {"awaiting_review","reviewing"} if detached else
             (state.get("status"),state.get("claimant"),state.get("generation"))==("claimed",owner,generation))
    )

def claim_turn(rows,binding,scope,owner):
    generation=scope["generation"]
    for row in rows:
        if (row.get("kind"),row.get("task_id"),row.get("owner"),row.get("claim_id"),row.get("state"))!=(
            "turn_update",binding["ticket"],owner,binding["claim"],"in_progress"):
            continue
        readiness=row.get("review_ready")
        if readiness is not None:
            if readiness.get("generation")==generation:
                return True
        elif f"Claim generation: {generation}" in (row.get("comment") or "").splitlines():
            return True
    return False

def scope_allowed(ticket,path,graph,*,exact_leaf=False):
    nodes={row["@id"]:row.get("urn:tixology:vocab:path") for row in graph["@graph"]
           if row["@id"].startswith("urn:tixology:node:tixology:")}
    name=f"urn:tixology:node:tixology:{ticket}"
    if nodes.get(name)!=[path] or len(nodes)==0:
        return False
    if len(nodes)==1:
        return True
    return not exact_leaf and ANCESTOR_POLICY.get(ticket)==path and all(
        isinstance(paths,list) and len(paths)==1 and paths[0].startswith(path) for paths in nodes.values())

def routing_identity(slot):
    selection = slot / "guardian-identity-selection.json"
    if not selection.exists():
        return None
    selected = read(selection)["identity"]
    allowed = "identity-five.json" if slot.name in {"slot-4", "slot-5"} else "identity-cli82.json"
    if selected == allowed:
        return read(slot / selected)["public_key"]
    return None


def current(slot):
    owner = routing_identity(slot)
    if owner is None or read(slot/"plugin-runtime.json").get("source") not in project.plugin_sources():
        return None
    active=read(slot/"active.json") if (slot/"active.json").exists() else {}
    bindings=sorted((slot/"loop").glob("claim-*/binding.json"),key=lambda f:f.stat().st_mtime,reverse=True)
    if not bindings:
        return None
    file=bindings[0]
    binding=read(file)
    ticket=binding.get("ticket")
    fixed=read(ROOT/"project-routes.json")
    sidecar=file.with_name("native-review-protocol.json")
    if active.get("ticket")!=ticket or not sidecar.exists() or ticket in fixed or ticket in PROTECTED:
        return None
    scope=read(sidecar)
    if scope.get("path","").startswith(project.POOL):
        return None
    return binding,scope,owner

def active_claim(binding,scope,owner):
    ticket=binding["ticket"]
    if not ID.fullmatch(ticket):
        return False
    return binding_matches(binding,scope,signed("status",ticket),signed("read",ticket),owner)

def released_scopes(slot):
    owner = routing_identity(slot)
    if owner is None:
        return
    fixed = read(ROOT / "project-routes.json")
    for sidecar in sorted((slot / "loop").glob("claim-*/native-review-protocol.json")):
        scope = read(sidecar)
        ticket = scope.get("ticket", "")
        path = scope.get("path", "")
        generation = scope.get("generation", "")
        if (scope.get("protocol") != "detached-review-v1"
                or not ID.fullmatch(ticket) or ticket in fixed or ticket in PROTECTED
                or not PATH.fullmatch(path) or path.startswith(project.POOL)
                or not HEX.fullmatch(generation)
                or (DATA / "generations" / generation / "retired").exists()
                or scope.get("source") not in project.plugin_sources()):
            continue
        yield scope, owner


def pending_releases():
    """Read the signed queue once and match it to retained, approved slot scopes."""
    route = "/tasks/detached-review/queue"
    cursor = ""
    while True:
        page = signed("request", "GET", f"{route}?after={cursor}" if cursor else route)
        for row in page["reviews"]:
            if row.get("state") in {"awaiting_review", "reviewing"}:
                yield (row["task_id"], row["path"], row["owner"],
                       row["claim_id"], row["generation"])
        next_cursor = page.get("next")
        if next_cursor is None:
            return
        if not PATH.fullmatch(next_cursor) or next_cursor <= cursor:
            raise RuntimeError("detached review queue cursor did not advance")
        cursor = next_cursor


def claimant_receipt(slot, owner, route):
    # Use the same reviewed, no-prompt runtime as detached supervisor recovery.
    sys.path.insert(0, str(ROOT.parent))
    try:
        import guardian
    finally:
        sys.path.pop(0)
    identity = guardian.selected(slot, int(slot.name.removeprefix("slot-")))
    if identity["public_key"] != owner or not identity.get("detached"):
        return None
    return guardian.signed_command(identity, "request", "GET", route)


RELEASE_FIELDS = ("task_id", "owner", "claim_id", "generation",
                  "handoff_operation_id", "artifact_head", "revision")


def current_release(scope, owner):
    ticket = scope["ticket"]
    state = signed("status", ticket)
    if state.get("status") not in {"awaiting_review", "reviewing"}:
        return None
    node = signed("read", ticket)
    if not binding_matches(scope, scope, state, node, owner, detached=True):
        return None
    current = signed("request", "GET", f"/tasks/{ticket}/detached-review")
    if (current.get("protocol") != "detached-review-v1" or current.get("supported") is not True
            or current.get("state") != state["status"] or current.get("next_owner") is not None
            or (current.get("task_id"), current.get("owner"), current.get("claim_id"),
                current.get("generation")) != (ticket, owner, scope["claim"], scope["generation"])
            or not HEX.fullmatch(current.get("handoff_operation_id") or "")
            or not re.fullmatch(r"[0-9a-f]{40}", current.get("artifact_head") or "")
            or type(current.get("revision")) is not int or current["revision"] <= 0):
        return None
    graph = signed("export", "jsonld", "-", payload={"mode": "subtree", "id": ticket})
    # Detached recovery is available only for an exact leaf, including under
    # ancestors that are explicitly permitted to use the existing live path.
    if not scope_allowed(ticket, scope["path"], graph, exact_leaf=True):
        return None
    return current


def enroll_released(slot, scope, owner, issuer, parent_id, enrolled):
    current = current_release(scope, owner)
    if current is None:
        return
    directory = DATA / "generations" / scope["generation"]
    record = directory / "detached-submission.json"
    expected = dict(ticket=scope["ticket"], path=scope["path"], generation=scope["generation"],
                    claim=scope["claim"], owner=owner, dynamic=True)
    if enrolled is not None and (enrolled != expected or read(directory / "route.json") != expected):
        return
    operation = current["handoff_operation_id"]
    route = f"/tasks/{scope['ticket']}/detached-review/receipts/{operation}"
    receipt = claimant_receipt(slot, owner, route)
    if (not receipt or receipt.get("released") is not True
            or receipt.get("state") != "awaiting_review" or receipt.get("next_owner") is not None
            or receipt.get("operation_id") != operation
            or any(receipt.get(key) != current[key] for key in RELEASE_FIELDS
                   if key != "handoff_operation_id")):
        return

    def still_authorized():
        latest = current_release(scope, owner)
        return latest is not None and all(latest[key] == current[key] for key in RELEASE_FIELDS)

    if receipt.get("evidence") != current.get("evidence"):
        return
    if enrolled is None:
        provision(scope, scope, owner, issuer, parent_id,
                  authorized=still_authorized, release=current)
    active = DATA / "active" / (scope["ticket"] + ".json")
    if (active.exists() and read(active) == expected and read(directory / "route.json") == expected
            and still_authorized()):
        value = {"scope": scope, "receipt": receipt, "slot": slot.name}
        if record.exists():
            if read(record) != value:
                raise RuntimeError("verified detached release differs from retained record")
        else:
            write(record, value)


def ensure_identity(directory,operation,path):
    identity=directory/"identity.json"
    if not identity.exists():
        command(["subagent","new",*TARGET,"--nogrants","--operation",operation,"--identity-out",str(identity),"--grant",f"read:{path}"])
    value=read(identity)
    if not HEX.fullmatch(value["public_key"]):
        raise RuntimeError("invalid scoped identity")
    return identity,value["public_key"]

def ensure_keeper(directory,identity):
    file=directory/"keeper.pid"
    keeper_script=str(ROOT/"routing-keeper.py")
    if file.exists():
        pid=file.read_text().strip()
        output=subprocess.run(["ps","-p",pid,"-o","command="],capture_output=True,text=True)
        argv=shlex.split(output.stdout)
        if len(argv)==3 and Path(argv[0]).name.startswith("python3") and argv[1:]==[keeper_script,str(directory)]:
            command([*TARGET,"--identity-file",str(identity),"credentials","attach","--pid",pid],cwd=directory)
            return
    with (directory/"keeper.log").open("ab") as log:
        keeper=subprocess.Popen(["python3",keeper_script,str(directory)],cwd=directory,env=ENV,
                                stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
    file.write_text(str(keeper.pid))
    command([*TARGET,"--identity-file",str(identity),"credentials","attach","--pid",str(keeper.pid)],cwd=directory)

def provision(binding,scope,owner,issuer,parent_id,*,authorized=None,release=None,admission=None):
    if authorized is None:
        def authorized():
            return active_claim(binding,scope,owner)
    ticket=binding["ticket"]
    generation=scope["generation"]
    path=scope["path"]
    directory=DATA/"generations"/generation
    directory.mkdir(exist_ok=True)
    if (directory/"retired").exists() or not authorized():
        return
    route={"ticket":ticket,"path":path,"generation":generation,"claim":binding["claim"],
           "owner":owner,"dynamic":True}
    route_file=directory/"route.json"
    active_file=DATA/"active"/(ticket+".json")
    if admission is not None:
        route["admission"]=admission["approval_sha256"]
    # Keep the exact request across retries, including loss of a grant response.
    if route_file.exists():
        existing=read(route_file)
        if (admission is not None or "admission" in existing) and existing!=route:
            raise RuntimeError("route request differs from existing generation")
    if active_file.exists():
        existing=read(active_file)
        if (admission is not None or "admission" in existing) and existing!=route:
            raise RuntimeError("active route belongs to a different request")
    write(route_file,route)
    principals=[]
    for role,action in (("reviewer","approve"),("operations","write")):
        if not authorized():
            return
        role_dir=directory/role
        role_dir.mkdir(exist_ok=True)
        operation=f"pool-{role}-{generation}"
        identity,key=ensure_identity(role_dir,operation,path)
        if key in {issuer,owner,*principals}:
            raise RuntimeError("routing identities are not independent")
        principals.append(key)
        ensure_keeper(role_dir,identity)
        grant=dict(id=operation,recipient=key,parent_id=parent_id,branch=path,actions=["read",action],delegable=False)
        ledger=role_dir/"grant.json"
        expected=role_dir/"expected-grant.json"
        if expected.exists() and read(expected)!=grant:
            raise RuntimeError("stored grant expectation changed")
        if not ledger.exists():
            if not authorized():
                return
            if not expected.exists():
                write(expected,grant)
            actual=signed("request","POST","/grants?replay=exact","--json","-",payload=grant)
            if (not all(actual.get(k)==v for k,v in grant.items() if k!="actions")
                or set(actual.get("actions",[]))!=set(grant["actions"]) or actual.get("issuer")!=issuer):
                raise RuntimeError("scoped grant differs from expected")
            write(ledger,actual)
        role_command=[*TARGET,"--identity-file",str(identity),"session","run","--no-prompt","--",project.TIX]
        checked=json.loads(command([*role_command,"read",ticket],cwd=role_dir))
        if checked.get("path")!=path or checked.get("id")!=ticket:
            raise RuntimeError("scoped grant readback differs from expected")
        if admission is not None:
            def role_signed(*args):
                return json.loads(command([*role_command,*args],cwd=role_dir))

            retained_admission.verify_signed(admission,role_signed,resolve_pr)
        if release is not None:
            checked=json.loads(command([*role_command,"request","GET",f"/tasks/{ticket}/detached-review"],
                                       cwd=role_dir))
            if (checked.get("protocol")!="detached-review-v1"
                    or any(checked.get(key)!=release[key] for key in RELEASE_FIELDS)):
                raise RuntimeError("scoped detached readback differs from expected")
    if authorized():
        write(DATA/"active"/(ticket+".json"),route)
        event("native_route_enrolled",ticket=ticket,path=path,generation=generation)

def resolve_pr(head, branches):
    return review_artifact.same_repository_pr(
        head, branches, lambda args: subprocess.check_output(
            args, cwd=REPO, env=ENV, text=True, timeout=30))


def enroll_retained(file, issuer, parent_id):
    ticket=file.stem
    record=retained_admission.load(file.parent,ticket,repository=REPO,pool=ROOT.parent)
    ready=record["ready"]
    if record["coordinator"]!=issuer or ready["owner"]==issuer:
        raise retained_admission.AdmissionError("the routing issuer must be the independent coordinator")
    if ticket in PROTECTED or record["source"] not in project.plugin_sources():
        return
    existing=project.task(ticket)
    if existing is not None:
        if existing.get("admission")!=record["approval_sha256"]:
            raise RuntimeError("retained admission cannot replace an existing route")
        return

    def authorized():
        latest=retained_admission.load(file.parent,ticket,repository=REPO,pool=ROOT.parent)
        if latest!=record:
            return False
        retained_admission.verify_signed(record,signed,resolve_pr)
        retained_admission.verify_source_grant(record,signed)
        graph=signed("export","jsonld","-",payload={"mode":"subtree","id":ticket})
        return scope_allowed(ticket,record["path"],graph,exact_leaf=True)

    scope={"ticket":ticket,"claim":ready["claim_id"],"generation":ready["generation"],
           "path":record["path"]}
    provision(scope,scope,ready["owner"],issuer,parent_id,authorized=authorized,admission=record)


def retire(directory):
    route=read(directory/"route.json")
    if (directory/"retired").exists():
        return
    ticket=route["ticket"]
    def still_active():
        state=signed("status",ticket)
        if (state.get("id"),state.get("path"))!=(ticket,route["path"]):
            raise RuntimeError("signed retirement task no longer matches")
        status=state.get("status")
        if status=="claimed":
            if (state.get("claimant"),state.get("generation"))!=(route["owner"],route["generation"]):
                return False
        elif status in {"awaiting_review","reviewing","held","accepted"}:
            handoff=signed("request","GET",f"/tasks/{ticket}/detached-review")
            if not (handoff.get("protocol")=="detached-review-v1"
                    and handoff.get("state")==status
                    and (handoff.get("task_id"),handoff.get("owner"),handoff.get("generation"),handoff.get("claim_id"))
                       ==(ticket,route["owner"],route["generation"],route["claim"])):
                return False
        else:
            return False
        if "admission" in route:
            try:
                record=retained_admission.active_record(ROOT,route,repository=REPO)
            except (FileNotFoundError,KeyError,ValueError,retained_admission.AdmissionError):
                return False
            if record["source"] not in project.plugin_sources():
                return False
            try:
                retained_admission.verify_signed(record,signed,resolve_pr,settled=True,require_open=False)
            except retained_admission.AdmissionError:
                return False
        graph=signed("export","jsonld","-",payload={"mode":"subtree","id":ticket})
        return scope_allowed(ticket,route["path"],graph,exact_leaf="admission" in route)
    if still_active() or still_active():
        return
    active=DATA/"active"/(ticket+".json")
    if active.exists() and read(active)["generation"]==route["generation"]:
        active.unlink()
    for role in ("reviewer","operations"):
        standard=directory/role
        proposed=standard/"expected-grant.json"
        if not proposed.exists():
            continue
        grant=read(proposed)
        ledger=standard/"grant.json"
        if not ((standard/"revoked.json").exists() or (standard/"absent").exists()):
            if ledger.exists():
                actual=read(ledger)
                if any(actual.get(k)!=grant[k] for k in ("recipient","branch","delegable","parent_id")):
                    raise RuntimeError("refusing to revoke mismatched grant")
            try:
                answer=signed("request","POST",f"/grants/{grant['id']}/revoke")
            except GrantNotFound:
                if ledger.exists():
                    raise
                (standard/"absent").touch()
            else:
                if answer.get("id")!=grant["id"] or not isinstance(answer.get("revoked_at"),int):
                    raise RuntimeError("missing signed revocation receipt")
                write(standard/"revoked.json",answer)
        (standard/"stop-keeper").touch()
    (directory/"retired").touch()
    event("native_route_retired",ticket=ticket,generation=route["generation"])

def scan(issuer,parent_id):
    for directory in sorted((DATA/"generations").iterdir()):
        try:
            if (directory/"route.json").exists():
                retire(directory)
        except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError,TypeError,AttributeError) as error:
            event("native_route_error",stage="retire",error=type(error).__name__)
    for file in sorted((DATA/"retained-admissions").glob("*.json")):
        try:
            enroll_retained(file,issuer,parent_id)
        except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError,TypeError,AttributeError) as error:
            event("native_route_error",stage="retained-admission",error=type(error).__name__)
    if (ROOT.parent / "builder-roster.json").exists():
        from builder_roster import builder_numbers

        slots = [ROOT.parent / f"slot-{number}" for number in builder_numbers(ROOT.parent)]
    else:
        slots = sorted(ROOT.parent.glob("slot-[123]"))
    for slot in slots:
        try:
            context=current(slot)
            if not context:
                continue
            binding,scope,owner=context
            ticket=binding["ticket"]
            enrolled=project.task(ticket)
            if enrolled and enrolled.get("generation")==scope.get("generation"):
                continue
            if not active_claim(binding,scope,owner):
                continue
            graph=signed("export","jsonld","-",payload={"mode":"subtree","id":ticket})
            if not scope_allowed(ticket,scope["path"],graph):
                event("native_route_held_ancestor",ticket=ticket,slot=slot.name)
                continue
            cursor=0
            for _ in range(30):
                page=signed("comments",ticket,"--after",str(cursor))
                if claim_turn(page["updates"],binding,scope,owner):
                    provision(binding,scope,owner,issuer,parent_id)
                    break
                cursor=page.get("next_cursor")
                if not cursor:
                    break
        except (OSError,ValueError,KeyError,RuntimeError,subprocess.TimeoutExpired,TypeError,AttributeError) as error:
            event("native_route_error",slot=slot.name,stage="enroll",error=type(error).__name__)
    try:
        pending = set(pending_releases())
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.TimeoutExpired,TypeError,AttributeError) as error:
        event("native_route_error",stage="detached-queue",error=type(error).__name__)
        pending = set()
    for slot in slots if pending else ():
        try:
            for scope, owner in released_scopes(slot):
                if (scope["ticket"], scope["path"], owner, scope["claim"], scope["generation"]) not in pending:
                    continue
                enrolled = project.task(scope["ticket"])
                if (DATA / "generations" / scope["generation"] / "detached-submission.json").exists():
                    continue
                try:
                    enroll_released(slot, scope, owner, issuer, parent_id, enrolled)
                except (OSError,ValueError,RuntimeError,KeyError,subprocess.TimeoutExpired,TypeError,AttributeError) as error:
                    event("native_route_error",slot=slot.name,stage="detached-enroll",error=type(error).__name__)
        except (OSError,ValueError,RuntimeError,KeyError,subprocess.TimeoutExpired,TypeError,AttributeError) as error:
            event("native_route_error",slot=slot.name,stage="detached-discover",error=type(error).__name__)
    event("native_route_scan",active=len(list((DATA/"active").glob("*.json"))))

def main():
    for sub in ("active","generations"):
        (DATA/sub).mkdir(exist_ok=True)
    with (DATA/"routing-lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        issuer=command([*TARGET,"pubkey"]).strip()
        if issuer!=(ROOT/"repository-proposer").read_text().strip():
            raise RuntimeError("issuer does not match reviewed project operator")
        policy=read(DATA/"reviewer"/"provision.json")["result"]["grants"]
        parents={row["parent_id"] for row in policy if row.get("issuer")==issuer and row.get("tree")=="task"}
        if len(parents)!=1:
            raise RuntimeError("unable to pin existing project task authority")
        if signed("read","native-build-pool")["path"]!=project.POOL:
            raise RuntimeError("signed task authority preflight mismatch")
        event("native_route_preflight",signed=True)
        while not (DATA/"stop-routing").exists():
            scan(issuer,parents.copy().pop())
            time.sleep(12)

if __name__=="__main__":
    main()
