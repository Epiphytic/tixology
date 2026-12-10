"""Stage or install one reviewed held provider alias for an isolated slot."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys

SOURCE = Path(__file__).resolve().parents[2] / "integrations/native-pool"
sys.dont_write_bytecode = True
sys.path.insert(0, str(SOURCE))
from builder_roster import builder_numbers
from detached_reassignment import ADMISSION, RESERVATION
from held_alias_policy import (
    ALIAS_MODES, AUTHORIZATION, FIELDS, LEDGER, SHARED, contents, digest, encode, launch_lock, operation_lock,
    opened, plugin_digest, publish, record, slot_for, sync, validate_approval, verify_plugin,
)

LAUNCH_HEAD = """import json,os,sys
from pathlib import Path
sys.dont_write_bytecode = True
from held_alias_policy import (launch_lock, slot_for, use_source_imports, verify_checkout,
                               verify_entry, verify_plugin, verify_route)

verify_entry(__file__,'launch-held.py')
root=Path(__file__).parent
if len(sys.argv) != 2:
    raise ValueError('held alias requires one exact slot')
slot=slot_for(root, f'slot-{sys.argv[1]}')
approval=verify_route(root,slot)
verify_checkout(slot,approval)
cache_prefix=use_source_imports(slot)

from builder_roster import builder_numbers
from detached_reassignment import LAUNCH_TOKEN, launch_slot
from held_alias_provider import LOCK_FD, SUPERVISOR, authorized, publish_supervisor, verify_signer
from plugin_runtime import detached_archive

token=os.environ.pop(LAUNCH_TOKEN,'')
socket=Path(os.environ['TIXOLOGY_SESSION_SOCKET']).resolve()
codex_home,installed,runtime_version=verify_plugin(slot,approval)
structured=True
"""
WRAPPER_ADMISSION = """sys.dont_write_bytecode = True
from held_alias_policy import digest, use_source_imports, verify_checkout, verify_entry, verify_plugin, verify_route
verify_entry(__file__,'held-bin/codex')
approval=verify_route(pool,slot)
verify_checkout(slot,approval)
use_source_imports(slot)
fresh_home,fresh_install,runtime_version=verify_plugin(slot,approval)
if Path(os.environ['CODEX_HOME']) != fresh_home:
    raise ValueError('held alias Codex home differs from the reviewed plugin')
from held_alias_provider import LOCK_FD, admit_wrapper, run_rollover
arguments=sys.argv[1:]
held_lock=admit_wrapper(pool,slot,arguments,alias=approval)
"""
LAUNCH_TAIL = """os.umask(0o077)
env['PYTHONDONTWRITEBYTECODE']='1'
env['PYTHONPYCACHEPREFIX']=cache_prefix
with launch_lock(slot) as descriptor:
    if any(os.path.lexists(slot/name) for name in ('supervisor.pid','supervisor.next.pid',SUPERVISOR,
                                                   'held-alias-ready.json','held-alias-confirmed.json')):
        raise ValueError('held alias already has supervisor evidence')
    # The native broker exposes its current executable through a private
    # session symlink. Keep the approved canonical executable in the worker.
    selected=Path(env['TIXOLOGY_TURN_BINARY'])
    binary=approval['binary']
    if not selected.is_absolute() or selected.resolve(strict=True)!=Path(binary):
        raise ValueError('held alias broker binary differs from the reviewed binary')
    env['TIXOLOGY_TURN_BINARY']=binary
    reservation=authorized(root,slot,binary,alias=approval)
    verify_signer(binary,reservation)
    if os.getsid(0)!=os.getpgrp():
        raise ValueError('held alias requires its dedicated session')
    env[LOCK_FD]=str(descriptor)
    # Exercise the exact plugin's descriptor gate before consuming admission.
    gate=("import sys; sys.path.insert(0, sys.argv[1]); "
          "from codex_preflight import native_launch_fds; "
          "sys.exit(native_launch_fds(sys.argv[2:3]) != (int(sys.argv[3]),))")
    subprocess.run([sys.executable,'-B','-I','-c',gate,str(launcher.parent),worker,str(descriptor)],
                   cwd=slot/'work',env=env,
                   pass_fds=(descriptor,),check=True,timeout=5)
    if verify_route(root,slot)!=approval or authorized(root,slot,binary,alias=approval)!=reservation:
        raise ValueError('held alias approval or reservation changed')
    verify_plugin(slot,approval)
    verify_checkout(slot,approval)
    os.environ[LAUNCH_TOKEN]=token
    launch_slot(root,slot,builder_numbers(root))
    os.set_inheritable(descriptor,True)
    with os.fdopen(os.open(slot/'supervisor.pid',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as pid:
        pid.write(str(os.getpgrp())+'\\n')
        pid.flush()
        os.fsync(pid.fileno())
    with os.fdopen(descriptor,'rb',closefd=False) as lock:
        publish_supervisor(slot,reservation,lock)
    command[4:4]=['--max-tickets','1','--expected-signer',reservation['signer']]
    os.execve(sys.executable,command,env)
"""


def replace_exact(source, old, new):
    if source.count(old) != 1:
        raise ValueError("shared source differs from the reviewed alias preimage")
    return source.replace(old, new, 1)


def stage_aliased_sources(pool):
    launch = contents(pool / "launch.py").decode()
    _, separator, body = launch.partition("launcher=installed/'scripts/agent-launch.py'\n")
    body, tail, _ = body.partition("if '--preflight-only' in sys.argv[2:]:\n")
    if not separator or not tail:
        raise ValueError("shared launcher differs from the reviewed preimage")
    body = replace_exact(body, "worker=str(root/'bin/codex')", "worker=str(root/'held-bin/codex')")
    body = replace_exact(body, "archive=detached_archive(root,slot,installed)",
                         "# Keep the slot's existing detached archive authorization.\n"
                         "archive=detached_archive(root,slot,Path(runtime_version))")
    body = replace_exact(body, '    env["TIXOLOGY_TURN_BINARY"]=str(root/"recovery-89/tix")\n', "")
    body = replace_exact(body, '"RUSTUP_HOME","CARGO_HOME"]',
                         '"RUSTUP_HOME","CARGO_HOME","PYTHONDONTWRITEBYTECODE"]')
    launch = LAUNCH_HEAD + separator + body + LAUNCH_TAIL
    launch = replace_exact(launch, "import json,os,sys", "import json,os,subprocess,sys")
    launch = replace_exact(launch, "env={**os.environ,'CODEX_HOME':str(codex_home)}\n",
                           "env={**os.environ,'CODEX_HOME':str(codex_home)}\n"
                           "for key in (LOCK_FD,LAUNCH_TOKEN,'TIXOLOGY_TURN_BINDING'):\n"
                           "    env.pop(key,None)\n")
    wrapper = contents(pool / "bin/codex").decode()
    wrapper = replace_exact(wrapper, "pool=Path(__file__).resolve().parents[1]",
                            "pool=Path(__file__).parents[1]")
    wrapper = replace_exact(wrapper, """from builder_roster import admitted_slot
if workspace.name!='work':
    raise SystemExit('current directory is not an enrolled builder worktree')
admitted_slot(pool,slot)
""", WRAPPER_ADMISSION)
    wrapper = replace_exact(wrapper, """arguments=sys.argv[1:]
if arguments[:3]==['-a','never','exec']:
    subprocess.run([sys.executable,str(pool/'rollover.py'),str(slot)],check=True)
""", """if arguments[:3]==['-a','never','exec']:
    rollover=pool/'rollover-held.py'
    if digest(rollover,0o700)!=approval['aliases']['rollover-held.py']:
        raise ValueError('held rollover differs from its approved digest')
    run_rollover([sys.executable,'-B',str(rollover),str(slot)],held_lock)
os.close(held_lock)
os.environ.pop(LOCK_FD,None)
if arguments[:3]==['-a','never','exec']:
""")
    wrapper = replace_exact(wrapper, "            from plugin_runtime import at_fresh_claim\n", "")
    wrapper = replace_exact(wrapper, """    from plugin_runtime import detached_archive, resolve
    _,installed,_=resolve(pool,slot)
    archive=detached_archive(pool,slot,installed)
""", """    from plugin_runtime import detached_archive
    archive=detached_archive(pool,slot,Path(runtime_version))
""")
    start = wrapper.index("            def signed_status(ticket):\n")
    end = wrapper.index("            if json.loads((slot/'plugin-runtime.json')", start)
    wrapper = wrapper[:start] + wrapper[end:]
    start = wrapper.index("if arguments[:3]==['-a','never','exec'] and os.environ.get('TIXOLOGY_TURN_BINDING'):")
    wrapper = wrapper[:start] + "os.execv(host,[host,*arguments])\n"

    rollover = contents(pool / "rollover.py").decode()
    rollover = replace_exact(rollover, "from detached_release import receipt_matches_checkout, signed_release",
                             """sys.dont_write_bytecode = True
from held_alias_policy import use_source_imports, verify_checkout, verify_entry, verify_plugin, verify_route

verify_entry(__file__, "rollover-held.py")
root = Path(__file__).parent
slot = Path(sys.argv[1])
approval = verify_route(root, slot)
verify_checkout(slot, approval)
use_source_imports(slot)
verify_plugin(slot, approval)
from held_alias_provider import admit_rollover
binding_file = admit_rollover(root, slot, alias=approval)

from detached_release import receipt_matches_checkout, signed_release""")
    rollover = replace_exact(rollover, "from builder_roster import admitted_slot\n\nroot = Path(__file__).resolve().parent\n", "")
    rollover = replace_exact(rollover, """slot = Path(sys.argv[1]).resolve()
workspace = slot / 'work'
admitted_slot(root, slot)
binding_file = Path(os.environ['TIXOLOGY_TURN_BINDING']).resolve()
""", "workspace = slot / 'work'\n")
    return {"launch-held.py": launch.encode(), "held-bin/codex": wrapper.encode(),
            "rollover-held.py": rollover.encode(), "recover-held.py": (SOURCE / "recover-held.py").read_bytes(),
            "held_alias_policy.py": (SOURCE / "held_alias_policy.py").read_bytes(),
            "held_alias_provider.py": (SOURCE / "held_provider.py").read_bytes()}


def shared_digests(pool):
    return {name: digest(pool / name) for name in SHARED}


def pinned_shared(pool, approval):
    current = shared_digests(pool)
    if current != approval["shared"]:
        raise ValueError("held alias shared source digests differ")
    capacity = record(pool / "slot-5/provider-capacity.json")
    for name, field in (("launch.py", "launcher_sha256"), ("bin/codex", "wrapper_sha256")):
        if current[name] != capacity[field]:
            raise ValueError("shared launch sources differ from the Slot 5 receipt")
    return tuple((current[name], (pool / name).stat().st_mode, (pool / name).stat().st_ino)
                 for name in SHARED)


def stage(pool, bundle, scope, plugin):
    if any(bundle.iterdir()):
        raise ValueError("alias staging directory must be empty")
    scope = record(scope)
    if set(scope) != {*FIELDS, "binary", "worktree", "checkpoint"}:
        raise ValueError("provide an exact alias scope without generated digests")
    (bundle / "held-bin").mkdir(mode=0o700)
    shared = shared_digests(pool)
    aliases = stage_aliased_sources(pool)
    slot = slot_for(pool, scope["destination"])
    selected = record(slot / "plugin-runtime.json")
    approval = scope | {"shared": shared, "plugin": plugin_digest(plugin), "plugin_path": str(plugin),
                        "plugin_source": selected["source"],
                        "aliases": {name: sha256(data).hexdigest() for name, data in aliases.items()}}
    validate_approval(pool, approval)
    verify_plugin(slot, approval)
    if shared_digests(pool) != shared:
        raise ValueError("shared sources changed during alias staging")
    for name, data in aliases.items():
        compile(data, name, "exec")
        publish(bundle / name, data, ALIAS_MODES[name])
    publish(bundle / "approval.json", encode(approval), 0o600)


def require_inactive(slot):
    for name in ("supervisor.pid", "supervisor.next.pid"):
        path = slot / name
        if not os.path.lexists(path):
            continue
        value = contents(path, 0o600, limit=16)
        if not re.fullmatch(rb"[1-9][0-9]*\n", value) or int(value) <= 1:
            raise ValueError("unexpected held alias supervisor PID")
        for probe in (os.killpg, os.kill):
            try:
                probe(int(value), 0)
            except ProcessLookupError:
                continue
            raise ValueError("held alias supervisor is still live")


def update(pool, bundle, approval_path, rollback):
    approval = record(approval_path)
    slot = validate_approval(pool, approval)
    with operation_lock(pool), operation_lock(slot), launch_lock(slot):
        before = None if rollback else pinned_shared(pool, approval)
        capacity = builder_numbers(pool)
        if approval["original_slot"] not in capacity or int(slot.name[5:]) in capacity:
            raise ValueError("held alias requires a roster origin and an isolated destination")
        files = {pool / name: (mode, approval["aliases"][name]) for name, mode in ALIAS_MODES.items()}
        authorization = slot / AUTHORIZATION
        approval_data = encode(approval)
        approval_digest = sha256(approval_data).hexdigest()
        files[authorization] = (0o600, approval_digest)
        ledger = pool / LEDGER
        prior = record(ledger) if os.path.lexists(ledger) else None
        phase = prior["phase"] if prior else "installing"
        if prior is not None and (prior != {"approval": approval_digest, "phase": phase}
                                  or phase not in ("installing", "installed", "rolling-back")):
            raise ValueError("held alias ledger belongs to a different approval")
        if rollback and prior is None or not rollback and phase == "rolling-back":
            raise ValueError("held alias operation conflicts with the recorded phase")
        alias_bin = pool / "held-bin"
        if os.path.lexists(alias_bin):
            if prior is None:
                raise ValueError("held alias binary directory already exists outside the transaction")
            if alias_bin.resolve(strict=True) != alias_bin or not alias_bin.is_dir():
                raise ValueError("noncanonical held alias binary directory")
            info = alias_bin.stat()
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("held alias binary directory must be private")

        def pending(path):
            return path.with_name(f".{path.name}.{approval_digest}.pending")

        # Only the exact approval can have pending files with these names.
        # The pool lock excludes another writer for the transaction.
        for path in (*files, ledger):
            draft = pending(path)
            if os.path.lexists(draft):
                with opened(draft):
                    pass
                draft.unlink()
                sync(draft.parent)
        present = set()
        for path, (mode, expected) in files.items():
            if os.path.lexists(path):
                if prior is None or digest(path, mode) != expected:
                    raise ValueError(f"unapproved held alias file: {path.name}")
                present.add(path)
            elif phase == "installed":
                raise ValueError(f"installed held alias file is missing: {path.name}")

        def save_phase(value, *, replace):
            publish(ledger, encode({"approval": approval_digest, "phase": value}),
                    0o600, replace=replace, draft=pending(ledger))

        if rollback:
            require_inactive(slot)
            if phase != "rolling-back":
                save_phase("rolling-back", replace=True)
            for path in reversed(files):
                if path in present:
                    mode, expected = files[path]
                    if digest(path, mode) != expected:
                        raise ValueError("held alias file changed during rollback")
                    path.unlink()
                    sync(path.parent)
            if alias_bin.is_dir() and not any(alias_bin.iterdir()):
                alias_bin.rmdir()
                sync(pool)
        else:
            reserved = ("supervisor.pid", "supervisor.next.pid", "held-provider-supervisor.json",
                        "held-alias-ready.json", "held-alias-confirmed.json",
                        ADMISSION, RESERVATION, "active.json")
            if any(os.path.lexists(slot / name) for name in reserved):
                raise ValueError("reconcile the destination evidence before installing a held alias")
            if os.path.lexists(pool / ".held-provider-rollback"):
                raise ValueError("shared held provider installation already exists")
            verify_plugin(slot, approval)
            staged = {pool / name: contents(bundle / name, mode) for name, mode in ALIAS_MODES.items()}
            staged[authorization] = approval_data
            if any(sha256(data).hexdigest() != files[path][1] for path, data in staged.items()):
                raise ValueError("staged aliases differ from their approved digests")
            if prior is None:
                save_phase("installing", replace=False)
            alias_bin.mkdir(mode=0o700, exist_ok=True)
            for path, data in staged.items():
                if path not in present:
                    publish(path, data, files[path][0], draft=pending(path))
            if any(digest(path, mode) != expected for path, (mode, expected) in files.items()):
                raise ValueError("held alias installation readback failed")
        if not rollback and pinned_shared(pool, approval) != before:
            raise ValueError("shared sources changed during the held alias operation")
        if rollback:
            ledger.unlink()
            sync(pool)
        elif phase != "installed":
            save_phase("installed", replace=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pool", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--authorization", type=Path, required=True)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--stage", action="store_true")
    action.add_argument("--rollback", action="store_true")
    parser.add_argument("--plugin", type=Path)
    args = parser.parse_args()
    if args.stage != (args.plugin is not None):
        parser.error("--plugin is required for staging only")
    os.umask(0o077)
    try:
        pool = args.pool.resolve(strict=True)
        bundle = args.bundle.resolve(strict=True)
        if bundle == pool or bundle.is_relative_to(pool):
            raise ValueError("keep the staged bundle outside the pool")
        if args.stage:
            stage(pool, bundle, args.authorization.absolute(), args.plugin.absolute())
        else:
            update(pool, bundle, args.authorization.absolute(), args.rollback)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Held alias operation refused: {error}\n")


if __name__ == "__main__":
    main()
