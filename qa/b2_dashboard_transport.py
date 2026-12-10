"""Build and run the private CLI variant for one caller-side response loss.

The inserted code exists only in the extracted QA build. All other requests
run the supplied normal CLI. Use the original native session for signing.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

from dashboard_live_qualification import require, save

SOURCE = Path(__file__).resolve()
REPO = SOURCE.parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def replace_exact(source, old, new, count=1):
    require(source.count(old) == count, "PR #234 seam has changed")
    return source.replace(old, new)


def build(source, destination):
    """Build from a clean, pinned source archive in a disposable directory."""
    require(not (source / ".git").exists() and source != REPO,
            "build the QA CLI from a disposable Git archive")
    cli = source / "crates/cli/src"
    main = cli / "main.rs"
    seam = cli / "action_response_loss.rs"
    code = main.read_text()
    code = replace_exact(code, "#[cfg(all(test, unix))]", "#[cfg(unix)]", 3)
    code = replace_exact(code, "fn main() -> ExitCode {",
                         "fn main() -> ExitCode {\n    action_response_loss::init();")
    code = replace_exact(code, "            let result = exchange();",
                         """            let result = exchange();
            if let Some(loss) = &action_loss {
                loss.record_attempt(result.as_ref().ok().map(|response| response.status()))?;
            }""")
    main.write_text(code)
    code = seam.read_text().split("#[test]", 1)[0]
    code = replace_exact(code, "loopback_target()", "fixture_target()", 2)
    code = replace_exact(code, '''    assert_eq!(url.scheme(), "http");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert!(url.port().is_some());
    assert_eq!(project, "dashboard-command-fixture");''', '''    assert!(
        (url.scheme() == "http" && url.host_str() == Some("127.0.0.1") && url.port().is_some())
        || (origin == "https://tix.dev.epiphytic.org" && project == "tixology")
    );''')
    code = replace_exact(code, "    deadline_ms: u128,", "    deadline_ms: u128,\n    withhold: bool,")
    code = replace_exact(code, "    started: Instant,", "    started: Instant,\n    replay: bool,")
    code = replace_exact(code, '''        if directory.join("lost.json").try_exists().map_err(failure)? {
            if directory.join("released").try_exists().map_err(failure)? {
                return Ok(None);
            }
            return Err(response_lost());
        }''', '''        let replay = directory.join("lost.json").try_exists().map_err(failure)?;
        if replay && !directory.join("released").try_exists().map_err(failure)? {
            return Err(response_lost());
        }
        // A crash or uncertain response must not allow an unwitnessed replay.
        let marker = if replay { "replay-attempted" } else { "attempted" };
        match File::options().create_new(true).write(true).open(directory.join(marker)) {
            Ok(file) => {
                file.sync_all().map_err(failure)?;
                File::open(directory).and_then(|dir| dir.sync_all()).map_err(failure)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Err(response_lost()),
            Err(error) => return Err(failure(error).into()),
        }''')
    code = replace_exact(code, "            started: Instant::now(),", "            started: Instant::now(), replay,")
    code = replace_exact(code, "        if !response.status().is_success() {",
                         "        if !self.scope.withhold || self.replay || !response.status().is_success() {")
    seam.write_text(code + '''
impl Armed {
    pub(super) fn record_attempt(&self, status: Option<http::StatusCode>) -> std::result::Result<(), AttemptFailure> {
        let mut log = File::options().create(true).append(true)
            .open(self.directory.join("http-attempts")).map_err(failure)?;
        writeln!(log, "{}", status.map_or(0, |status| status.as_u16())).map_err(failure)?;
        Ok(())
    }
}

pub(super) fn init() {
    assert!(session::active());
    LATCH.set(env::var_os("TIX_QA_ACTION_LOSS").unwrap().into()).unwrap();
}
''')
    subprocess.run(["cargo", "build", "--locked", "--manifest-path", "crates/cli/Cargo.toml", "--bin", "tixology", "--target-dir", str(destination)],
                   cwd=source, check=True, timeout=1800)
    return destination / "debug/tixology"


def wrapper(root, normal, fault, config):
    save(root / "transport.json", config)
    executable = root / "tix"
    executable.write_text("#!/bin/sh\nexec " + shlex.join(map(str, [
        sys.executable, "-B", SOURCE, "_request", root, normal, fault,
    ])) + ' "$@"\n')
    executable.chmod(0o700)
    return executable


def invoke(binary, args, env, *, body):
    result = subprocess.run([binary, *args], input=body, stdout=subprocess.PIPE, env=env, timeout=20)
    sys.stdout.buffer.write(result.stdout)
    return result


def forward(root, normal, fault, args):
    from b2_dashboard_driver import Target, select_batch

    env = dict(os.environ)
    config = read(root / "transport.json")
    target = Target(**config["target"])
    # Product activity always pins the target and placement of --json.
    pinned = ["--origin", target.origin, "--project", target.project]
    registration = pinned + ["request", "POST", target.actions + "/runs", "--json", "-"]
    events = pinned + ["request", "POST", target.actions, "--json", "-"]
    # Detached settlement supplies the project via the bound broker environment.
    release = ["turn-update", "--stdin"]
    acquisition = args[:1] == ["claim-next"] and "--turn-binding" in args
    if acquisition:
        result = subprocess.run([normal, *args], stdout=subprocess.PIPE, env=env, timeout=30)
        if result.returncode == 0:
            claim = json.loads(result.stdout)
            require(claim["task"]["id"] == target.child and not (root / "acquisition.json").exists(),
                    "managed acquisition did not return exactly one planned child")
            save(root / "acquisition.json", {key: claim[key] for key in ("claim_id", "generation", "revision")})
        sys.stdout.buffer.write(result.stdout)
        return result.returncode
    if args not in (registration, events, release):
        os.execve(normal, [normal, *args], env)

    require(env.get("TIXOLOGY_SESSION_SOCKET") and env.get("TIXOLOGY_SESSION_CAPABILITY")
            and not env.get("TIXOLOGY_SECRET_KEY"), "expected the native worker broker")
    require((env.get("TIXOLOGY_ORIGIN"), env.get("TIXOLOGY_PROJECT")) ==
            (target.origin, target.project), "worker broker target changed")
    body = sys.stdin.buffer.read(2**20 + 1)
    require(0 < len(body) <= 2**20, "unexpected fixture request size")
    payload = json.loads(body)
    if args == release and not (payload.get("protocol") == "detached-review-v1"
                                and payload.get("action") == "submit"):
        return invoke(normal, args, env, body=body).returncode
    if args == release:
        require(payload["ticket"] == target.child and payload["project"] == target.project
                and payload["generation"] == read(root / "claim.json")["generation"],
                "release changed the witnessed child or generation")
        operation = payload["operation_id"]
        with (root / "release.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            intent = {"operation_id": operation, "bridge_input_sha256": sha(body)}
            destination = Path(config["release_intent"])
            if destination.exists():
                require(read(destination) == intent, "release intent changed")
            else:
                save(destination, intent)
        result = invoke(normal, args, env, body=body)
        if result.returncode == 0:
            returned = json.loads(result.stdout)
            require(returned["operation_id"] == operation, "release receipt changed operation")
            save(root / "release.json", returned)
        return result.returncode

    if args == registration:
        require(payload["task"] == target.child, "registration changed child")
        result = invoke(normal, args, env, body=body)
        if result.returncode == 0:
            require(json.loads(result.stdout)["binding"] == payload | {"reporter": config["signer"]},
                    "signed run enrollment changed")
            save(root / "enrollment.json", {key: payload[key] for key in ("run_id", "generation")})
        return result.returncode

    enrollment = read(root / "enrollment.json")
    selected = select_batch(target, target.actions, body, enrollment["run_id"])
    if selected is None:
        return invoke(normal, args, env, body=body).returncode
    request_sha, event_ids = selected
    scope_path = root / "scope.json"
    with (root / "selection.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        identity = {"request_sha256": request_sha, "event_ids": event_ids}
        if scope_path.exists():
            require(all(read(scope_path)[k] == v for k, v in identity.items()),
                    "ambiguous designated command batch")
        else:
            require(read(root / "claim.json")["generation"] == enrollment["generation"],
                    "run enrollment does not match the witnessed generation")
            scope = {"origin": target.origin, "project": target.project, "method": "POST",
                     "route": target.actions, "signer": config["signer"], **enrollment,
                     **identity, "withhold": config["armed"],
                     "deadline_ms": int(time.time() * 1000) + 30_000}
            (root / "latch.lock").touch(mode=0o600)
            save(scope_path, scope)
    selected_env = env | {"TIX_QA_ACTION_LOSS": str(root),
                          "TIX_QA_VERIFIED_GENERATION": enrollment["generation"]}
    result = invoke(fault, args, selected_env, body=body)
    if result.returncode == 0:
        (root / "delivered.sha256").write_text(sha(result.stdout.rstrip(b"\n")))
        save(root / "delivered.json", json.loads(result.stdout))
    return result.returncode


if __name__ == "__main__":
    if sys.argv[1:2] == ["_request"]:
        raise SystemExit(forward(*(Path(arg) for arg in sys.argv[2:5]), sys.argv[5:]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target_dir", type=Path)
    args = parser.parse_args()
    print(build(args.source.resolve(), args.target_dir.resolve()))
