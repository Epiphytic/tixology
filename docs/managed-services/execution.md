# Execute a locally approved command

Use a dedicated Linux worker in a disposable VM with rootless Podman.
Keep the worker account, its local image store, the runtime configuration,
the kernel and Tix inside the trust boundary. The remote issuer controls
only a named choice. Keep signing keys, source secrets and other users'
work off this machine. The worker is trusted to use the broker correctly.
An account that can change the runner or the container store can also
change execution. Use a different VM for a different trust boundary.

## Operator setup

Use [command delivery](commands.md) to authorize a particular issuer,
worker, task lease generation, audience and command. This grant alone
cannot define a program. The worker also requires an operator-owned
definition. Use one permanent private state directory per project and
execution account. The directory serializes operations. Allow only one
execution at a time. Keep the directory across worker restarts.

Build on Linux from a reviewed revision. Use a trusted local system
installation of Podman at `/usr/bin/podman`. It must run rootless with
seccomp and cgroups v2 CPU, memory and process controls.

```sh
cargo build --locked --release --manifest-path crates/agent-exec/Cargo.toml
cargo build --locked --release --manifest-path crates/agent-command-cli/Cargo.toml
```

Have the operator install the executor as a root-owned executable named
`tix-agent-exec` with mode 0755 and the definition as a root-owned file
with mode 0644. Use real absolute paths with root-owned ancestors that
other accounts cannot write. Install the broker client separately.
Create the worker state directory as the non-root worker with mode 0700.

Preload a reviewed image into the worker account. Use the full local
image ID, including the `sha256:` prefix. Pin the complete build input
and toolchain in that image. Review any build scripts and dependencies.
Never include secrets. No source checkout, credentials or host paths are
mounted into the container. Prepare the image so the specified executable
can use a read-only root filesystem and a small writable, non-executable
temporary directory.

For example, replace the image placeholder in this operator definition.

```json
{
  "commands": {
    "build": {
      "image": "sha256:IMAGE_ID",
      "workdir": "/app",
      "argv": ["/usr/bin/gcc", "-ffreestanding", "-c", "/app/tiny.c", "-o", "/tmp/tiny.o"],
      "choices": {"compile": []},
      "env": {"LANG": "C"}
    }
  },
  "timeout_seconds": 12,
  "stdout_bytes": 65536,
  "stderr_bytes": 65536,
  "memory_mib": 128,
  "cpus": 1,
  "pids": 32,
  "tmpfs_mib": 16,
  "uid": 65532,
  "gid": 65532
}
```

The command name selects an entry. Each allowed choice appends a fixed
argument list. Use only operator-specified, nonsecret locale or timezone
values. The caller cannot supply a shell command, environment variable,
image, path or raw argument. The container runs as a numeric non-root
user without external networking, extra capabilities or host mounts.
The build result describes the exit. Files in the container are discarded.

## Run and recover

Add `executor_definition_sha256` to the worker's private command policy.
Set it to the lowercase SHA-256 of the exact installed definition bytes.
The policy actor must be `target`. Check this pin again after any
operator change. The supervisor can send the payload `{"choice":"compile"}`
using the normal broker. The target can then run the following.

```sh
tix-agent-command --policy "$policy" execute "$operation" \
  --executor /opt/tix/tix-agent-exec --definition /opt/tix/definition.json \
  --state "$state"
```

The client checks the pinned record and obtains the running transition
before handing the request to the local executor. It polls the broker for
cancellation and changes to authority. The executor receives no signing
environment. It records a reservation before container creation, saves
the container ID before start and verifies ownership before removal.
Progress reports identify the reserved, created and running stages.
Only fixed result descriptions go back to Tix. Local counts and hashes
can help investigate output limits. Protect those records as sensitive.

On interruption, look up the operation. If the broker still shows running,
cancellation requested or an unknown outcome, repeat the target command
with `--recover`. A final unknown receipt permits cleanup only and remains
unchanged. Verify the local ledger and container inventory before treating
cleanup as complete. Recovery uses the original state
directory. It checks the container name, nonce and recorded ID when
present. It never starts a command. If Tix denies access, use the local
operator's original request and ledger to reconcile the worker before
returning it to service. Do not assume an unknown outcome means that
nothing ran. Do not clear the state directory to retry an operation.

## Disposable qualification

Use a test VM with no host mounts or forwarded credentials and an empty
rootless Podman store. The fixture requires Python, GCC, static libc,
a standard Linux toolchain and the native Tix QA dependencies. It builds
a scratch image from the guest toolchain without downloading an image.
Use only a disposable VM. The fixture deliberately terminates a test
executor and exercises a waiting child process.

```sh
python3 -B qa/agent_exec_image.py > "$HOME/definition.json"
```

Have the test VM operator inspect and install this definition and the
compiled executor as above. Run as the unprivileged test account.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/agent_exec.py \
  /opt/tix/tix-agent-exec /opt/tix/definition.json
```

Confirm that `podman ps -a` shows no containers. Remove the disposable
VM after collecting the measurements.

On an Ubuntu 24.04 ARM64 VM with Podman 4.9.3 and a signed local SQLite
broker, the compile operation finished in 1.070 s and the test in 0.829 s.
The test checked numeric identity, network interfaces, capabilities,
seccomp, environment, read-only application files and the configured CPU,
memory and process limits from inside the container. The target rejected
an injected choice in 0.126 s before starting the executor. Output overflow
at a 65,536-byte cap returned an uncertain result in 0.778 s. Cancellation
of a process with a detached child took 1.494 s from submission through
cleanup. A 12 s timeout returned in 12.713 s. Both reported uncertain
effects. A separate forced executor death left no containers after recovery
and the same operation could not start again. These are single runs of
the debug binaries including broker and client overhead.
