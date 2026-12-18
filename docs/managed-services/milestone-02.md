# Static host qualification

The daemon starts listeners independently of an interactive coding session.
The tests cover service launch, operator intent and host reservation recovery.
A coding process is outside this milestone. Use disposable accounts and the
example keys only in a test environment.

## Repeat the checks

```sh
cargo test --locked --manifest-path crates/agentd/Cargo.toml
cargo test --locked --manifest-path crates/agent-host/Cargo.toml
cargo test --locked --manifest-path crates/agent-journal/Cargo.toml --test ops_crash
cargo build --locked --release --manifest-path crates/agentd/Cargo.toml
cargo build --locked --release --manifest-path crates/agent-host/Cargo.toml --example lifecycle_fixture
daemon="$PWD/crates/agentd/target/release/tix-agentd"
fixture="$PWD/crates/agent-host/target/release/examples/lifecycle_fixture"
uv run --script qa/lifecycle_profile.py "$daemon" "$fixture"
```

The daemon tests send SIGKILL after the startup epoch is durable but before
socket bind. Restart skips that epoch and rejects a signed message from it.
Another kill occurs after saving an operator hold but before returning any
reply bytes. The hold survives exactly once and a freshly signed replay of
its sequence fails. The journal suite separately exercises process death
around effects and delivery. Run recovery tests in an account without
an installed service to exercise full executable replacement. With an
existing foreign definition the swap tests require binding refusal and
verify the definition and executable remain unchanged.

In a logged-in macOS GUI session run
`python3 -B qa/agentd_launchd.py "$daemon" "$fixture"`. This loads a
private copy using the rendered LaunchAgent with a unique label, registers
and drains a listener, kills that job and checks the replacement before
unloading it. The replacement answered after 5.09 s with epoch 3 and
control sequence 2. The Mac remained running.

## Repeat the Linux reboot in a disposable VM

Use the [user service](agentd.md) with a builder listener and a user
manager configured to start at boot. Before starting the service, write
`"$fixture" policy` output to the private root's lifecycle-policy.json
with permissions 0600 and run `"$bin" --root "$root" lifecycle-init`.
Use the registration and drain sequence in qa/agentd_launchd.py with the
current epoch. For a lease, use the assignment in qa/lifecycle_profile.py.
Keep the synthetic registry and its independently supplied checkpoint
anchor separate. In production the trusted anchor needs independent
rollback protection.

```sh
umask 077
mkdir "$HOME/host-state" "$HOME/host-floor"
checkpoint="$HOME/host-state/registry.json"
anchor="$HOME/host-floor/anchor.json"
"$fixture" host-create "$checkpoint" "$anchor"
cat /proc/sys/kernel/random/boot_id
"$bin" --root "$root" lifecycle-status builder
sha256sum "$checkpoint" "$anchor" "$root/lifecycle-policy.json" "$root/desired.json"
```

Reboot the guest and restore the shell variables. Run
`"$fixture" host-restore "$checkpoint" "$anchor"` and repeat the last
three commands. On Ubuntu 24.04 ARM64 the boot ID changed from
`b512b162-641f-48fa-958b-4ba35c3ca0df` to
`551a3afd-ec7f-43d9-9652-fe12dbd7c353`. All four hashes matched.
The separate registry fixture restored generation 1, draining, anchor
revision 4 and reservation 3. It denied new admission. The service
advanced from epoch 7 to 8 while retaining control sequence 2, generation
1, draining and lease generation 7. Liveness returned as uncertain.
A later `systemctl --user kill --kill-whom=main --signal=SIGKILL tix-agentd.service`
in that VM produced a new PID answering status after 2.19 s.

## Resource observations

Single release-build runs on ARM64. The profile measures daemon CPU during
a signed report sweep, resident bytes after idle and time to reconnect
on a direct process restart. Idle CPU was below measurement resolution
in every sample over one heartbeat TTL plus 100 ms. Manager restart
delays above include manager scheduling.

| System | Listeners | Sweep (s) | CPU (ms) | RSS (bytes) | Restart (ms) |
|---|---:|---:|---:|---:|---:|
| macOS | 1 | 0.010 | 0.21 | 3211264 | 47.1 |
| macOS | 100 | 0.585 | 14.1 | 3801088 | 47.3 |
| macOS | 500 | 3.595 | 83.0 | 3620864 | 50.6 |
| Ubuntu VM | 1 | 0.002 | 0 | 3428352 | 26.0 |
| Ubuntu VM | 100 | 0.122 | 20 | 3690496 | 23.9 |
| Ubuntu VM | 500 | 0.617 | 60 | 4608000 | 24.7 |
