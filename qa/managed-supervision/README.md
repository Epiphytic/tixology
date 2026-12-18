# MS05 offline supervision qualification

Run from the repository checkout with the pinned Rust toolchain.

```sh
umask 0002
cargo test --offline --locked --manifest-path qa/managed-supervision/Cargo.toml -- --nocapture
```

The qualification starts six successive child processes in a private fixture
directory. Each stage finishes and exits before the next stage opens its
durable state. The initiating process sets up the project and submits a signed
proposal. The next process sees that proposal and handles it with a fresh host
report from the named supervisor. A separate process performs the review. A
fresh process settles the held review and the operator intervention. Two
further processes check idle behavior after the command and worker lease
deadlines.

The build and review hosts share a signed registry checkpoint and have distinct
enrollments, keys, capacity reports, lifecycle ledgers, and independently
retained pool anchors. The real pools admit a named supervisor, a pooled
builder, and an ephemeral reviewer. The builder and reviewer sign the same
SHA-256 digest with different role keys. The reviewer also claims a real
`Executor` intent bound to that digest and its exact pool reservation. The
fixture checks refusal of the builder's self-review, a revoked review grant,
the original signed command replay after reopening, and callbacks signed by
keys outside the registered recipient. Repeating the accepted callback keeps
its original completion record. The subsequent idle processes reopen and
verify the terminal delivery and unchanged watermarks.

The supervisor routes review feedback to the operator through one journaled
escalation with an exact command ID. The receiver verifies the intended
operator and current lifecycle fence. The operator's pinned signing key
supplies the `HumanApproval` callback. The restarted supervisor reconciles
the original command with one result read. There is one durable project
completion, and signed completion, revocation, and cleanup proofs release the
reviewer's pool custody. The ephemeral ledger identity is retired and the
fixture's session directory is removed.

Both idle processes supply current lifecycle reports while advancing a
synthetic clock. The fixture measures 16 idle ticks and zero calls through
either the command broker or model stub during those ticks. The claim broker,
command broker, deterministic callbacks, and operator intervention are local
fixtures. The two host enrollments are logical hosts in one test runner. This
run does not use a network service, an LLM provider, a live operator, or an
installed daemon or host manager.

The parent checks every child exit status and reports the counts under
`MS05 offline evidence`. Child mode checks its stage, directory ownership and
permissions, and parent-process marker before writing any files. The parent
removes the fixture directory on exit.
