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
builder, and an ephemeral reviewer. The fixture places each role on a
specific host using required affinity and a single eligible host. It checks
authorization and recovery with these pins. The builder signs the artifact
SHA-256 digest. The reviewer signs an explicit verdict over that digest and
the exact build and review bindings. The product workflow independence guard
rejects the builder's signed attempt even when the builder has the same
scoped Execute permission as the reviewer. The reviewer also claims a real
`Executor` intent bound to the digest and exact pool reservation. The fixture
checks a revoked review grant, the original signed command replay after
reopening, and callbacks signed by keys outside the registered recipient.
Repeating the accepted callback keeps its original completion record. The
subsequent idle processes verify the terminal delivery and unchanged
watermarks.

The supervisor routes review feedback to the operator through one journaled
escalation with an exact command ID. The receiver verifies the intended
operator and current lifecycle fence. The operator's pinned signing key,
separate from the infrastructure and managed-grant roots, supplies the
`HumanApproval` callback. The restarted supervisor reconciles the original
command with one result read. The broker fixture derives that result from the
authorized callback and the durable message ID, verdict, and exact callback
digest. It uses product journal validation and a read-only SQLite evidence
query because the product inspection API exposes only aggregate counts.
There is one durable project completion. Signed completion, revocation, and
cleanup proofs release pool custody. The ephemeral ledger identity is
retired and the fixture's session directory is removed. Both pools reopen
with all slots idle and available.

Both idle processes supply current lifecycle reports while advancing a
synthetic clock. The fixture measures 16 idle ticks and zero calls through
either the command broker or the separate model port during those ticks. The
model port records one positive dispatch from a fresh builder pickup and
returns deterministic fixture bytes. Idle polling checks the actual drained
pool with no pickup. The claim broker, command broker, model port, callbacks,
and operator intervention are local fixtures. The two host enrollments are
logical hosts in one test runner. The measured port calls cover this harness.
Live providers, operator interactions, and host management are outside this
qualification.

The parent checks every child exit status and reports the counts under
`MS05 offline evidence`. Child mode checks its stage, directory ownership and
permissions, and parent-process marker before writing any files. The parent
terminates and reaps a child that exceeds 20 seconds and removes the fixture
directory on exit.
