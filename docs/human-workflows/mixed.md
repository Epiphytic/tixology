# Human decisions in a mixed workflow

Use a pinned workflow package with the working-task approval gate enabled.
A coordinator chooses a preferred worker and enrolls its signing identity
through the exact build grant for that task. Workflow claim hints show who
can take the builder lease. Technical review is a separate responsibility
with its own signed lease and artifact verification.

After technical review, a designated coordinator requests the human decision.
An operator designates the human signer's exact task approver grant. Use a
nondelegable, task-scoped grant limited to the needed actions and deadline.
Keep that key in the human-controlled signing environment. An ordinary
approve/write grant and a coordinator grant cannot satisfy the designated
approval gate. The server checks signing identity and designation, so the
operator is responsible for enrolling a key controlled by the intended human.

The task workflow view shows the waiting-for-approval state and the decision
action for the designated human. A rejection requires rework and a fresh
approval round. The next decision binds the revised artifact and review.
An expired approver grant cannot release the gate. Approval is pinned to the
reviewed head, and the autonomous integration follow-up reuses the same
receipt on retry.

The signed fixture uses disposable actors and runs against SQLite and local
workerd. It builds the workflow-role-preview hosts and uses their staged
fixture package. The conformance command requires the local Worker build
toolchain and Wrangler.

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test human_mixed -- --ignored --nocapture
```
