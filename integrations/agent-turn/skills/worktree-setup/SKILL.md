---
name: worktree-setup
description: Start a build pool or fresh worker. Set up Tixology for a Git repository or enroll a linked Git worktree for a named tix or phase when asked to configure Tixology worktree access.
---

**Pool startup** — [Start a build pool](../phase-dependency-review/SKILL.md#start-a-build-pool).
Use the first Bash block for a fresh task worker. Use the shared pool procedure
for project dispatch. Check retained state before a restart.

When authorized Tixology work exposes a learning, workaround, bug, issue, or problem, use [record-findings](../record-findings/SKILL.md) to capture it and any new work in native Tix. Keep ordinary unbound sessions unmanaged.

After assignment, use [tix-knowledge](../tix-knowledge/SKILL.md) if an open question needs earlier work. Use the assigned scope.

Use the installed `tix` CLI. Installing this plugin or loading this skill does not enroll the workspace. For an ordinary coding request in an unbound workspace, leave Tixology alone.

For an ordinary phased pool builder, follow the phased enrollment procedure in the phase-dependency-review skill. The repository supervisor creates a distinct project worker and passes its public identity pointer to the slot launcher. Use the explicit linked-worktree scopes below for other roles or requested isolation.

## Preserve each worker’s signer

Keep each worker’s credential configuration with its own enrollment when installing, expanding, or upgrading a pool. A template can supply reviewed plugin code. Preserve the destination worker’s identity pointer, signing broker, credential-store selection (including an unset `XDG_STATE_HOME`), and private archive. Provision a fresh signer for a new worker. Copying another worker’s runtime configuration, keychain, session socket, capability, or Codex authentication file can silently select that worker’s credentials.

Read the public key from the original provisioning receipt (`jq -er '.identity.public_key' "$receipt"`) independently of the configuration being installed. Pass it as `--expected-signer "$public_key"` before `--` in that worker’s `agent-launch.py` invocation, including on restart. Pointer-based worker loops require this argument. Keep the original public enrollment receipt when upgrading an existing launcher. Verify the live signer and a signed read from the destination before and after an upgrade. On mismatch keep the previous enrollment and stop before claiming work.

## Plan the assignment

Use `tix template task` for an unrestricted draft. Add
`--execution-requirements JSON` for public capabilities such as harness,
model and host. Use `--path /task/PARENT/CHILD/` for a signed preview of
default secret references. Check the saved effective references after
creation. Before launch, follow the [worker checks](../manage-agents/SKILL.md#check-the-worker-before-dispatch).
Keep manager recipes, private policies and credentials outside the checkout.

## Choose the configuration target

Run `tix credentials workspace` to check for an existing binding before worktree setup. Leave any existing binding in place. In a worker session, give the setup command to the operator to run in their own shell. Perform enrollment only in an operator-controlled session when the operator has requested that change.

- Use `tix init --global` to remember an existing deployment and its active operator profile for repository setup.
- Use `tix init --repo` from the primary checkout to bootstrap the project and configure the repository. Use a configured deployment and operator identity.
- For a linked Git worktree, prefer the narrowest scope the operator requested. Run one of these from the target worktree in an operator-controlled shell:

  ```sh
  tix init --worktree --task TICKET_ID
  tix init --worktree --phase PHASE_ID
  tix init --worktree --full
  ```

  Select exactly one scope. Use `--full` only if the operator explicitly authorizes project maintainer access for this worktree. If there is no authorized tix, phase, or full-access choice, ask the operator for one before enrolling.

Check that `tix init --help` supports these options and use Git to confirm the current worktree before making changes. Scoped enrollment needs the repository's configured origin, project, and sufficient signing authority. If these are missing or enrollment fails, report the failure and preserve the requested scope when resolving it. Keep signing credentials private. Confirm enrollment in the target worktree with `tix credentials workspace` and `tix pubkey`. Report the project and public principal.

Run ordinary Tixology commands in the enrolled worktree so the CLI can select the bound identity. Keep operator profiles and signing credentials out of the worker session.

## Start the coding session

Use `tix codex` from the enrolled checkout for an interactive session
without a ticket binding. Earlier CLI releases support `tix session run -- codex`.
Use `agent-launch.py` for bound tickets and supervised loops. Keep the
same signer for the host and its hooks. If a session fails verification,
stop and report it. Never fall back to an operator profile in a worker.

## Check signing in the worker shell

The operator's launcher check and the worker's shell have different permissions.
As the first shell operation after entering a new Codex or Claude Code worker,
run `tix session check && tix read TICKET_ID`, using the assigned tix ID.
For a worker without an assigned tix, use `tix ready` in place of the read.
The session check verifies the inherited signer and any bound live lease.
The read verifies that the worker shell can send a signed request.

If either command fails, stop work and report the command and exit status to
the coordinator. Preserve the existing private claim binding for the same
enrolled identity. The coordinator can resume the live claim with that signer
in a host that can sign, or arrange reassignment through the tix service.
Keep the signer, approvals, and sandbox permissions scoped to the tix.
