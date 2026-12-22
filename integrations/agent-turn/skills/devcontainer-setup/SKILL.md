---
name: devcontainer-setup
description: Use by default when asked to create, adapt or refresh a repository Dev Container or prepare a container image for a Tix worker. Also use when authoring or editing tickets that run in containers to determine required secret references. Skip ordinary ticket execution and deployment of an already approved image.
---

# Fit a development workspace to the repository

Work in the target checkout. Produce the configuration and verify it.
Keep setup separate from provisioning, publishing and worker enrollment.

## Decide what belongs in the image

1. Read repository guidance, existing Dev Container profiles, Dockerfiles,
   CI jobs and the commands contributors run. Inspect manifests and version
   files across the workspace, including nested packages. Identify the
   target architectures and the smallest useful build or test per component.
2. Match language versions to the tested CI matrix and toolchain files.
   Match package managers to lockfiles. For example, a pnpm workspace and
   a Rust crate need both toolchains, the pinned pnpm version and frozen
   installs. Check native headers, database services, test browsers and
   cross-compilation targets against actual commands. Skip tools inferred
   only from vendored files or examples. Surface incompatible pins.
3. Preserve working profiles and user edits. Extend the selected profile
   in place. Reuse a suitable CI Dockerfile and its build context when
   available. Check that a non-root user can write caches. In Tixology,
   retain the tix-worker profile and check its image digests against CI.

## Determine what a clean worker needs

Start with no host logins, credential helpers, signing keys or caches.
Do this assessment for each task before acceptance and again after edits.
For ticket planning, stop after this assessment unless setup was requested.

1. Trace the actual commands for checkout, private submodules, image pulls,
   locked dependency installs, model startup, build scripts, integration
   tests, publishing and deployment. Review variable names in example files,
   package registry settings, CI secret expressions and auth checks. Never
   read live credentials or print values. Separate optional paths from the
   commands this ticket will run.
2. Record the operation, consumer, public purpose, minimum permission,
   delivery stage and logical reference. Public dependencies and local builds
   can require none. Host-side Git export needs no guest checkout credential.
   A GCP CLI alone requires no cloud authority. For cloud calls check workload
   identity first. Keep registry pull access on the host when possible.
   Separate model access from build, deployment and signing permissions.
3. Match public names to the authorized project catalog. Preview the proposed
   document with `tix secrets authoring-preview` and its canonical path or
   existing ticket ID. Include required extra names in
   `document.secret_references.explicit`. Replacing this list drops omitted
   entries. Preserve existing requirements unless deliberately removing them.
   Re-read `secret_references.effective` after saving. If a purpose has no
   approved reference or consumer, record the gap and hold that operation.
4. Check `tix why` and supervisor `tix secrets task-readiness` for the
   selected worker and revision. Check `tix secrets claim-readiness` for
   the exact generation after claim. Fetch only at the point of use through
   the approved local Tix connector. Verify refusal without the provider,
   successful consumption and cleanup with disposable evidence first.
   Keep values out of tickets, prompts, build arguments, layers and logs.

## Create or adapt the profile

For a new setup use the bundled [configuration](assets/devcontainer.json),
[Compose service](assets/compose.yaml) and [Dockerfile](assets/Dockerfile)
as a starting point in .devcontainer/. These original files follow the
[FAFO workspace pattern](https://github.com/epicwhale/fafo-devcontainer/tree/e3efc86b99a527be7112c1b78849a0dd55bfb166).
The stack review draws on [Trail of Bits](https://github.com/trailofbits/skills/tree/c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5/plugins/devcontainer-setup/skills/devcontainer-setup).
No upstream checkout is required.

- Set the project name. Adjust relative paths for nested profiles.
  Mount just the checkout at /workspace. Keep service names and users
  consistent. Add only required sidecars, health checks and forwarded
  ports. Scope Compose projects to each active workspace.
- Install selected tools at build time. Pin base images and verify downloads.
  Prefer existing setup scripts after review. Make dependency installation
  repeatable and lockfile-aware. Keep changing source out of image layers.
  Use writable project-specific caches keyed by architecture and toolchain.
- Keep Rustup and Tix in the base. Include the configured coding CLIs.
  Set the AGENTS build argument to their space-separated names and CLOUD
  to the hosting provider. Use gcp for gcloud. Verify each CLI as the
  workspace user. Add support explicitly for an unknown provider. Keep shared logins,
  signer files, host sockets, privileged mode and ambient credentials out.
  Check Compose overrides, automatic credential forwarding and build context.
  Do not run untrusted features or lifecycle commands. Use a fresh writable
  workspace per ticket by default. Reuse approved image layers on warm hosts.

## Verify the result

Review the diff. Set CONFIG to the selected devcontainer.json path.
Validate Compose with docker compose -f .devcontainer/compose.yaml config
when applicable. With a trusted checkout and a local engine, run

```sh
devcontainer read-configuration --workspace-folder . --config "$CONFIG"
devcontainer up --workspace-folder . --config "$CONFIG"
devcontainer exec --workspace-folder . --config "$CONFIG" id -u
```

Check that the UID is nonzero. Verify tool versions and run the selected
locked build or tests with the same exec prefix. Check that a second setup
preserves user files. Remove only disposable resources created for testing.
Report the evidence for each tool choice, checks run and any untested steps.
For remote workers, document the approved image digest and launch settings
once available. A local configuration alone cannot enforce those settings.

Use [record-findings](../record-findings/SKILL.md) to save verified setup
details and unresolved constraints on the authorized Tix task.
