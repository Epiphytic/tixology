# Tixology

Tixology keeps software agents up to date as they build. The team records what the software must do and why. Each time an agent claims a tix, it gets the current specifications and decisions that it has permission to read.

## Why Tixology exists

A few minutes can change the meaning of an assignment. Suppose one agent changes the unit for a timeout from seconds to milliseconds. A reviewer accepts the decision. Another agent updates the server. A third agent starts the client with the specification it read an hour ago. The client sends `10` for a ten-second wait. The server waits only ten milliseconds. The server agent and the client agent can each pass their tests. The two programs still disagree.

The time between changes can be short even in this project. Within 46 minutes, the team merged a Turtle encoder, a workflow validator, and support for recording Git activity. A worker that waited through those changes could start its next assignment with all three missing from its original instructions. [Encoder PR](https://github.com/Epiphytic/tixology/pull/46) · [Validator PR](https://github.com/Epiphytic/tixology/pull/48) · [Git activity PR](https://github.com/Epiphytic/tixology/pull/52)

**Tix** stands for tickets. It also sounds like the ticks of a clock. Each claim is a time to check what has changed. Two agents need to agree on the unit for that timeout. With 20, 200, or 2,000 agents, each worker still needs to know which decisions affect its part of the project. These team sizes are targets for the [implementation and load test plan](docs/superpowers/plans/2026-12-06-current-intent-at-claim.md).

Today, a claim retrieves current project knowledge and retains the accepted instructions for the tix. The next step is to show which other agents have active tix on the same interface. See the [intake assessment](docs/intent-at-intake.md).

## Install and initialize the CLI

Sign in to the GitHub CLI. Use a version that supports `gh attestation verify --source-digest`. Run these commands to install the release and set up Tixology.

```sh
curl -fsSLo setup.sh https://raw.githubusercontent.com/Epiphytic/tixology/main/setup.sh && bash setup.sh
export PATH="$HOME/.local/bin:$PATH"
tix init
```

The installer verifies the binary against the release commit and the Epiphytic build workflow. It installs `tix` and its alias `tixology` in `~/.local/bin`. Release binaries support Linux and macOS on x86-64 and ARM64. For Linux, use glibc 2.35 or later. To install from a source checkout, run `cargo install --locked --path crates/cli`.

Run `bash setup.sh` again to upgrade the CLI. If Codex and Python 3 are available, setup lists new or changed hooks in an installed `agent-turn@tixology` plugin. If setup lists hooks for review, start a fresh Codex session and open `/hooks`. Review each listed hook before you trust it.

To install a newer stable release only, run `bash setup.sh --update-if-newer`.
To check GitHub each hour, run `bash setup.sh --enable-auto-updates`.
To change the interval to 15 minutes, run `bash setup.sh --enable-auto-updates 15`.
To follow committed changes in a trusted local checkout, run
`bash setup.sh --enable-auto-updates 15 --local-repo /path/to/tixology`.
Local builds execute code from that checkout without GitHub attestation.
To stop the checks, run `bash setup.sh --disable-auto-updates`.
See [automatic updates and live Codex hooks](docs/workflow/codex-plugin-release-selection.md#automatic-updates).

For concurrent plain Codex sessions, [protect active hook paths](docs/workflow/codex-plugin-release-selection.md#protect-active-hook-paths).

On macOS, you can sign the CLI locally after GitHub attestation verification.
Get the public fingerprint from `security find-identity -v -p codesigning`.
Select a Developer ID Application identity. Replace `FINGERPRINT` with its
40 hexadecimal digits.

```sh
TIX_LOCAL_DEVELOPER_ID_SHA1=FINGERPRINT bash setup.sh --enable-auto-updates 15
```

The timer saves the fingerprint. The private key stays in Keychain. For a
manual install, set the same variable when you run `bash setup.sh`.
This option applies only to stable GitHub releases. If the installed version is current but the signature does not match,
the timer downloads and verifies that release again. A matching signature
on the download keeps the original bytes. Otherwise, the installer signs a local copy.
The GitHub attestation covers the download before local signing.
Keychain can request approval. If signing or verification fails, the
installer keeps the previous CLI. The timer tries again at the next check.
To stop local signing, configure the timer again without the variable.

Before you replace the native plugin cache with `--codex-plugin`, [finish the active turns and close the Codex sessions that use it](integrations/agent-turn/README.md#update-or-recover-the-codex-plugin). For an enrolled Codex home, ordinary setup stages the verified bundled plugin from the stable release for review and a supported fresh launch. CLI-only users can opt in with `bash setup.sh --enroll-codex-updates`. See [published candidate staging and holds](docs/workflow/codex-plugin-release-selection.md#stage-the-published-candidate-with-setup). To install or update the Codex plugin with the CLI, use `bash setup.sh --codex-plugin "$tix_repo"`. Set `tix_repo` to the absolute path of a clean checkout of the latest Tixology release. Install `lsof` before you update an existing plugin cache with setup. Only one setup process can update a Codex home at a time. Setup checks for open Codex files in an existing plugin home before download and again immediately before marketplace registration. Setup defers the update if it finds an active session or cannot complete the check. The setup lock only controls setup processes. Native Codex can start after the last check. Keep sessions that use this home closed until the plugin update finishes. Setup verifies the CLI attestation and checks the marketplace and plugin files against the release commit before it registers the marketplace. Setup checks the same files again after review. Add `--review-codex-hooks` to open Codex for review during setup. Exit Codex when done so setup can check the result.

Setup keeps the verified CLI if the plugin fails its readiness check. Rerun the combined install command after review to verify the release again. To check the trust status of an existing plugin, run `bash setup.sh --check-codex-hooks` from the directory where you start the worker. Run `bash setup.sh --review-codex-hooks` in a terminal to open Codex for pending review and check again after exit. See the [agent plugin install guide](integrations/agent-turn/README.md#install).

## Start a project

- Run the Rust service locally with SQLite. For Cloudflare, use a SQLite-backed Durable Object. See the [local server guide](crates/native/README.md), [Cloudflare setup](deploy/cloudflare/credentials.md), and [operations guide](docs/operations.md).
- Set up a repository identity. Delegate permissions to a separate identity for each worktree. See the [CLI guide](crates/cli/README.md#git-worktrees) and the [agent plugin](integrations/agent-turn/README.md).
- Start an interactive coding session in the enrolled checkout with [`tix codex`](crates/cli/README.md#unattended-nostr-signing-sessions). Approve Keychain access at startup if prompted. The signer exits with the host.
- Start with a fixed set of tix, or let agents propose new tix as they work. A reviewer can accept a proposal. A phase coordinator can send each tix to a new agent session. See the [workflow guide](docs/task-loop.md).
- Control who can read, change, or delegate work. A designated provider can send an encrypted secret to an agent with permission to request it. See the [authority guide](docs/authority.md), [JWT guide](docs/jwt.md), [federated identities](docs/federated-auth.md), and [scoped secrets](docs/scoped-secrets.md).

## Project references

For a manual production deployment, run `tix init deploy prod` from the operator checkout.

Use the [ontology README](docs/ontology/README.md) for the specification, history, graph queries, and import examples. See [project memory](docs/history.md) to record decisions. See the [watch protocol](docs/watches.md) to follow changes to a tix or a branch.

See [optional sync to Beads](integrations/beads-sync/README.md) to copy task titles and completion status to a selected tracker.

## Verification

Run `make check` to test the native server and local workerd. Run `make profile` to measure signed reads and writes on both. The [conformance guide](qa/README.md) lists the tools, commands, and baseline measurements. The [delivery plan](docs/plan.md) records completed milestones.

### Sign macOS releases with Developer ID

GitHub Actions builds and attests five original assets. The build jobs have
no access to the Apple identity. Do not register the Mac that has the
identity as an Actions runner. Use a separate macOS account with no
workflow jobs. Run a reviewed local copy of
[`apple_release.py`](.github/scripts/apple_release.py) with Python 3.11 or
later and GitHub CLI at `/opt/homebrew/bin/gh`. Use a private installation
directory with mode 0700. Put the 40-digit Developer ID Application
certificate fingerprint in a file named `fingerprint` in that directory.
Keep the private key in Keychain.

The signer accepts no command arguments. Start it from a LaunchAgent
with Python options `-I -B`. Set the working directory to `/`. Use a
900-second interval. To stop signing, unload the LaunchAgent. Update
the installed script only after a separate review. Do not run a copy
from a pull request or from an automatic checkout.

The signer checks the latest stable Epiphytic/tixology release. It
checks the tag, main history, publisher, successful release workflow and
publication step. It verifies both original Mac files before signing
either one. Each attestation must bind the file name and digest to a
self-hosted build in the same release run on a push to main. A retry
can reuse artifacts from an earlier attempt of that run. The signer
checks the release again before each signature and upload. It never
runs the binaries.

The signer writes `tix-macos-developer-id.zip` and `receipt.json` in
its private directory. Releases with the Apple attachment marker accept
one additional archive from the designated publisher. Earlier releases
keep the local archive only. Never replace the original assets. If an
upload is interrupted, keep the receipt and archive together. Run the
signer again to compare the digest. Stop on a mismatch. If GitHub
shows an incomplete upload, stop the agent. Confirm the release ID,
archive name, publisher ID and incomplete status. An operator can
remove only the incomplete archive after the upload process stops.
Keep all five original assets. Start the agent with the same receipt.

The archive contains both Mac binaries and a manifest of the original
and signed SHA-256 digests. GitHub attests the original files. The
Developer ID signature covers each signed copy. Check the Apple identity
and identifier `org.epiphytic.tix` before use. The signer requests a
secure timestamp and the hardened runtime. It does not notarize the
files. The installer continues to verify the original GitHub assets.

Keep the same Apple team and identifier across updates. Keychain can request
access again for each profile on the first signed release. See the
[CLI guide](crates/cli/README.md) to reuse a signing session.
