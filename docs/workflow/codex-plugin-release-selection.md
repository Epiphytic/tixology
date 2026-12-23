# Codex plugin release selection

On Codex CLI 0.177.1, a release-specific marketplace alias can select a
reviewed agent-turn package before startup in the same Codex home. It uses
a separate package directory and separate hook trust entries. An existing
session can continue to use the original package. The fixture verifies the
package files and executable bits before and after the test. It also
verifies the native hook source, trust state, and completion receipts.

A second version directory under the original marketplace is different.
When the fixture adds version 0.12.0 next to version 0.11.0, a fresh app
server selects version 0.12.0 even though the Git marketplace ref still
points to 0.11.0. Its hooks require approval. An invocation-local trust
override for the inspected hashes does not cause the canonical staged
hooks to complete in this test. A cold resume of the old conversation
also selects 0.12.0 and fails both hooks. The already running session
completes both hooks from 0.11.0.

Keep a staged release outside the original marketplace cache. Use a
release-specific alias to select a reviewed package before discovery.
Keep both packages until their sessions and retained handoffs finish.

## Automatic updates

Automatic checks are off until you enable them. Save the installer as
`setup.sh`. Use Python 3.11 or later. Configure GitHub CLI for unattended
access to the release assets. Use the same account that runs Codex.

| Command | Result |
| --- | --- |
| `bash setup.sh --update-if-newer` | Check the latest stable GitHub release once. |
| `bash setup.sh --enable-auto-updates` | Check every 60 minutes. |
| `bash setup.sh --enable-auto-updates 15` | Set the interval to 15 minutes. Use 1 to 525600 whole minutes. |
| `bash setup.sh --disable-auto-updates` | Remove the user schedule and its installer copy. |

One schedule applies to each user. The schedule uses a macOS LaunchAgent
or a Linux systemd user timer. The user service manager must be active.
The first check occurs after the interval. To check now, use the first
command. A failed check can run again at the next interval.

The job uses a copy of the installer in `~/.local/share/tixology/updates`.
It saves the absolute PATH entries, install directory and Codex home.
To change these values or replace the installer copy, enable the job again.
The job uses the standard release attestation checks. It skips older
versions. It retries plugin staging if the CLI is current and the enrolled
home has no matching pending release.

### Use a local Git checkout

Use only a checkout that you trust. Each new commit can run build scripts
and plugin code with your user permissions. Local builds do not have a
GitHub attestation. Install Git and Cargo. Use a Tix checkout that includes
the local plugin staging helper for an enrolled Codex home.

To check once, run this command.

```sh
bash setup.sh --update-if-newer --local-repo /absolute/path/to/tixology
```

To check every 15 minutes, run this command.

```sh
bash setup.sh --enable-auto-updates 15 --local-repo /absolute/path/to/tixology
```

The job saves the absolute checkout path. It follows the checked-out
`HEAD`, including branch changes and resets. It ignores uncommitted edits.
It does not fetch commits or use GitHub as a fallback. Cargo can download
locked dependencies. A changed commit starts a release build in a temporary
directory. The CLI reports `0.0.0+local.COMMIT`. An unchanged commit skips
the build if the enrolled plugin is also current.

The plugin uses a separate `local.json` selection. Its tag identifies the
Git commit. Its storage key is the first 40 hexadecimal digits of the
SHA-256 digest of `local-COMMIT`. This keeps the stable release anchor
available for the same commit. A rejected local candidate cannot replace
the stable selection. Correct the source in a new commit to retry.

To return to GitHub, run `bash setup.sh --enable-auto-updates 15` without
the repository option. The next successful stable plugin installation
clears the local selection. To switch immediately, also run
`bash setup.sh --update-if-newer`. Disabling the timer keeps installed files.

### Protect active hook paths

Codex can refresh a Git marketplace when another session starts. This
can remove files that an active session still needs. A live hook cannot
select an update if Codex removes its entry point first.

The installer uses the existing local copy of the Git marketplace for
its hook check and interactive review. Use Python 3.11 or later for
these installer operations. If the installer cannot verify the
marketplace path, it reports that hook readiness is unknown.

Run `tix doctor --offline` outside a plugin session to check the default
configuration. The warning `codex_hook_marketplace_unprotected` means the
enabled plugin uses the standard Git source without a ref. The check skips
explicit plugin selections and custom sources. Absence of this warning
does not verify that a session can survive a refresh.

To protect plain Codex launches, you can select a local copy of the
verified hook marketplace. This setting applies to one Codex home.
Use Python 3.11 or later and install `lsof`. Use a standard Git marketplace
at `https://github.com/Epiphytic/tixology.git` with no ref. Enable
`agent-turn@tixology`. Install agent-turn 0.30.0 or later. Use the same
version as the verified stable release. Review its native hooks in Codex.

1. Close all Codex sessions that use this home. Keep them closed until
   the command finishes. The idle check cannot prevent a new launch.
2. In the verified release checkout, run `bash setup.sh` to stage the
   stable bundle. Keep your usual signing settings.
3. Run the enrollment command from that checkout.

```sh
bash setup.sh --protect-codex-hooks
```

This explicit enrollment checks the installed files against the staged
release. A private umask can remove group and other permissions from
cached files. Their owner permissions and content must still match.
The staged release must retain the exact signed modes. It
uses the Codex configuration service to change only the marketplace
source and source type. It keeps the original hook registration, cache
and trust settings. The local copy stays under
`$CODEX_HOME/tixology-releases/hook-marketplace-COMMIT`. Keep this copy
while the configuration refers to it. Collection of old release bundles
does not remove it.

Use standard setup or the automatic update schedule for new releases.
The native Git upgrade command does not apply to a local marketplace.
Compatible hooks use the latest verified installation. For changed hook
registrations and new skills, use a reviewed release with `tix codex`.
Native review is still required. An explicit plugin replacement or manual
cache removal can still interrupt active sessions.

If a running session already reports a missing `turn-update.py`, interrupt
it and close affected sessions. Check `tix status ID` and `tix comments ID`
from the enrolled worktree before retrying work. The Stop hook may never
have recorded the outcome. Verify the installed version and complete the
steps above before opening a fresh session. Use managed resume only with
a matching retained session receipt. A new symlink or a second cache copy
cannot restore native trust in a missing entry point.

To restore the original Git marketplace, close all sessions again. Run
the following command from a verified release checkout. The next plain
Codex launch can refresh the plugin. The local copy stays available.

```sh
python3 -B integrations/agent-turn/scripts/codex_hook_marketplace.py disable
```

If the verified copy is missing, damaged or rejected, the command stops.
Close Codex. Check that the local marketplace source is the Tix copy
that you selected. In `$CODEX_HOME/config.toml`, restore these two values
in the existing `[marketplaces.tixology]` table. Keep all other settings.

```toml
source_type = "git"
source = "https://github.com/Epiphytic/tixology.git"
```

### Live Codex hooks

For a standard Git marketplace, install agent-turn 0.29.0 or later once.
Earlier hooks cannot select a new implementation. Each compatible hook
uses the latest verified local release by default. The hook checks the
inventory and Codex version. If the hook registration file changes, the
installed hook continues to run. Review the new registrations in Codex.
A live update does not change the skill list, startup instructions or
the code of a running worker. Use a new launch for those changes.

Set `TIXOLOGY_CODEX_PIN=1` before launch to keep the selected hook code
and use the recorded release on exact resume. This setting does not pin
the CLI. A marketplace ref or an unrelated custom marketplace source also stops
automatic plugin selection. The managed startup receipt always identifies
the native package. A live hook holds a file lock until it exits.

### Pin a fresh managed launch

Leave `TIXOLOGY_CODEX_RELEASE_PIN` unset for normal launches. The selector
uses the latest verified staged installation, subject to native trust and
the configured marketplace. For one fresh launch on an installed release,
use its full commit and manifest SHA-256 from the verified registry receipt.
The following example selects a retained commit. Set `commit` to its full
40-character identifier first.

```sh
home=${CODEX_HOME:-"$HOME/.codex"}
anchor="$home/tixology-releases/release-$commit.json"
digest=$(jq -er .manifest_sha256 "$anchor") || exit 1
TIXOLOGY_CODEX_RELEASE_PIN="$commit:$digest" tix codex
```

The selector verifies the installed files, compatibility, digest anchor,
and native hook trust. A missing, rejected, changed or untrusted release
stops the launch. The selection protects compatible hook implementations
from switching during this launch. It does not pin the CLI, change the
default, or keep an unused package installed after retirement. Use
`TIXOLOGY_CODEX_PIN=1` for an exact resume. A fresh release pin cannot
override a resume, retained worker context or marketplace pin.

## Launch boundaries

| Boundary | Evidence and handling |
| --- | --- |
| Fresh interactive Codex | A new local TUI process accepts the alias before the first prompt. The command witness records one successful PostToolUse and Stop from the alias. |
| Fresh local `codex exec` | A new process accepts the same alias. The model turn and both hook commands complete. |
| Fresh local app server | A new app server lists the alias hook manifest and trusted hooks before it starts the thread. Both receipt source paths match that manifest. |
| Desktop app or shared daemon | This test covers the native app-server executable on its stdio transport. It does not establish whether the Desktop app or an already running daemon applies a caller's options before thread discovery. Defer adoption when the process and its effective options cannot be verified. |
| Managed worker | The worker's option translator passes the alias to a real app-server preflight. The preflight lists the alias hook source and trusted state. The test does not run the signer or launch a claimed ticket. |
| Pinned exact resume | Use the recorded session ID and the original release selection. A cold resume completes both original hooks when the staged release is available only through its alias. Discovery of a newer canonical package fails this control. |
| Compaction | Compaction continues the existing session. Retain its release and verify its reset hooks against that release. This fixture does not drive a model compaction. |
| Retained handoff | A new process can still own an existing assignment or pending delivery. Retain the release until signed predecessor state and pending delivery are reconciled. An empty process list does not prove this state. |
| Incompatible host or unclear ownership | Defer if the host cannot select or report the required package, the launcher cannot identify the owning home and session, or a required receipt cannot be verified. |

A fresh eligible launch creates a new local conversation. It has no resume
ID, compaction request, unresolved handoff, or foreign host owner. Its
capability check must complete before hook discovery or before a managed
worker claims an assignment. A second prompt in an existing app server
does not establish a new process or new configuration.

An operator marketplace pin is an explicit update choice. Preserve it
until the operator changes it. A temporary compatibility hold records the
original ref, the active package and why it must remain available. Release
that hold only after the dependent sessions and handoffs are settled. The
matching Git ref holds the marketplace checkout in this fixture. The
native resolver can still select a different version already in the
canonical cache.

## Observable states

| State | Evidence |
| --- | --- |
| Staged | The release identity, package bytes, and executable bits match the approved archive. The original marketplace still selects the old release. |
| Waiting for review | The intended alias lists the expected source and the new hook hashes require review. It has no successful activation receipt. |
| Active | A fresh eligible launch selects the reviewed alias. Native discovery and successful required hook receipts name that release. |
| Deferred | A launch has a pinned resume, a retained handoff, an unsupported host, or unclear ownership. The relevant receipts record why the launcher keeps the old release. |
| Rollback | Future launches return to the previous selection. The previous package is verified and its hooks complete. A live session keeps its original package until it exits. |

The explicit checkout installer defers a shared cache update while a process uses that home.
The discovery fixture
copies a verified candidate into each test location. Those copies exercise
discovery and runtime behavior without an installer or a native marketplace
upgrade replacing the cache. The alias selection and review evidence are
supplied explicitly for each eligible launch.

## Reproduce

Run from this checkout with Python 3. The frontend tests passed on Codex CLI
0.177.1 and 0.177.4. The fixture uses
archives `82d07ad89dd72470edb2e7747e799fc243e345a2` and
`3e9041e2c0cb5aacbc15941ac00ba99dced5a0af`. It uses a disposable home, a
local Git marketplace, and a loopback model that invokes only the
fixture's read-only command. The fixture checks the home and XDG paths
before launch. It uses a disposable file credential store without user
credentials. Interactive startup may set other fixture preferences.
The proof checks that the hook, plugin, and marketplace settings are
unchanged by the alias launch.

```sh
PYTHONPATH=qa python3 -B qa/codex_staged_discovery.py --frontends
PYTHONPATH=qa python3 -B qa/codex_staged_discovery.py --require-canonical-adoption
```

The second command is a negative control. It exits 1 when a fresh launch
cannot complete both hooks using the canonical staged version. The JSON
report gives hook receipts and source paths relative to the fixture cache.
Timing includes native process startup and synthetic tool execution.

Three independent homes gave a median canonical discovery time of 31.39 ms
and a median reviewed-alias tool turn of 2,392.80 ms. Discovery ranged from
29.74 to 32.45 ms. The alias tool turn ranged from 1,011.71 to 3,175.30 ms.
The complete frontend run also verified one PostToolUse and Stop for each
of the interactive and exec processes. Its only unrelated configuration
change was the synthetic TUI preferences.

Repeat the base fixture three times to collect comparable values.

```sh
for trial in 1 2 3; do
  PYTHONPATH=qa python3 -B qa/codex_staged_discovery.py
done
```

## Stage the published candidate with setup

The release workflow builds `tix-agent-turn.zip` from tracked files at the
release commit and publishes it with the four CLI binaries. The bundle
records the stable tag, commit, plugin version, supported Codex versions,
file digests and executable modes. The release workflow attests the archive.
Publication uses the same immutable release intent and digest checks for
the bundle and binaries.

Standard `bash setup.sh` recognizes an enabled `agent-turn@tixology` in
the selected Codex home's configuration. To opt in before enabling that
plugin, run `bash setup.sh --enroll-codex-updates` with an existing Codex
home and Python 3.11 or newer. A CLI-only install without either enrollment
leaves plugin release state absent and retains the existing hook readiness
check. If macOS supplies an older Python, put Python 3.11 or newer on
`PATH` before rerunning setup for an enrolled home. Until then, setup
holds staging when the configuration or cache suggests possible enrollment
and skips discovery to preserve that home. Setup reports a hold if the canonical
marketplace has a ref pin or a customized source, the release has no bundle,
the bundle fails attestation or inventory checks, or the installed Codex
version is outside the bundle's qualified versions. A plugin hold preserves
the verified CLI installation and any prior candidate. Setup never stages
from an unreleased branch.

Setup verifies the bundle against the attested stable CLI release commit
before running its staging helper. The helper publishes under
`$CODEX_HOME/tixology-releases/`, outside Codex's native cache. It preserves
the canonical marketplace, plugin caches, hook trust and existing sessions.
Running setup again with the same verified candidate keeps the existing
selection. A private staging lock serializes writers and a retry can recover
a complete candidate published before its pending receipt. The candidate
and receipt are local files that can be read after restart without a
network request.

### Launcher handoff

The owner-only `pending.json` uses format `1` and status `pending`. It
records `tag`, `commit`, `plugin_version`, `bundle_sha256`, the relative
`candidate` directory and the release-specific `marketplace` name. Resolve
the candidate relative to the same Codex home's private release directory.
Its manifest describes the exact plugin inventory and compatibility. Keep
the durable pending identity for retry and downgrade checks. Determine
whether it was activated from a separate verified launch receipt.

A supported launcher rechecks ownership, compatibility, operator pins,
candidate integrity and the current launch boundary before using the
marketplace alias. The staging receipt confers no hook trust or activation.
Use the normal review and eligible-launch rules above. The native package stays in place during a live hook update. This staging step does not
qualify an existing daemon, Desktop process or arbitrary Codex invocation
for activation.


### Retain and retire managed releases

The shell path `$CODEX_HOME/tixology-releases/current` follows the last
verified activation or rollback. With the default home, inspect it with
`readlink ~/.codex/tixology-releases/current`. Staging alone leaves it
unchanged. An interrupted update can leave this link stale. To rebuild
it from the active registry entry, run the following from a trusted
release checkout.

```sh
python3 -I -B integrations/agent-turn/scripts/codex_release_registry.py repair-current "${CODEX_HOME:-$HOME/.codex}"
```

For an interactive shell shortcut use `alias tcodex='tix codex'`.
The enrolled launcher verifies the selected release independently and
keeps hook paths tied to the session. Never use the moving link for
hook commands or as evidence of trust. Older sessions that started from
the canonical marketplace cache still depend on those exact files.
Avoid a native marketplace refresh until those sessions have exited.

The staging helper writes a private digest anchor at
`tixology-releases/release-COMMIT.json`. It records the verified bundle
identity and the staged manifest and marketplace digests. The launcher holds
a candidate that has no digest anchor. Stage it again with an attested
release bundle whose staging helper writes the anchor.

The launcher checks the complete staged file inventory and executable
modes. It checks the Codex version, workspace, origin, project and signer.
It makes a verified native runtime copy under
`tixology-releases/native-cache/COMMIT/`. A release-specific symlink in
`plugins/cache/` points to that copy. The launcher selects the alias only
for its Codex invocation. Staging and retention do not write native hook
trust or replace the canonical marketplace cache.

The installer and launcher serialize changes with
`tixology-releases/stage.lock`. The launcher writes a private release
reference before it starts native Codex. It attaches the host PID and
process start time. A retained handoff or recorded native session pins
its exact release after the host exits. Resume checks the saved receipt
against the same home, scope and manifest. A verified resume can replace the receipt if the previous reference still matches.

An eligible startup can promote the pending release after verification.
The registry keeps the previous good release. When the launcher explicitly
rejects an active release, the registry selects the previous good release
and prevents another launch of the rejected release. A trust prompt needs
review and does not by itself reject a release. If no previous good release
is available, hold the launch. A rejected release can stay on disk for a
live host or retained session.

Collection verifies process identity, cache ownership and file inventory
before retirement. It keeps live, pending, previous good and retained
releases. It also keeps a release if process inspection fails or an
inspection is deferred, or if a launcher dies before the registry can determine the outcome of host startup. A
successful retirement removes the verified runtime copy, its managed
alias and its staged files. It keeps the digest anchor. Unmanaged paths
stay in place. The report gives paths relative to `tixology-releases/`
and a reason for each retained path.

To collect unused managed releases in a specific Codex home, give its
canonical absolute path explicitly.

```sh
python3 -I -B integrations/agent-turn/scripts/codex_release_registry.py collect /PATH/TO/CODEX_HOME
```

Reproduce staging, retention and native Codex discovery with disposable
homes. The native fixture checks exact release discovery across a real
startup refresh of the canonical marketplace on Codex CLI 0.177.4, 0.178.0 and 0.179.0.
It does not write native trust.

```sh
PYTHONPATH=qa python3 -B -m unittest test_codex_release_stage test_codex_release_installer test_codex_release_registry
PYTHONPATH=qa python3 -B qa/codex_release_registry_native.py
```

With one process holding 128 reservations in a disposable home, the median
reservation took 4.58 ms and the 95th percentile took 5.12 ms. Collection
with those references still present took 3.53 ms and retired nothing.
The native refresh fixture found six hooks at each release alias. Its first
reservation took 15.64 ms.

## Select a release from the enrolled launcher

Use `tix codex` for a fresh local interactive session or `tix codex exec`
for a fresh local noninteractive session. The installed agent-turn launcher
also checks the candidate before a fresh managed claim. The selector verifies
the scoped signer, Codex version, home, workspace and immutable release.
It uses native `hooks/list` to check the candidate's exact hook source and
native trust before starting a conversation. A candidate staged before
release digest anchors were included waits for a compatible stable bundle
that includes the anchor. The probe opens no thread and
submits no prompt. Interactive adoption uses a new direct Codex process.

A native trust hold keeps the existing selection. To review the candidate,
start a new native Codex process with `--no-daemon` and the printed
release-specific marketplace alias. Use a local marketplace source that
points to the alias runtime directory under the release state. For this
process, set the canonical `tixology` marketplace source type to local
and its source to `$CODEX_HOME/.tmp/marketplaces/tixology`. Disable
`agent-turn@tixology` for this process. Use process options for these
settings to prevent native refresh of the canonical cache. Open
`/hooks` and review the candidate's hooks. After review, close that
process and start through the enrolled launcher.

For supported invocations, the launcher presents the existing canonical Git
checkout as a local marketplace within the process. This also applies to
an installed canonical plugin before you stage the first release.
Supervised pool workers can use the documented builder permissions, network
proxy and shell environment settings with the release selector. Arbitrary
configuration overrides remain outside fresh release selection. This prevents native
discovery from refreshing that Git source and replacing its existing cache
while older sessions use it. The configured marketplace source stays
unchanged. An operator pin or customized source pauses fresh selection.
A scope change during the check holds startup. Other Codex entry points,
including a shared daemon and explicit configuration overrides, keep their
own startup behavior.

Use the exact native session ID with `tix codex resume SESSION_ID` to reopen
a conversation. The SessionStart hook records the chosen release for that
session. A recorded resume checks the signer and workspace again.
It tries the latest eligible release first. If review or verification
fails, it checks the recorded release. A retained handoff keeps the
recorded selection. A legacy conversation without a release receipt keeps
the existing selection. The launcher holds a recorded resume if its release
or trust cannot be verified. Native child agents and compaction continue
within their existing process. A retained managed handoff keeps its existing
selection until its native session or signed recovery is resolved.

Reproduce the selector and native receipt checks in a disposable home.

```sh
python3 -B -m unittest discover -s qa -p test_codex_release_launch.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=qa python3 -B qa/codex_release_launch_native.py
```

The native fixture uses the installed Codex CLI with a loopback model.
It moves the canonical Git source forward while an agent-turn 0.29.0
session runs. It checks the original hook receipts and cache bytes
after the installer check and a second launch. It checks fresh hook
completion and pinned exact resume after a successor becomes pending.
The fixture also runs a native marketplace upgrade during an alias
turn. It checks that the alias hooks complete and the alias files stay
the same. The fixture uses only its local trust.

## Installer and release qualification

### Verify adoption after stable publication

Run the release adoption command on the enrolled machine. Use an enrolled
checkout at the published release commit. Use Python 3.11 or later.
Set `release_run` to the Release CLI workflow run ID for that commit.
On macOS, if you installed with a Developer ID, export the same certificate
fingerprint before adoption. For example, after setting `fingerprint` to the
40 hexadecimal digits used for installation, run
`export TIX_LOCAL_DEVELOPER_ID_SHA1="$fingerprint"`. Retry the command below
if adoption stopped for a missing fingerprint. Even a matching CLI version
may require setup again when the plugin was held. Adoption preserves the
installed CLI if it cannot confirm an ad hoc signature and no identity was
selected. A verified matching staged release needs no reinstall.

Start the command from a terminal outside a managed Codex session.

```sh
gh run watch "$release_run" --repo Epiphytic/tixology --exit-status &&
  tix session run --no-prompt -- python3 -I -B .github/scripts/post_release_codex_adoption.py "$release_run"
```

On Linux, omit `--no-prompt`. Use an existing verified signing session.
The adoption command checks that the publication job succeeded and that its
commit matches the latest stable tag. It uses standard setup to verify the
release attestations, install the CLI aliases, and stage the agent-turn bundle.
It opens one fresh managed Codex session with the current Codex configuration
and model provider.
The probe checks skill discovery, including `agent-turn:record-findings`. It
uses a read-only command tool turn and checks native hook completion from
the selected bundle. The command closes the temporary session and saves a private receipt at
`$CODEX_HOME/tixology-releases/adoption-COMMIT.json`.

If the selector reports a native trust hold, run the command again with
`--review` in an interactive terminal.

```sh
tix session run --no-prompt -- python3 -I -B .github/scripts/post_release_codex_adoption.py "$release_run" --review
```

The command can reuse a verified installation and staged bundle. It prints
the active commit, staged tag, plugin version, alias, hook count and source.
If review is pending it opens Codex with the staged alias and protects the
canonical cache from Git refresh. Inspect the source and commands in
`/hooks`. Approve only the expected plugin. Exit Codex to resume verification.
The helper reads back native trust. A declined review leaves adoption on hold.
See the [native review procedure](#select-a-release-from-the-enrolled-launcher)
for manual inspection.

The command checks for an existing pin before launch. It reports an operator pin or version
mismatch as a hold. If the fresh turn fails after SessionStart, the startup
selection can be active. Run adoption again to check the new session and
save the receipt.

Run the offline adoption checks with this command.

```sh
python3 -B -m unittest discover -s .github/scripts -p test_post_release_codex_adoption.py
```

### Test setup in disposable homes

The standard installer shell check runs the deterministic bundled-plugin
fixture. It checks a CLI-only installation, opt-in, a hold when the bundle
is unavailable, an operator pin, and a hold on an unsupported Codex version.
It also checks that setup leaves cached predecessors intact while replacing
the fixture CLI. The simulated v1.38.0 installer is separate from the
attested v1.38.0 binary exercised in the [cross-host upgrade
matrix](../../qa/upgrade-matrix.md).

The macOS ARM64 release checks run Codex CLI 0.177.4, 0.178.0 and 0.179.0 in separate disposable homes.
The assigned-host lanes use these exact predecessor snapshots.

| Plugin | Source |
| --- | --- |
| 0.15.0 | `3d5eacc6ab71eb102ec13bbaef35fa31fd1db5e9` |
| 0.25.0 from Tix CLI v1.38.0 | `14d395a2a02cf292c60337071bf94c9d01997f98` |

The older 0.24.0 cutover and rollback test remains available on demand.
The mandatory release lanes isolate clean setup, 0.15.0 continuity and the
v1.38.0/0.25.0 regression. The release check passes the native opt-in to the
assignment test process and fails if any required case is skipped.

The old worker waits on a loopback provider while standard setup stages the
candidate. Read the exact native hook source on the old worker, new worker
and restored old worker. Retry only the same synthetic assignment receipt.
The fixture requires one logical delivery. The 0.15.0 outbox predates the
separate authority table.

The native selector lane checks the candidate's skill paths, including
`agent-turn:dashboard-invite` in 0.28.0, and hook trust before startup.
It checks hook completion, exact cold resume after
compaction, and rejection and collection of a successor. The ordinary
terminal has no assignment. A fixture Tix executable detects unintended Tix
calls. The probe records startup review time and retained file bytes before
and after collection. One local Codex 0.177.4 run with plugin 0.28.0
spent 65.88 ms checking the held release and 56.03 ms checking the
reviewed release. Collection reduced retained state from 2,907,910 to
1,455,340 file bytes. The terminal can save its own preferences. The
marketplace, plugin enrollment and hook trust entries remain unchanged
except for the fixture's explicit native-trust setup.

For a local test, put Codex CLI 0.177.4, 0.178.0 or 0.179.0 on PATH.
Each Mac release job installs one version in a temporary npm prefix. The scripts use disposable Codex
state and a loopback model. They do not use a user API key.

```sh
bash qa/installer.sh
TIX_QA_NATIVE_ASSIGNMENT_UPGRADE=1 PYTHONDONTWRITEBYTECODE=1 \
  python3 -B qa/test_assignment_upgrade.py --require-no-skips \
  NativeAssignmentUpgrade.test_clean_current_native_install \
  NativeAssignmentUpgrade.test_install_during_live_assignment_on_0_15 \
  NativeAssignmentUpgrade.test_install_during_live_assignment_on_v1_38
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=qa python3 -B qa/codex_release_launch_native.py
```

Run signed assignment checks against the matching prebuilt hosts with
`qa/bound_claim_next.py`. Use the `native` and `workerd` modes and pass
`--cli` with `--native` or `--worker-config` respectively. The fixture
uses synthetic signers for exact claim binding, intake and stale fencing.
The signed check passed on native SQLite and local workerd.

If standard setup reports a hold, read its reason. An offline launch can
keep an already verified release. If the candidate is pending native review,
check its alias in `/hooks` before a new eligible launch. Use the recorded
native session ID for recovery. Use the [managed release
registry](#retain-and-retire-managed-releases) to inspect or collect retained
releases after their references are settled.
