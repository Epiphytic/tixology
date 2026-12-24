# Offline CLI qualification

Use Python 3.11+, Cargo, curl, Git and native Linux Podman (or a Podman VM).
Start at the root of a clean, reviewed checkout. Set RECEIPT and PROFILE to
fresh paths outside the checkout. Keep the checkout read-only during the run.
Use amd64 or arm64 matching the Podman host. Preparation fetches pinned Tix
and base bytes and vendors the CLI lockfile. Use a trusted Cargo installation
and configuration with access to public crates. No repository hooks or test
commands belong in the fetch step.

~~~sh
python3 -I .devcontainer/tix-ci/prebuild.py arm64 "$RECEIPT"
~~~

Review the recipe commit, version, host tools, lock and staged input hashes,
Tix checksum, platform, base and final OCI manifest digest and local image ID.
Prepare twice with different receipt paths and compare before approval.
This local evidence does not attest the publisher of the base. It cannot
authorize unattended use. Obtain APPROVED from separate operator review of
the exact receipt SHA-256. Do not automatically trust candidate receipts.

~~~sh
python3 -I .devcontainer/tix-ci/prebuild.py arm64 "$RECEIPT" --approved "$APPROVED" --profile "$PROFILE"
python3 -I .devcontainer/tix-ci/prebuild.py arm64 "$RECEIPT" --approved "$APPROVED"
~~~

The optional devcontainer.json targets a local Podman image ID and an empty
volume. Use the second command for qualification. It passes a Git archive on
stdin, compiles the tix binary with frozen dependencies in a disposable
volume and removes the container. No interactive agents, credential mounts,
host workspace or daemon socket are required. The command tests compilation,
not runtime behavior or bit-for-bit reproducibility of linked binaries.
Retain the approved image only as long as needed. Remove it by exact image ID
after checking that no other job uses it.

## Locked checks

Load runner.py from the trusted listener installation. Supply run() with a
read-only source snapshot, approved profile directory, independently verified
assignment and image ID, a bounded archive writer, a cancellation callback
and a durable journal callback. Record the random container name before
creation and its ID before start. On interruption, wait for the runtime to
finish any pending create and call recover() with the last recorded tuple.
Retain records on runtime errors. Never retry a live assignment.

Only declared files and fixtures enter the 2 GiB tmpfs workspace. Version 1
supports tools qualified for the pinned image and cooperative reproducible
builds using SOURCE_DATE_EPOCH and fixed seeds. It cannot virtualize arbitrary
clock reads or entropy. Reject checks requiring those guarantees. The output
artifacts are the stdout and stderr byte streams. No filesystem outputs are
published. Compare independent listener results with agree() before granting
success. A mismatch, missing evidence or host exception withholds success.

Run the offline fixtures from the repository root. To include live container
tests set TIX_CI_TEST_RECEIPT to the absolute path of a trusted local receipt.

~~~sh
python3 -B -m unittest discover -s .devcontainer/tix-ci
~~~

The binding includes the approved bundle digest (approval), lock plan digest
(execution_sha256), policy_sha256, tools, platform, image digest, check ID
(check), run ID (run), remaining lease seconds (remaining) and the frozen
request_check object with check_id, kind, version and argv. The listener
derives these from the accepted assignment, request and trusted qualification.

## Run a listener slot

Use a trusted installed copy of this directory and the CI setup skill. Run
one driver per private slot from outside any checkout or Tix signing session.
Use an operator-owned directory with mode 0700. Supply an absolute canonical
path to a mode 0600 JSON file there. Run the native daemon and enroll a
dedicated command listener before polling. Grant its profile read access to
the assigned ticket for live cancellation checks. Keep the two signing
profiles distinct and never mount any of these files in a guest.

The configuration takes the following fields.

* Set project, listener, actor (listener npub), audience and generation from
  the signed enrollment. Set origin to the HTTPS deployment origin.
* Set profile and issuer_profile to the names of the listener and issuer
  signing profiles. Set enrollment to the absolute path described in
  [local signing](../../docs/checks/local-signing.md).
* Set tix and agentd to absolute trusted executable paths, root to the
  daemon root, and state to a dedicated mode 0700 directory.
* In source, pin repository, head, tree and plan_sha256 from the trusted
  request. Set path to the corresponding read-only checkout and bundle
  to the reviewed CI profile directory. Set approval to its independent
  approval digest, image_id to the qualified local image ID and tools
  to the verified tool/version map. Use absolute paths. Approve only public
  test inputs and public output. This profile supplies no runtime secrets.

~~~sh
python3 -IB .devcontainer/tix-ci/driver.py "$CONFIG" --once
~~~

Add `--shadow-timing` for [private benchmark events and slot usage](../../docs/ci-migration/benchmark.md#shadow-listener-sampling).

Omit --once for five-second polling. A slot handles one check at a time.
Keep the journal if the issuer, archive or daemon becomes unavailable.
After retry the listener resubmits a saved receipt byte-for-byte. It stops
a journaled guest before reporting an interrupted run. A generation change
requires operator reconciliation before the new enrollment resumes. Do not
discard an unresolved journal. The production Worker upload accepts up to
512 chunks of 16 KiB per attempt. Plan a lease long enough for the test,
archive publication and receipt verification.

For local qualification set TIX_CI_TEST_RECEIPT as above and run
`uv run --no-project qa/ticket_ci_receipts.py`. This uses a disposable
agentd, Podman, workerd and test-only signing identities.

### Run a dedicated review slot

Use a separate listener enrollment with independent reviewer approval.
Replace the source object with `review_broker`, the absolute path to a
trusted host program. Keep that program and its policy outside the checkout.
The broker receives a single action argument and the offered job as JSON on
stdin. It must exit nonzero on any missing authority, ambiguous account,
unavailable evidence or unknown action. The driver reads one JSON reply
from stdout. Never log broker output. No broker is selected by default.

* `qualify` checks the ticket, attempt, authorized accounts, executable pin,
  exact PR head and base, immutable diff, instructions and approved test
  evidence. Return `approved`, `input` and `admitted_tests` as defined in
  [the supervisor](../../crates/agentd/src/ci_review/supervise.rs). The
  driver supplies the frozen request. Verify the independent signatures
  and admission of the listed test receipts before returning their digests.
  The supervisor checks consistency with this trusted list.
* `credential` returns only `account` and `oauth_token` from the same
  native custody record for this approved reviewer. The driver uses a
  private pipe. Tokens must never be included in plans or checkout files.
* `current` independently checks issuer authority and fetches the PR
  `head` and `base`. Return both and a `state` of `current`, `stale` or
  `cancelled`. The slot also checks ticket dispatch. The supervisor stops
  on loss of the short-lived local authorization record.

The archive contains ordered public test references, launch and model
events, the validated decision, typed failure diagnostics and terminal
status. Raw stderr, private reasoning and credentials are excluded. The
native process runs outside the command guest. The receipt identifies it
as `native-review` and binds the enrolled execution profile. Review
approval requires a complete archive. Operator policies must still check
the latest PR state at merge time. The local qualification uses a mock
reviewer and disposable keys, with no access to provider services.

### Qualify the whole path

Use the setup skill to freeze a reviewed profile. Enroll the listener and
issuer separately. Use an independently checked prebuild receipt matching
the intended revision. Preload the image, build tools, public QA packages
and locked dependencies before disconnecting external services. The
disposable harness uses local fixture identities, a simulated reviewer and
a loopback issuer. No release keys, GitHub workflow or model API is needed.

Run each invocation serially. Start with the approved image present but no
guest or compiler cache. Repeat with the same image to exercise warm image
reuse. Every execution still gets a fresh container and workspace.

~~~sh
export PYTHONDONTWRITEBYTECODE=1
export TIX_CI_TEST_RECEIPT="$RECEIPT"
uv run --no-project qa/ticket_ci_receipts.py --sqlite
uv run --no-project qa/ticket_ci_receipts.py
TIX_CI_APPROVED="$APPROVED" uv run --no-project qa/ticket_ci_receipts.py --sqlite
TIX_CI_APPROVED="$APPROVED" uv run --no-project qa/ticket_ci_receipts.py
~~~

The first pair checks failure, custom error tails, deadline, cancellation,
recovery, a passing check, mock review and completion. The second pair
builds the CLI from the exact Git commit in the receipt using its vendored
lock and frozen Cargo. Each host checks signed archive admission, retry,
grant denial, paging, restart and unavailability. The SQLite harness
also corrupts disposable ciphertext and checks that retrieval fails.
Run `python3 -B qa/ticket_ci_hosts.py` for concurrent duplicate requests,
lease transitions and stale revisions. Check `podman ps -a --filter
label=tix.ci.run` after the suite. Reconcile leftover runs by exact ID.

Native storage is for local testing. The native process creates private
version-one keys in the supplied directory. Keep the directory and the
keys together and separate from the ticket database. This arrangement
does not protect against an attacker who obtains the whole directory.
For rollback, drain the listener, preserve unresolved journals, stop the
server and unset `TIXOLOGY_LOCAL_CI_ARCHIVE_DIR`. Existing admitted metadata
remains readable. New receipts and archived log reads fail closed. Restore
the original directory and keys before re-enabling the listener.

Local measurements used ARM64, Cargo 1.100.1, a 6 GiB Podman VM and a
4 GiB guest limit. The earlier 2 GiB VM stopped responding under concurrent
load. Two preparations produced identical receipts. Building 854 inputs from
`e871fe7da252` took 111.348 seconds end to end on SQLite and 178.161 seconds
with the reused image on workerd.
These timings include separate clean compiles.
The SQLite archive fixture occupied 345430 bytes. The largest workerd
admission checked 65 chunks totaling 326611 bytes in 54.6 ms.
