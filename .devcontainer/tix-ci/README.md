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
