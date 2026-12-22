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
