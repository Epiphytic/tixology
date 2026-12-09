# Detached implementation review

Install the [reviewer registration upgrade](reviewer-registration.md) first. This upgrade uses a generation-specific project route and a signed detached submission. The routing listener saves the verified release receipt and protocol record for that generation. The implementation reviewer reads the current submission with the registered reviewer identity.

The checkpoint parent contains one private archive directory for each slot. Set `checkpoint_parent` to that parent directory. The reviewer checks the bundle path, digest, and commit against the signed release. It restores the commit in a temporary repository. The reviewer acquires a review lease before it starts the implementation review. It sends the decision with that lease. After a lost write response, it reads the receipt for that operation. If the reviewer process exits during review, the server makes the submission available again at lease expiry.

## Prepare the verification environment

Use a dedicated Linux VM with a rootless Podman connection for the reviewer. Set `CONTAINER_CONNECTION` for the listener to that connection. Keep the signing process on the host. Share only a private, empty directory with the VM. Use the same absolute path for this directory on the host and in the VM. Give the VM account read access to the restored worktree. Set `sandbox_workspace` to this directory. Keep the host home directory, authentication files, and signer sockets outside the VM. Remove all default container mounts and devices that connect to host services.

Prepare a trusted Linux verification image from the repository base. Include Cargo at `/usr/local/bin/cargo` and its toolchain. Include the locked dependency sources and a Cargo source configuration at `/opt/review-cargo.toml`. Use `cargo vendor --locked --manifest-path qa/Cargo.toml` on the trusted base to make the source configuration and dependency directory. Copy the dependency directory into the image at the path specified in the configuration. Make the directory readable by UID 65532. Set `verification_image` to the local image reference with its SHA-256 digest. The runner uses the image offline.

The detached reviewer runs the repository ontology test with a read-only artifact and private temporary storage. The test has no network access or reviewer credentials. Claude reads the Git diff with tools disabled. A diff above 500,000 characters needs manual review. The listener leaves the submission for retry after lease expiry if the test runner is unavailable.

## Install and verify

1. Stop the implementation reviewer with its scoped role supervisor.
2. Stop the project routing listener with its scoped role supervisor.
3. Set `backup` to a new private backup path.
4. Run the installer.

   ```sh
   python3 deploy/native-pool/install-detached-reviewer.py "$pool" "$backup" \
     --checkpoint-parent "$checkpoint_parent" \
     --sandbox-workspace "$sandbox_workspace" \
     --verification-image "$verification_image"
   ```

5. Start both listeners with their existing scoped role launchers.
6. Check the reviewer registration.
7. Use a coordinator-authorized submitted artifact to check the signed review receipt after the builder binding retires.

Use the same inputs and a new backup path to repeat the installation. The installer supports the reviewed three-slot and five-slot routing sources. It keeps the five-slot roster and identity selection.

To test installation and restore, use source-only copies of both operator baselines. Set `NATIVE_POOL_REVIEW_LEGACY_SOURCES` and `NATIVE_POOL_REVIEW_FIVE_SLOT_SOURCES` to the directories that contain those copies of `implementation.py` and `project-routing-listener.py`.

```sh
python3 -m unittest qa.test_native_pool_detached_installer
```

Run the signed qualification against each disposable host before you enable the listener. Set `NATIVE_POOL_DETACHED_TEST_URL` to the host's loopback origin. Set `NATIVE_POOL_DETACHED_TEST_SIGNER` to the fixture signer program. Set `NATIVE_POOL_REVIEW_QUALIFICATION=oci`. Set `NATIVE_POOL_REVIEW_IMPLEMENTATION` to the installed `review/implementation.py`. Set `NATIVE_POOL_REVIEW_VERIFY_IMAGE` to the verification image. Set `NATIVE_POOL_REVIEW_VERIFY_WORKSPACE` to the private workspace.

```sh
python3 -m unittest qa.test_native_pool_detached_listener.DetachedListenerTest.test_signed_release_to_review_with_no_binding
```

The test uses disposable signing keys. It checks the signed decision receipt and reads the passing environment test from the Cargo output. Use `installed-fixture` with the installed implementation and without an image to test only the signed listener path with a test runner stub.

## Restore the prior source files

Stop both listeners before the restore. Set `rollback_backup` to a new private backup path.

```sh
python3 deploy/native-pool/install-detached-reviewer.py "$pool" "$rollback_backup" \
  --restore "$backup"
```

The restore keeps the generation records and signed decisions. If the backup predates test isolation, keep the implementation reviewer stopped.
