# Google Compute Engine capacity

## Check access

Install the Google Cloud CLI and curl on the controller. Sign in with
`gcloud auth login`. Run these commands from the repository root.

```sh
cargo install --locked --path crates/agent-cloud --bin tix-gcp
tix-gcp probe --project "$PROJECT"
tix-gcp probe --project "$PROJECT" --zone "$ZONE"
```

Use the project ID. The probe does not change the active gcloud project.
Omit the zone to check the project inventory. Use a zone to limit the
instance list to that zone. The command reports counts. It does not print
the names or metadata of individual VMs. The `managed_instances` count
includes VMs with the label `tix-managed=true`. This label alone cannot
prove ownership. The probe fails on incomplete inventory. It stops after
100 pages or 30 seconds. A successful probe verifies read
access only. It does not test permission to create a VM.

## Configure the controller

Use a dedicated development project for qualification. Restrict access to
the approved image and subnet. Prevent image replacement and changes to
ownership labels, metadata and VM scheduling. A VM without a public IP can
still reach other systems through its subnet. Check the firewall, routes
and NAT configuration before you allow a worker to start.

Use a dedicated provisioning service account. Keep its credentials on the
controller. Do not copy the operator's gcloud configuration into a guest.
Before live use, set a spending limit and a limit on concurrent instances.
Arrange independent monitoring and cleanup. Record the initial VM and disk
inventory. The [simulator budget](../../crates/agent-cloud/README.md) cannot
limit charges in a Google Cloud project.

### Select the adapter

Use `tixology_agent_cloud::gcp::Compute` with the signed capacity ledger.
Set these fields in the reviewed `Definition`.

| Field | Value |
| --- | --- |
| `provider` | `gcp` |
| `account` | Google Cloud project ID |
| `region` | Region that contains the zone and subnet |
| `image` | Numeric ID of the approved image |
| `capabilities` | Include `gcp-image-NAME`, `gcp-zone-ZONE` and `gcp-subnetwork-SUBNET`. Replace each uppercase value with its exact resource name. |
| `machines` | Map each approved unit count to a machine type. |
| `resize` | `false` |

For a public Debian image, add `gcp-debian-cloud` to the capabilities.
Otherwise, the adapter looks for the image in the target project.

Set the cost, concurrency and time limits in the same definition. Use
UTC milliseconds for both timestamps. Leave more than 30 seconds for the
[termination time](https://docs.cloud.google.com/compute/docs/instances/limit-vm-runtime)
when Google receives the request. The adapter limits the remaining lifetime
to 24 hours.

Use `GcloudTransport::read_only` for inventory. Only a controller with
approval for live provisioning can use `GcloudTransport::reviewed_insert`.
Supply the project, zone and service account email. The transport uses
gcloud impersonation for reads and inserts in this mode. Keep the search
path for `gcloud` and `curl` under operator control.

Pass the transport, definition, zone and subnet to `Compute::new`.
Pass the resulting adapter and the same definition to `Cloud::new`.
Use `Cloud::reserve` before a signed create operation. Require signed
enrollment of the expected host key before you assign work. The operator
must supply the approved worker image and a separate enrollment channel.
The probe cannot start a worker or issue an enrollment grant.

## Reconcile a request

Save the signed operation key before dispatch. Check the original insert
operation after a timeout. Do not issue a second create request to find a
missing result. Keep the reservation charged if the operation record is
missing or ambiguous. A missing inventory item does not prove deletion.

[Compute Engine deletion](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/delete)
addresses a VM by name. The name can identify a different VM after
replacement. The adapter uses [automatic deletion at a fixed time](https://docs.cloud.google.com/compute/docs/instances/limit-vm-runtime)
and does not send an early delete request by name. If the exact deletion
cannot be verified, isolate the allocation for operator review. Check the
boot disk and final charges independently before closing the incident.

## Test a disposable VM

Use this example only with permission to incur charges. The
`GcloudTransport::disposable_test` path uses the approved user account
for one insert. It requests one private `e2-micro` with a 10 GB boot disk,
no service account and a five-minute deletion deadline. The local test
ledger reserves USD 1. This value does not cap Google Cloud charges.
The example uses public test keys in an isolated ledger. Never trust
these keys for enrollment or production work.

Select a specific public Debian image. Verify its numeric ID and disk
size before you run the example. Set the variables below from your
approved test plan. Record the VM and disk IDs before the test.

```sh
export GCP_TEST_PROJECT="$PROJECT" GCP_TEST_ZONE="$ZONE"
export GCP_TEST_SUBNET="$SUBNET" GCP_TEST_ACCOUNT="$APPROVED_USER_EMAIL"
export GCP_TEST_IMAGE_NAME="$DEBIAN_IMAGE_NAME" GCP_TEST_IMAGE_ID="$APPROVED_IMAGE_ID"
gcloud compute images describe "$GCP_TEST_IMAGE_NAME" --project=debian-cloud \
  --format='value(name,id,diskSizeGb,status)'
```

Use an empty directory that you own with mode 0700. Run the command once.

```sh
export GCP_TEST_DIR="$(mktemp -d)"
GCP_TEST_CONFIRM=one-vm-5m-no-model cargo run --locked --release \
  --manifest-path crates/agent-cloud/Cargo.toml --example gcp_smoke
```

Save the instance name and expiry printed before dispatch. The example
can stop waiting after three minutes. Even on failure, check the insert
operation and monitor the VM and disk through expiry. Compare their IDs
with your initial inventory. Verify deletion for the exact VM ID. Remove
the temporary ledger after you record the evidence and resolve any
discrepancy. A successful exit confirms creation only.

## Keep the worker tools current

Use separate images for the VM and the workspace. Stock Debian suffices
for the test above. A worker host also needs a container runtime, a
trusted launcher and a way to enroll. The adapter does not install them.

The [worker Dev Container](../../.devcontainer/tix-worker/devcontainer.json)
extends the pinned CI image for the host architecture. It selects the Ubuntu user and private
Cargo and npm caches. Check the recipe from the repository root.

```sh
python3 .devcontainer/tix-worker/test_config.py
devcontainer build --workspace-folder . --config .devcontainer/tix-worker/devcontainer.json
```

Build from reviewed revisions in CI. Rebuild when the toolchain changes.
Test each build and publish it to a regional Artifact Registry repository.
Pin the approved digest in the assignment. Configure private registry
access separately. Enforce the non-root user and cache paths at launch
when the runtime does not read Dev Container metadata.

Reuse the host and image layers within a project. Start a fresh container
and workspace for each ticket by default. Reserve the same workspace for
related tasks only within the same trust boundary. Use a fresh VM for
stronger isolation. Keep host sockets and cloud credentials outside the
workspace. Do not execute lifecycle hooks from an unreviewed checkout.
See [warm capacity](warm-capacity.md).

## Run a claimed Tix build

Use a trusted, enrolled checkout with a current claim and an active
rootless Podman connection. Keep the checkout, Git configuration, Podman
connection and launcher under operator control. Refresh the official
remote before dispatch. The target builds the fetched main revision.
Run it once per assignment in the worker account.

```sh
git fetch origin main
TIX_WORKER_TICKET="$TICKET" TIX_WORKER_CLOUD=gcp make devcontainer-worker
```

The target reads the claim and work revision. It checks readiness, builds
the image from the bundled Dockerfile and launches the native Tix secret
session. It does not claim or complete a ticket. Keep the lease valid for
the run. The worker checks readiness at stage boundaries. The controller
must stop the job if it loses the lease between checks.

The default cloud is local. The gcp profile adds gcloud and does not
provision a VM. The launcher detects Codex, Claude, OpenCode, Antigravity
and Gemini on PATH. Set `TIX_WORKER_AGENTS=codex,agy` to select a subset.
The standalone Dockerfile defaults to all five. Use BuildKit or supply
TARGETARCH as arm64 or amd64. Keep the two CI digests, verified Tix
release hashes and CLI versions current when updating the profile.
The npm checks cover the downloaded top-level packages. Transitive npm
dependencies still resolve at build time. Reuse a verified image ID with
the launcher's `--image` option to keep the same dependencies.

Build mode runs a locked Cargo build of the tix binary with two jobs.
A public build needs no secret. For a connector test, use a ticket with
only the explicit `worker-build-canary` reference. Supply a random 32-byte
value encoded as lowercase hex through a supervised scalar recipe.
The consumer checks the format in a separate network-disabled container.
It does not persist the value. Use the
[supervisor procedure](../supervisor-setup.md) to verify availability
before dispatch. Retire the disposable designation after the test.

Set `TIX_WORKER_MODE=codex` only for an approved model request with the
single effective reference `codex-api`. The local connector supplies the
scalar API key on stdin. Codex stores its login in private shared memory
and runs a read-only build review. This step sends model context outside
the host. The launcher removes that container before starting the build.
Other references fail closed until a trusted consumer exists for them.

Each container runs as ubuntu with three CPUs and 4 GiB of memory. The
build receives a Git archive and uses network access for public packages.
The launcher removes each container by ID on normal exit or failure.
If the host crashes, inspect stopped containers after the 30-minute
process limit. Reconcile their IDs before removal. The launcher does
not expose a host socket, host checkout, signing key or cloud login.
