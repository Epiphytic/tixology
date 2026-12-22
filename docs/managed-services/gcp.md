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
| `image` | Numeric ID of the approved image in the project |
| `capabilities` | Include `gcp-image-NAME`, `gcp-zone-ZONE` and `gcp-subnetwork-SUBNET`. Replace each uppercase value with its exact resource name. |
| `machines` | Map each approved unit count to a machine type. |
| `resize` | `false` |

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
