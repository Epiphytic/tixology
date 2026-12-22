use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};
use tixology_agent_cloud::{
    Cloud, Definition,
    gcp::{Compute, ComputeTransport, http::GcloudTransport},
};
use tixology_agent_provider::{
    Action, Allocation, Authorization, Demand, Error, Fence, Grant, Intent, Ledger, Permission,
    Phase, Policy,
};
use tixology_identity::{
    managed_authority::{sign_grant, sign_request},
    public_key,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const CONFIRMATION: &str = "one-vm-5m-no-model";
const SHORTAGE: &str = "gcp-smoke";
const PROVIDER: &str = "gcp";
const MAX_COST_MICRO_USD: u64 = 1_000_000;

fn check_guard(confirmation: &str, directory: &Path) -> Result<()> {
    if confirmation != CONFIRMATION {
        return Err("GCP_TEST_CONFIRM must match one-vm-5m-no-model".into());
    }
    let metadata = fs::symlink_metadata(directory)?;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o700
        || fs::read_dir(directory)?.next().is_some()
    {
        return Err("GCP_TEST_DIR must be an empty mode-0700 directory owned by this user".into());
    }
    Ok(())
}

fn required(key: &str) -> Result<String> {
    env::var(key)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{key} is required").into())
}

fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn utc(milliseconds: u64) -> Result<String> {
    let seconds = (milliseconds / 1000).try_into()?;
    let mut calendar = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: Both pointers are valid and gmtime_r initializes the calendar on success.
    let calendar = unsafe {
        if libc::gmtime_r(&seconds, calendar.as_mut_ptr()).is_null() {
            return Err("unable to format UTC time".into());
        }
        calendar.assume_init()
    };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        calendar.tm_year + 1900,
        calendar.tm_mon + 1,
        calendar.tm_mday,
        calendar.tm_hour,
        calendar.tm_min,
        calendar.tm_sec,
        milliseconds % 1000
    ))
}

fn fixture_secret(index: u8) -> String {
    format!("{index:064x}")
}

fn authorize(
    policy: &Policy,
    action: Action,
    nonce: &str,
    now: u64,
    expires_at: u64,
) -> Result<Authorization> {
    let intent = Intent {
        provider: PROVIDER.into(),
        shortage: SHORTAGE.into(),
        nonce: nonce.into(),
        issued_at: now,
        expires_at,
        action,
    };
    let issuer = fixture_secret(1);
    let signer = fixture_secret(2);
    let grant = sign_grant(
        &issuer,
        Grant {
            issuer: policy.operator.clone(),
            recipient: public_key(&signer)?,
            scope: intent.scope(&policy.project, policy.generation),
            permissions: [Permission::Provision].into(),
            issued_at: now,
            expires_at,
            parent: None,
        },
    )
    .map_err(|error| format!("fixture grant signing failed: {error:?}"))?;
    let signed = sign_request(&signer, intent.request(&grant)?)
        .map_err(|error| format!("fixture request signing failed: {error:?}"))?;
    Ok(Authorization {
        intent,
        grant,
        signed,
    })
}

fn instance_name(fence: &Fence) -> Result<String> {
    // Match Compute's owner-fence naming so cleanup has the exact name before insertion.
    let mut hash = Sha256::new();
    hash.update(b"tixology/gce/instance/v1\0");
    hash.update(serde_json::to_vec(fence)?);
    Ok(format!("tix-{}", &format!("{:x}", hash.finalize())[..59]))
}

fn report_present(allocation: Allocation, fence: &Fence) -> Result<()> {
    if allocation.phase != Phase::Created || allocation.fence != *fence {
        return Err("ledger did not confirm the expected instance".into());
    }
    let resource = allocation
        .resource
        .ok_or("ledger is missing instance identity")?;
    if resource.units != 1 {
        return Err("ledger did not confirm one VM".into());
    }
    println!(
        "present instance_id={} observed_at_ms={}",
        resource.id,
        now_ms()?
    );
    Ok(())
}

fn main() -> Result<()> {
    let confirmation = required("GCP_TEST_CONFIRM")?;
    let directory = PathBuf::from(required("GCP_TEST_DIR")?);
    check_guard(&confirmation, &directory)?;
    let directory = directory.canonicalize()?;

    let project = required("GCP_TEST_PROJECT")?;
    let zone = required("GCP_TEST_ZONE")?;
    let subnet = required("GCP_TEST_SUBNET")?;
    let image_name = required("GCP_TEST_IMAGE_NAME")?;
    let image_id = required("GCP_TEST_IMAGE_ID")?;
    let account = required("GCP_TEST_ACCOUNT")?;
    if image_id.parse::<u64>().is_err() {
        return Err("GCP_TEST_IMAGE_ID must be numeric".into());
    }
    let transport = GcloudTransport::disposable_test(&project, &zone, &account)
        .ok_or("invalid approved GCP project, zone, or account")?;

    run(
        &directory,
        &zone,
        &subnet,
        &image_name,
        &image_id,
        transport,
    )
}

fn run(
    directory: &Path,
    zone: &str,
    subnet: &str,
    image_name: &str,
    image_id: &str,
    transport: impl ComputeTransport,
) -> Result<()> {
    let project = transport.project().to_owned();
    let (region, _) = zone.rsplit_once('-').ok_or("invalid GCP_TEST_ZONE")?;
    let start = now_ms()?;
    let provision_until_ms = start + 30_000;
    let instance_expiry_ms = start + 300_000;
    let definition = Definition {
        provider: PROVIDER.into(),
        account: project.clone(),
        image: image_id.into(),
        region: region.into(),
        machines: [(1, "e2-micro".into())].into(),
        capabilities: [
            format!("gcp-zone-{zone}"),
            format!("gcp-subnetwork-{subnet}"),
            format!("gcp-image-{image_name}"),
            "gcp-debian-cloud".into(),
        ]
        .into(),
        // Reserve the full approved ceiling in the local ledger.
        unit_cost: MAX_COST_MICRO_USD,
        max_instance_cost: MAX_COST_MICRO_USD,
        max_total_cost: MAX_COST_MICRO_USD,
        max_concurrency: 1,
        provision_until_ms,
        instance_expiry_ms,
        resize: false,
    };
    let policy = Policy {
        project: SHORTAGE.into(),
        operator: public_key(&fixture_secret(1))?,
        generation: 1,
        providers: [(PROVIDER.into(), definition.provider()?)].into(),
        statics: vec![],
    };
    let compute = Compute::new(definition.clone(), zone, subnet, transport)?;
    let mut cloud = Cloud::new(definition, compute)?;
    let mut ledger = Ledger::create(&directory.join("ledger.sqlite"), &policy)?;
    let reserve_time = now_ms()?;
    let reservation = ledger.reserve(
        &authorize(
            &policy,
            Action::Reserve(Demand {
                shortage: SHORTAGE.into(),
                capabilities: policy.providers[PROVIDER].capabilities.clone(),
                units: 1,
                host_key: public_key(&fixture_secret(3))?,
            }),
            "reserve",
            reserve_time,
            provision_until_ms,
        )?,
        reserve_time,
    )?;
    if reservation.phase != Phase::Reserved || reservation.units != 1 {
        return Err("ledger did not reserve exactly one VM".into());
    }
    let fence = reservation.fence;
    let name = instance_name(&fence)?;
    let dispatch_time = now_ms()?;
    println!(
        "dispatch project={project} zone={zone} instance={name} started_at_utc={} expires_at_utc={}",
        utc(dispatch_time)?,
        utc(instance_expiry_ms)?
    );
    io::stdout().flush()?;

    let deadline = Instant::now() + Duration::from_secs(180);
    let create = authorize(
        &policy,
        Action::Create,
        "create",
        dispatch_time,
        provision_until_ms,
    )?;
    match ledger.provision(&create, dispatch_time, &mut cloud) {
        Ok(allocation) => return report_present(allocation, &fence),
        Err(Error::Unknown) => {}
        Err(error) => return Err(error.into()),
    }

    let mut attempt = 0;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.as_millis() < 2 {
            return Err(format!("instance {name} is unconfirmed after 180 seconds").into());
        }
        let now = now_ms()?;
        attempt += 1;
        let reconcile = authorize(
            &policy,
            Action::Reconcile,
            &format!("reconcile-{attempt}"),
            now,
            now + remaining.as_millis().min(5_000) as u64,
        )?;
        match ledger.reconcile(&reconcile, now, &mut cloud) {
            Ok(allocation) => return report_present(allocation, &fence),
            Err(Error::Unknown) => {}
            Err(error) => return Err(error.into()),
        }
        thread::sleep(
            Duration::from_secs(2).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn guard_requires_exact_confirmation_and_private_unused_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_guard("one-vm", path).is_err());
        assert!(check_guard("one-vm-5m-no-model", path).is_ok());
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_guard("one-vm-5m-no-model", path).is_err());
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(path.join("ledger.sqlite"), "").unwrap();
        assert!(check_guard("one-vm-5m-no-model", path).is_err());
    }

    #[test]
    fn signed_smoke_reconciles_a_lost_insert_response_without_a_second_post() {
        use serde_json::{Value, json};

        const ZONE: &str = "us-central1-a";
        const PROJECT: &str = "approved-project";
        const IMAGE: &str = "debian-reviewed";
        const IMAGE_LINK: &str = "https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-reviewed";

        fn zonal_link(tail: &str) -> String {
            format!("https://www.googleapis.com/compute/v1/projects/{PROJECT}/zones/{ZONE}/{tail}")
        }

        #[derive(Default)]
        struct Offline {
            vm: Value,
            operation: Value,
            reads: usize,
        }

        impl ComputeTransport for Offline {
            fn project(&self) -> &str {
                PROJECT
            }

            fn get(&mut self, path: &str, _: Instant) -> Option<Value> {
                self.reads += 1;
                assert!(self.reads <= 5, "unexpected repeated reconciliation");
                match path {
                    "public/debian-cloud/global/images/debian-reviewed" => Some(json!({
                        "id": "1234", "selfLink": IMAGE_LINK, "diskSizeGb": "10", "status": "READY"
                    })),
                    "zones/us-central1-a/disks/boot" => Some(json!({
                        "sourceImageId": "1234", "sizeGb": "10", "sourceImage": IMAGE_LINK,
                        "selfLink": zonal_link("disks/boot"), "type": zonal_link("diskTypes/pd-standard")
                    })),
                    path if path.starts_with("zones/us-central1-a/instances/tix-") => {
                        if self.reads == 2 {
                            None
                        } else {
                            Some(self.vm.clone())
                        }
                    }
                    path if path.starts_with("zones/us-central1-a/operations?filter=") => {
                        Some(json!({"items": [self.operation]}))
                    }
                    _ => panic!("unexpected lookup {path}"),
                }
            }

            fn insert(&mut self, path: &str, body: &Value, _: Instant) -> Option<Value> {
                assert!(self.operation.is_null(), "insert must run once");
                assert_eq!(body["serviceAccounts"], json!([]));
                assert!(body["networkInterfaces"][0].get("accessConfigs").is_none());
                let uuid = path
                    .strip_prefix("zones/us-central1-a/instances?requestId=")
                    .unwrap();
                let name = body["name"].as_str().unwrap();
                let target = zonal_link(&format!("instances/{name}"));
                let zone = zonal_link("").trim_end_matches('/').to_owned();
                self.vm = body.clone();
                self.vm["status"] = json!("RUNNING");
                self.vm["id"] = json!("101");
                self.vm["zone"] = json!(zone);
                self.vm["selfLink"] = json!(target);
                self.vm["machineType"] = json!(zonal_link("machineTypes/e2-micro"));
                self.vm["networkInterfaces"][0]["subnetwork"] = json!(format!(
                    "https://www.googleapis.com/compute/v1/projects/{PROJECT}/regions/us-central1/subnetworks/approved"
                ));
                self.vm["disks"][0]["source"] = json!(zonal_link("disks/boot"));
                self.operation = json!({
                    "status": "DONE", "operationType": "insert", "clientOperationId": uuid,
                    "targetId": "101", "targetLink": target, "zone": zone
                });
                None
            }
        }

        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(Path::new("/tmp").canonicalize().unwrap())
            .unwrap();
        let path = directory.path();
        check_guard(CONFIRMATION, path).unwrap();
        run(path, ZONE, "approved", IMAGE, "1234", Offline::default()).unwrap();
        assert!(check_guard(CONFIRMATION, path).is_err());
    }
}
