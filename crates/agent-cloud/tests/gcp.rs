use std::time::Instant;

use serde_json::Value;
use tixology_agent_cloud::{
    Cloud, Definition,
    gcp::{CleanupVerification, Compute, ComputeTransport, format_utc_timestamp_ms},
};

struct Offline;
impl ComputeTransport for Offline {
    fn project(&self) -> &str {
        "approved-project"
    }
    fn get(&mut self, _: &str, _: Instant) -> Option<Value> {
        panic!("unexpected GET")
    }
    fn insert(&mut self, _: &str, _: &Value, _: Instant) -> Option<Value> {
        panic!("unexpected insert")
    }
}

fn definition() -> Definition {
    Definition {
        provider: "gcp".into(),
        account: "approved-project".into(),
        image: "1234".into(),
        region: "us-central1".into(),
        machines: [(1, "e2-micro".into())].into(),
        capabilities: [
            "gcp-zone-us-central1-a".into(),
            "gcp-subnetwork-approved".into(),
            "gcp-image-reviewed-image".into(),
        ]
        .into(),
        unit_cost: 1,
        max_instance_cost: 1,
        max_total_cost: 1,
        max_concurrency: 1,
        provision_until_ms: 2_000,
        instance_expiry_ms: 3_000,
        resize: false,
    }
}

#[test]
fn subnet_and_zone_are_bound_by_the_reviewed_definition() {
    assert!(Compute::new(definition(), "us-central1-a", "approved", Offline).is_ok());
    assert!(Compute::new(definition(), "us-central1-b", "approved", Offline).is_err());
    assert!(Compute::new(definition(), "us-central1-a", "other", Offline).is_err());
}

use std::{
    cell::RefCell,
    rc::Rc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::json;
use tixology_agent_cloud::{
    Change, CloudApi, Create, Evidence, Lookup, LookupKey, LookupMode, Placement,
};
use tixology_agent_provider::{Adapter, Effect, EffectRequest, Fence, Presence};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn link(path: &str) -> String {
    format!("https://www.googleapis.com/compute/v1/projects/approved-project/{path}")
}

fn image_link(public: bool) -> String {
    if public {
        "https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/reviewed-image"
            .into()
    } else {
        link("global/images/reviewed-image")
    }
}

#[derive(Default)]
struct Backend {
    instance: Value,
    operation: Value,
    expired_insert: Option<Value>,
    wrong_disk: bool,
    wrong_image: bool,
    public_image: bool,
    wrong_image_project: bool,
    hide_operations: bool,
    reply_lost: bool,
    unfinished_insert: Option<(&'static str, &'static str, &'static str)>,
    writes: usize,
}

#[derive(Default, Clone)]
struct Fake(Rc<RefCell<Backend>>);

impl ComputeTransport for Fake {
    fn project(&self) -> &str {
        "approved-project"
    }

    fn get(&mut self, path: &str, _: Instant) -> Option<Value> {
        let state = self.0.borrow();
        let image_path = if state.public_image {
            "public/debian-cloud/global/images/reviewed-image"
        } else {
            "global/images/reviewed-image"
        };
        if path == image_path {
            let id = if state.wrong_image { "1235" } else { "1234" };
            return Some(
                json!({"id": id, "selfLink": image_link(state.public_image && !state.wrong_image_project), "diskSizeGb": "10", "status": "READY"}),
            );
        }
        if path.starts_with("zones/us-central1-a/operations?filter=") {
            if state.hide_operations {
                return None;
            }
            if let Some(uuid) = path
                .strip_prefix("zones/us-central1-a/operations?filter=clientOperationId%20%3D%20")
                && let Some(mut insert) = state.expired_insert.clone()
            {
                insert["clientOperationId"] = json!(uuid);
                return Some(json!({"items": [insert]}));
            }
            return Some(json!({"items": [state.operation]}));
        }
        if path == "zones/us-central1-a/disks/boot-disk" {
            let id = if state.wrong_disk { "1235" } else { "1234" };
            return Some(
                json!({"sourceImageId": id, "selfLink": link(path), "sourceImage": image_link(state.public_image && !state.wrong_image_project), "sizeGb": "10", "type": link("zones/us-central1-a/diskTypes/pd-standard")}),
            );
        }
        if path.starts_with("zones/us-central1-a/instances/tix-") {
            return Some(state.instance.clone());
        }
        panic!("unexpected GET {path}");
    }

    fn insert(&mut self, path: &str, body: &Value, _: Instant) -> Option<Value> {
        let mut state = self.0.borrow_mut();
        state.writes += 1;
        let uuid = path
            .strip_prefix("zones/us-central1-a/instances?requestId=")
            .unwrap();
        assert_eq!(uuid.len(), 36);
        assert_eq!(&uuid[14..15], "4");
        assert_eq!(body["serviceAccounts"], json!([]));
        assert_eq!(body["disks"][0]["initializeParams"]["diskSizeGb"], "10");
        assert_eq!(
            body["disks"][0]["initializeParams"]["diskType"],
            "projects/approved-project/zones/us-central1-a/diskTypes/pd-standard"
        );
        assert!(
            body["metadata"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["key"] == "block-project-ssh-keys" && item["value"] == "TRUE")
        );
        assert!(body["networkInterfaces"][0].get("accessConfigs").is_none());
        assert_eq!(
            body["networkInterfaces"][0]["subnetwork"],
            "projects/approved-project/regions/us-central1/subnetworks/approved"
        );
        assert_eq!(body["disks"][0]["autoDelete"], true);
        let name = body["name"].as_str().unwrap();
        assert_eq!(
            body["disks"][0]["initializeParams"]["labels"],
            json!({"tix-managed": "true", "tix-fence": &name[4..]})
        );
        assert_eq!(
            body["disks"][0]["initializeParams"]["sourceImage"],
            image_link(state.public_image)
                .strip_prefix("https://www.googleapis.com/compute/v1/")
                .unwrap()
        );
        assert_eq!(body["scheduling"]["instanceTerminationAction"], "DELETE");
        let instance_link = link(&format!("zones/us-central1-a/instances/{name}"));
        let zone = link("zones/us-central1-a");
        state.operation = json!({
            "status": "DONE", "operationType": "insert", "clientOperationId": uuid,
            "targetId": "101", "targetLink": instance_link, "zone": zone
        });
        state.instance = body.clone();
        state.instance["id"] = json!("101");
        state.instance["status"] = json!("RUNNING");
        state.instance["zone"] = json!(zone);
        state.instance["selfLink"] = json!(instance_link);
        state.instance["machineType"] = json!(link("zones/us-central1-a/machineTypes/e2-micro"));
        state.instance["networkInterfaces"][0]["subnetwork"] =
            json!(link("regions/us-central1/subnetworks/approved"));
        state.instance["disks"][0]["source"] = json!(link("zones/us-central1-a/disks/boot-disk"));
        if let Some((status, field, value)) = state.unfinished_insert {
            state.instance["status"] = json!("STAGING");
            state.operation["status"] = json!(status);
            state.operation[field] = json!(value);
        }
        (!state.reply_lost).then(|| state.operation.clone())
    }
}

fn live_definition() -> Definition {
    let mut definition = definition();
    let now = now_ms();
    definition.provision_until_ms = now + 60_000;
    definition.instance_expiry_ms = now + 120_000;
    definition
}

fn create_request(definition: &Definition) -> Create {
    Create {
        owner: Fence {
            project: "local".into(),
            provider: "gcp".into(),
            generation: 1,
            shortage: "test".into(),
            token: [1; 32],
            definition: definition.digest().unwrap(),
            host_key: "test-host".into(),
        },
        placement: Placement {
            account: definition.account.clone(),
            image: definition.image.clone(),
            region: definition.region.clone(),
            machine: "e2-micro".into(),
            units: 1,
            expires_at_ms: definition.instance_expiry_ms,
        },
        token: "test-create".into(),
    }
}

fn create_lookup(request: &Create) -> Lookup {
    Lookup {
        account: request.placement.account.clone(),
        region: request.placement.region.clone(),
        owner: request.owner.clone(),
        key: LookupKey::CreateToken(request.token.clone()),
        mode: LookupMode::Settle,
        operation: request.token.clone(),
    }
}

#[test]
fn last_insert_id_tracks_only_matching_insert_operations() {
    for (status, field, value, expected) in [
        ("PENDING", "status", "PENDING", Some("101")),
        ("RUNNING", "status", "RUNNING", Some("101")),
        (
            "PENDING",
            "clientOperationId",
            "00000000-0000-4000-8000-000000000001",
            None,
        ),
        (
            "RUNNING",
            "targetLink",
            "https://www.googleapis.com/compute/v1/projects/approved-project/zones/us-central1-a/instances/other",
            None,
        ),
        ("PENDING", "operationType", "delete", None),
    ] {
        let definition = live_definition();
        let request = create_request(&definition);
        let fake = Fake::default();
        fake.0.borrow_mut().unfinished_insert = Some((status, field, value));
        let mut compute =
            Compute::new(definition, "us-central1-a", "approved", fake.clone()).unwrap();

        assert!(
            compute.create(&request, deadline()).is_none(),
            "{status} {field}"
        );
        assert_eq!(fake.0.borrow().writes, 1);
        assert_eq!(compute.last_insert_id(), expected, "{status} {field}");
    }
}

#[test]
fn lost_insert_response_reconciles_with_matching_operation_and_instance() {
    let definition = live_definition();
    let request = create_request(&definition);
    let fake = Fake::default();
    fake.0.borrow_mut().reply_lost = true;
    fake.0.borrow_mut().hide_operations = true;
    let mut compute = Compute::new(
        definition.clone(),
        "us-central1-a",
        "approved",
        fake.clone(),
    )
    .unwrap();
    assert!(compute.create(&request, deadline()).is_none());
    assert_eq!(fake.0.borrow().writes, 1);

    fake.0.borrow_mut().hide_operations = false;
    let mut compute = Compute::new(definition, "us-central1-a", "approved", fake.clone()).unwrap();
    let lookup = create_lookup(&request);
    let result = compute.lookup(&lookup, deadline()).unwrap();
    assert_eq!(result.lookup, lookup);
    let Evidence::Applied(instance) = result.evidence else {
        panic!("expected completed create");
    };
    assert_eq!(instance.identity.id, "101");
    assert_eq!(instance.identity.fence, request.owner);
    assert_eq!(instance.placement, request.placement);
    assert!(!instance.drained);
    let change = Change {
        expected: *instance,
        token: "delete".into(),
    };
    assert!(compute.delete(&change, deadline()).is_none());
    assert!(
        compute
            .resize(&change, &request.placement, deadline())
            .is_none()
    );
    assert_eq!(fake.0.borrow().writes, 1);
}

#[test]
fn accepts_neither_wrong_image_nor_unproven_or_mismatched_create() {
    let definition = live_definition();
    let request = create_request(&definition);
    let fake = Fake::default();
    let mut compute = Compute::new(definition, "us-central1-a", "approved", fake.clone()).unwrap();
    fake.0.borrow_mut().wrong_image = true;
    assert!(compute.create(&request, deadline()).is_none());
    assert_eq!(fake.0.borrow().writes, 0);

    fake.0.borrow_mut().wrong_image = false;
    assert!(compute.create(&request, deadline()).is_some());
    let lookup = create_lookup(&request);
    for (field, wrong) in [
        ("status", json!("RUNNING")),
        ("targetId", json!("102")),
        (
            "targetLink",
            json!(link("zones/us-central1-a/instances/wrong")),
        ),
        ("clientOperationId", json!("wrong")),
        ("operationType", json!("delete")),
        ("error", json!({"errors": [{"code": "ERROR"}]})),
    ] {
        let original = fake.0.borrow().operation.clone();
        fake.0.borrow_mut().operation[field] = wrong;
        assert!(
            compute.lookup(&lookup, deadline()).is_none(),
            "accepted wrong {field}"
        );
        fake.0.borrow_mut().operation = original;
    }

    fake.0.borrow_mut().wrong_disk = true;
    assert!(compute.lookup(&lookup, deadline()).is_none());
    fake.0.borrow_mut().wrong_disk = false;
    {
        let mut state = fake.0.borrow_mut();
        state.instance["scheduling"]["instanceTerminationAction"] = json!("STOP");
    }
    assert!(compute.lookup(&lookup, deadline()).is_none());
}

#[test]
fn expiry_settles_only_successful_exact_native_delete() {
    let definition = definition();
    let request = create_request(&definition);
    let fake = Fake::default();
    let mut compute = Compute::new(
        definition.clone(),
        "us-central1-a",
        "approved",
        fake.clone(),
    )
    .unwrap();
    let lookup = Lookup {
        key: LookupKey::Instance("101".into()),
        operation: "destroy".into(),
        ..create_lookup(&request)
    };
    assert!(compute.lookup(&lookup, deadline()).is_none());

    // Generate the same deterministic name the adapter uses for this fence.
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"tixology/gce/instance/v1\0");
    hash.update(serde_json::to_vec(&request.owner).unwrap());
    let name = format!("tix-{}", &format!("{:x}", hash.finalize())[..59]);
    for action in ["delete", "compute.instances.deferredDelete"] {
        fake.0.borrow_mut().operation = json!({
            "status": "DONE", "operationType": action,
            "targetId": "102", "targetLink": link(&format!("zones/us-central1-a/instances/{name}")),
            "zone": link("zones/us-central1-a")
        });
        assert!(compute.lookup(&lookup, deadline()).is_none());
        fake.0.borrow_mut().operation["targetId"] = json!("101");
        fake.0.borrow_mut().operation["error"] = json!({"errors": [{"code": "ERROR"}]});
        assert!(compute.lookup(&lookup, deadline()).is_none());
        fake.0
            .borrow_mut()
            .operation
            .as_object_mut()
            .unwrap()
            .remove("error");
        assert_eq!(
            compute
                .lookup(&lookup, deadline())
                .unwrap_or_else(|| panic!("{action} did not settle"))
                .evidence,
            Evidence::Absent
        );
        let current = Lookup {
            mode: LookupMode::Current,
            ..lookup.clone()
        };
        assert_eq!(
            compute.lookup(&current, deadline()).unwrap().evidence,
            Evidence::Absent
        );
    }
    assert_eq!(fake.0.borrow().writes, 0);
}

#[test]
fn cloud_observes_expired_create_as_absent_after_both_operations_finish() {
    let definition = definition();
    let request = create_request(&definition);
    let fake = Fake::default();
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"tixology/gce/instance/v1\0");
    hash.update(serde_json::to_vec(&request.owner).unwrap());
    let name = format!("tix-{}", &format!("{:x}", hash.finalize())[..59]);
    let operation = json!({
        "status": "DONE", "operationType": "insert",
        "targetId": "101", "targetLink": link(&format!("zones/us-central1-a/instances/{name}")),
        "zone": link("zones/us-central1-a")
    });
    fake.0.borrow_mut().expired_insert = Some(operation.clone());
    let compute = Compute::new(
        definition.clone(),
        "us-central1-a",
        "approved",
        fake.clone(),
    )
    .unwrap();
    let mut cloud = Cloud::new(definition, compute).unwrap();
    let request = EffectRequest {
        fence: request.owner,
        resource: None,
        operation: request.token,
        now_ms: now_ms(),
        timeout: Duration::from_secs(5),
        effect: Effect::Create { units: 1 },
        inspection: None,
    };
    assert!(cloud.observe(&request).is_none());
    fake.0.borrow_mut().operation = operation;
    fake.0.borrow_mut().operation["operationType"] = json!("delete");
    assert_eq!(cloud.observe(&request).unwrap().presence, Presence::Absent);
    assert_eq!(fake.0.borrow().writes, 0);
}

#[test]
fn public_image_is_pinned_to_debian_project_and_numeric_id() {
    let mut definition = live_definition();
    definition.capabilities.insert("gcp-debian-cloud".into());
    let request = create_request(&definition);
    let fake = Fake::default();
    fake.0.borrow_mut().public_image = true;
    let mut compute = Compute::new(definition, "us-central1-a", "approved", fake.clone()).unwrap();
    fake.0.borrow_mut().wrong_image_project = true;
    assert!(compute.create(&request, deadline()).is_none());
    assert_eq!(fake.0.borrow().writes, 0);
    fake.0.borrow_mut().wrong_image_project = false;
    assert!(compute.create(&request, deadline()).is_some());
    fake.0.borrow_mut().wrong_image_project = true;
    assert!(
        compute
            .lookup(&create_lookup(&request), deadline())
            .is_none()
    );
}

#[test]
fn only_running_instances_with_approved_configuration_are_observed() {
    let definition = live_definition();
    let request = create_request(&definition);
    let fake = Fake::default();
    let mut compute = Compute::new(definition, "us-central1-a", "approved", fake.clone()).unwrap();
    assert!(compute.create(&request, deadline()).is_some());
    let instance = fake.0.borrow().instance.clone();
    for (path, drift) in [
        ("/status", json!("PROVISIONING")),
        ("/guestAccelerators", json!([{"acceleratorCount": 1}])),
        ("/tags", json!({"items": ["public"]})),
        (
            "/networkInterfaces/0/accessConfigs",
            json!([{"natIP": "192.0.2.1"}]),
        ),
        (
            "/metadata/items",
            json!([
                {"key": "tix-create-token", "value": request.token},
                {"key": "tix-units", "value": "1"},
                {"key": "startup-script", "value": "unexpected"}
            ]),
        ),
    ] {
        {
            let mut state = fake.0.borrow_mut();
            state.instance = instance.clone();
            if let Some((parent, field)) = path.rsplit_once('/') {
                state.instance.pointer_mut(parent).unwrap()[field] = drift;
            }
        }
        assert!(
            compute
                .lookup(&create_lookup(&request), deadline())
                .is_none(),
            "accepted drift at {path}"
        );
    }
}

struct AtomicDelete(Fake, Option<(&'static str, Value)>);

impl ComputeTransport for AtomicDelete {
    fn project(&self) -> &str {
        self.0.project()
    }
    fn get(&mut self, path: &str, deadline: Instant) -> Option<Value> {
        self.0.get(path, deadline)
    }
    fn insert(&mut self, path: &str, body: &Value, deadline: Instant) -> Option<Value> {
        self.0.insert(path, body, deadline)
    }
    fn delete_if_id(&mut self, path: &str, id: &str, _: Instant) -> Option<Value> {
        assert_eq!(id, "101");
        let (target, uuid) = path.split_once("?requestId=").unwrap();
        let mut op = self.0.0.borrow().operation.clone();
        assert_eq!(op["targetLink"], link(target));
        op["operationType"] = json!("delete");
        op["clientOperationId"] = json!(uuid);
        if let Some((key, value)) = &self.1 {
            op[*key] = value.clone();
        }
        Some(op)
    }
}

#[test]
fn atomic_delete_and_scheduled_cleanup_require_matching_evidence() {
    let definition = live_definition();
    let request = create_request(&definition);
    let fake = Fake::default();
    let mut compute = Compute::new(
        definition.clone(),
        "us-central1-a",
        "approved",
        AtomicDelete(fake.clone(), None),
    )
    .unwrap();
    let Evidence::Applied(instance) = compute.create(&request, deadline()).unwrap().evidence else {
        panic!("expected create");
    };
    let change = Change {
        expected: *instance,
        token: "test-delete".into(),
    };
    assert!(matches!(
        compute.verify_cleanup_schedule(&request.owner, "101", deadline()),
        Some(CleanupVerification::ScheduledDeleteVerified { .. })
    ));
    assert_eq!(
        compute.delete(&change, deadline()).unwrap().evidence,
        Evidence::Absent
    );

    for (key, value) in [
        ("targetId", json!("102")),
        ("targetLink", json!("wrong")),
        ("clientOperationId", json!("wrong")),
        ("operationType", json!("insert")),
        ("status", json!("RUNNING")),
        ("error", json!({})),
        ("zone", json!("wrong")),
    ] {
        let mut compute = Compute::new(
            definition.clone(),
            "us-central1-a",
            "approved",
            AtomicDelete(fake.clone(), Some((key, value))),
        )
        .unwrap();
        assert!(compute.delete(&change, deadline()).is_none(), "{key}");
    }
    let live = fake.0.borrow().instance.clone();
    for (path, value) in [
        ("/id", json!("999")),
        ("/machineType", json!("wrong")),
        ("/metadata/items", json!([])),
        ("/labels/tix-fence", json!("wrong")),
        ("/scheduling/terminationTime", json!("wrong")),
        ("/scheduling/instanceTerminationAction", json!("STOP")),
        ("/disks/0/autoDelete", json!(false)),
    ] {
        let mut drift = live.clone();
        *drift.pointer_mut(path).unwrap() = value;
        fake.0.borrow_mut().instance = drift;
        assert!(compute.delete(&change, deadline()).is_none(), "{path}");
    }
    assert!(
        compute
            .verify_cleanup_schedule(&request.owner, "101", deadline())
            .is_none()
    );

    for auto_delete in [false, true] {
        let mut vm = live.clone();
        vm["disks"].as_array_mut().unwrap().push(json!({
            "boot": false,
            "autoDelete": auto_delete,
            "source": link("zones/us-central1-a/disks/data-disk"),
        }));
        fake.0.borrow_mut().instance = vm;
        let result = compute.verify_cleanup_schedule(&request.owner, "101", deadline());
        if auto_delete {
            assert!(matches!(
                result,
                Some(CleanupVerification::ScheduledDeleteVerified {
                    all_disks_auto_delete: true,
                    ..
                })
            ));
        } else {
            assert!(result.is_none(), "secondary disk would survive termination");
        }
    }

    for (offset_ms, matches_expiry) in [(1000, false), (0, true)] {
        let mut vm = live.clone();
        vm["resourceStatus"] = json!({
            "scheduling": {
                "terminationTimestamp":
                    format_utc_timestamp_ms(definition.instance_expiry_ms + offset_ms).unwrap(),
            },
        });
        fake.0.borrow_mut().instance = vm;
        let result = compute.verify_cleanup_schedule(&request.owner, "101", deadline());
        if matches_expiry {
            assert!(matches!(
                result,
                Some(CleanupVerification::ScheduledDeleteVerified { .. })
            ));
        } else {
            assert!(result.is_none(), "provider termination timestamp drifted");
        }
    }
    fake.0.borrow_mut().instance = Value::Null;
    assert!(
        compute
            .verify_cleanup_schedule(&request.owner, "101", deadline())
            .is_none()
    );
}

#[test]
fn billing_currency_accepts_iso_codes_and_rejects_mismatch_or_invalid() {
    use tixology_agent_cloud::gcp::metering::{
        MeterCheckOptions, MeterStatus, evaluate_bq_export_json,
    };

    let mut options = MeterCheckOptions {
        expected_project: "prj-np-devex-backstage-z3brs".into(),
        expected_currency: "CAD".into(),
        spend_cap_micros: 1000,
        now_ms: 1_800_000_000_000,
        ..Default::default()
    };
    let cad = json!({
        "project": {"id": options.expected_project},
        "billing_account_id": "billing",
        "currency": "CAD",
        "export_time": "1799999999",
        "cost": "0.0006",
        "credits": [{"amount": "-0.0001"}],
        "labels": [{"key": "tix-managed", "value": "true"}],
    });
    let result = evaluate_bq_export_json(&json!([cad]).to_string(), &options).unwrap();
    assert!(result.ok, "{result:?}");
    assert_eq!(result.status, MeterStatus::Ok);
    assert_eq!(result.currency, "CAD");
    assert_eq!(result.gross_cost_micros, 600);
    assert_eq!(result.net_cost_micros, 500);
    assert_eq!(result.managed_gross_micros, 600);

    let mut usd = cad.clone();
    usd["currency"] = json!("USD");
    for rows in [json!([cad, usd]), json!([usd])] {
        let result = evaluate_bq_export_json(&rows.to_string(), &options).unwrap();
        assert!(!result.ok, "{rows}");
        assert_eq!(result.status, MeterStatus::Mismatch, "{rows}");
        assert_eq!(result.currency, "CAD", "{rows}");
        assert!(
            result.errors.contains(&"billing currency mismatch"),
            "{result:?}"
        );
    }

    for currency in ["cad", "US", "US1", "", "USDD"] {
        options.expected_currency = currency.into();
        let result = evaluate_bq_export_json(&json!([cad]).to_string(), &options).unwrap();
        assert!(!result.ok, "{currency:?}");
        assert_eq!(result.status, MeterStatus::Mismatch, "{currency:?}");
        assert!(
            result.errors.contains(&"invalid dev project or currency"),
            "{result:?}"
        );
    }
}

#[test]
fn billing_negative_adjustments_reduce_net_without_changing_gross_or_credits() {
    use tixology_agent_cloud::gcp::metering::{
        MeterCheckOptions, MeterStatus, evaluate_bq_export_json,
    };

    let options = MeterCheckOptions {
        expected_project: "prj-np-devex-backstage-z3brs".into(),
        expected_currency: "CAD".into(),
        spend_cap_micros: 1000,
        now_ms: 1_800_000_000_000,
        ..Default::default()
    };
    let managed = json!({
        "project": {"id": options.expected_project},
        "billing_account_id": "billing",
        "currency": "CAD",
        "export_time": "1799999999",
        "cost": "0.0006",
        "credits": [{"amount": "-0.0001"}],
        "labels": [{"key": "tix-managed", "value": "true"}],
    });
    let mut unmanaged = managed.clone();
    unmanaged["cost"] = json!("0.0003");
    unmanaged["credits"] = json!([]);
    unmanaged["labels"] = json!([]);

    let mut managed_adjustment = managed.clone();
    managed_adjustment["cost"] = json!("-0.000001");
    managed_adjustment["credits"] = json!([]);
    let mut sub_micro_adjustment = unmanaged.clone();
    sub_micro_adjustment["cost"] = json!("-0.0000009");

    let rows = json!([managed, unmanaged, managed_adjustment, sub_micro_adjustment]);
    let result = evaluate_bq_export_json(&rows.to_string(), &options).unwrap();
    assert!(result.ok, "{result:?}");
    assert_eq!(result.status, MeterStatus::Ok);
    assert_eq!(result.gross_cost_micros, 900);
    assert_eq!(result.managed_gross_micros, 600);
    assert_eq!(result.managed_row_count, 2);
    assert_eq!(result.credits_micros, -100);
    assert_eq!(result.net_cost_micros, 799);
    assert_eq!(
        result
            .warnings
            .iter()
            .filter(|&&warning| warning
                == "negative billing adjustment rows excluded from gross spend cap")
            .count(),
        1,
        "{result:?}"
    );
}

#[test]
fn billing_negative_adjustment_cannot_offset_gross_spend_cap() {
    use tixology_agent_cloud::gcp::metering::{
        MeterCheckOptions, MeterStatus, evaluate_bq_export_json,
    };

    let options = MeterCheckOptions {
        expected_project: "prj-np-devex-backstage-z3brs".into(),
        expected_currency: "CAD".into(),
        spend_cap_micros: 1000,
        now_ms: 1_800_000_000_000,
        ..Default::default()
    };
    let positive = json!({
        "project": {"id": options.expected_project},
        "billing_account_id": "billing",
        "currency": "CAD",
        "export_time": "1799999999",
        "cost": "0.005",
        "credits": [],
    });
    let mut adjustment = positive.clone();
    adjustment["cost"] = json!("-0.0045");

    let rows = json!([positive, adjustment]);
    let result = evaluate_bq_export_json(&rows.to_string(), &options).unwrap();
    assert!(!result.ok, "{result:?}");
    assert_eq!(result.status, MeterStatus::CapExceeded);
    assert_eq!(result.gross_cost_micros, 5000);
    assert_eq!(result.net_cost_micros, 500);
    assert_eq!(
        result
            .warnings
            .iter()
            .filter(|&&warning| warning
                == "negative billing adjustment rows excluded from gross spend cap")
            .count(),
        1,
        "{result:?}"
    );
}

#[test]
fn billing_malformed_costs_still_return_invalid_billing_cost() {
    use tixology_agent_cloud::gcp::metering::{MeterCheckOptions, evaluate_bq_export_json};

    let options = MeterCheckOptions {
        expected_project: "prj-np-devex-backstage-z3brs".into(),
        expected_currency: "CAD".into(),
        spend_cap_micros: 1000,
        now_ms: 1_800_000_000_000,
        ..Default::default()
    };
    for cost in [json!("abc"), json!(""), Value::Null] {
        let rows = json!([{
            "project": {"id": options.expected_project},
            "billing_account_id": "billing",
            "currency": "CAD",
            "export_time": "1799999999",
            "cost": cost,
            "credits": [],
        }]);
        assert_eq!(
            evaluate_bq_export_json(&rows.to_string(), &options).unwrap_err(),
            "invalid billing cost",
            "{rows}"
        );
    }
}
