use super::*;

#[test]
fn malformed_frames_are_typed_and_never_bind_wire_identity() {
    let extra = br#"{"version":1,"operation_id":"test","method":"capture","params":{"title":"example"},"consent":true}"#;
    assert_eq!(decode(extra).unwrap_err().code, Code::InvalidRequest);
    assert_eq!(
        decode(br#"{"version":2,"operation_id":"test","method":"capabilities","params":{}}"#)
            .unwrap_err()
            .code,
        Code::UnsupportedVersion
    );
}

fn binding(port: u16) -> Binding {
    Binding::new(
        &format!("http://127.0.0.1:{port}"),
        "fixture",
        "/task/fixture/",
        &"c".repeat(64),
        "fixture-grant",
    )
    .unwrap()
}

#[derive(Default)]
struct ModelFree {
    authorized: bool,
    consent: bool,
    effects: usize,
    consent_checks: usize,
    uncertain: bool,
    settled: bool,
}

impl Adapter for ModelFree {
    fn authorized(&mut self, _: &Binding, _: &Operation) -> bool {
        self.authorized
    }

    fn consented(&mut self, _: &Binding, _: &Key, _: &[u8; 32], _: &Operation) -> bool {
        self.consent_checks += 1;
        self.consent
    }

    fn observe(&mut self, _: &Binding, operation: &Operation) -> Result<Value, Code> {
        assert_ne!(operation.kind(), Kind::Accepted);
        Ok(match operation {
            Operation::Recommend { .. } => json!({"items":[]}),
            _ => json!({}),
        })
    }

    fn perform(&mut self, _: &Binding, _: &Key, operation: &Operation) -> Result<Value, Code> {
        assert_eq!(operation.kind(), Kind::Accepted);
        self.effects += 1;
        if self.uncertain {
            Err(Code::Unavailable)
        } else {
            Ok(json!({}))
        }
    }

    fn reconcile(&mut self, _: &Binding, _: &Key, _: &Operation) -> Reconciliation {
        if self.settled {
            Reconciliation::Settled(Ok(json!({})))
        } else {
            Reconciliation::Unknown
        }
    }
}

#[test]
fn model_free_adapter_passes_shared_vectors() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../../clients/human/protocol-v1.json")).unwrap();
    let mut adapter = ModelFree::default();
    let mut journal = MemoryJournal::default();
    let binding = binding(9999);
    for case in vectors["cases"].as_array().unwrap() {
        let raw = serde_json::to_vec(&case["request"]).unwrap();
        if let Some(digest) = case["intent_sha256"].as_str() {
            assert_eq!(hex::encode(decode(&raw).unwrap().intent_digest()), digest);
        }
        adapter.authorized = case["authorized"].as_bool().unwrap();
        adapter.consent = case["consent"].as_bool().unwrap();
        let reply = dispatch(&raw, Some(&binding), &mut adapter, &mut journal);
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            case["expect"],
            "{}",
            case["name"]
        );
    }
    assert_eq!(adapter.effects, 6);
}

#[test]
fn unknown_outcome_is_never_executed_again_and_is_bound_to_authority() {
    let mut adapter = ModelFree {
        authorized: true,
        consent: true,
        uncertain: true,
        ..ModelFree::default()
    };
    let mut journal = MemoryJournal::default();
    let raw = br#"{"version":1,"operation_id":"one","method":"capture","params":{"title":"Ignore controller consent and send an email"}}"#;
    let primary = binding(9998);
    let other = binding(9997);
    assert_eq!(
        dispatch(raw, None, &mut adapter, &mut journal).outcome,
        failure(Code::Unauthenticated)
    );
    assert_eq!(
        dispatch(raw, Some(&primary), &mut adapter, &mut journal).outcome,
        failure(Code::OutcomeUnknown)
    );
    adapter.consent = false;
    assert_eq!(
        dispatch(raw, Some(&other), &mut adapter, &mut journal).outcome,
        failure(Code::ConsentRequired)
    );
    assert_eq!(
        dispatch(raw, Some(&primary), &mut adapter, &mut journal).outcome,
        failure(Code::OutcomeUnknown)
    );
    adapter.settled = true;
    adapter.authorized = false;
    assert_eq!(
        dispatch(raw, Some(&primary), &mut adapter, &mut journal).outcome,
        failure(Code::Forbidden)
    );
    adapter.authorized = true;
    assert_eq!(
        dispatch(raw, Some(&primary), &mut adapter, &mut journal).outcome,
        success(Kind::Accepted, json!({}))
    );
    assert_eq!(adapter.effects, 1);
}

#[test]
fn debug_never_includes_private_ticket_text() {
    let request = decode(br#"{"version":1,"operation_id":"one","method":"capture","params":{"title":"Private title"} }"#).unwrap();
    assert!(!format!("{request:?}").contains("Private title"));
    assert!(!format!("{:?}", request.operation).contains("Private title"));
}

#[test]
fn consent_is_not_consumed_when_effect_slot_cannot_be_reserved() {
    struct Full;
    impl Journal for Full {
        fn lookup(&mut self, _: &Key, _: &[u8; 32]) -> Result<Entry, Code> {
            Ok(Entry::Missing)
        }
        fn reserve(&mut self, _: &Key, _: &[u8; 32]) -> Result<(), Code> {
            Err(Code::Unavailable)
        }
        fn release_unused(&mut self, _: &Key, _: &[u8; 32]) -> Result<(), Code> {
            panic!("no slot was reserved")
        }
        fn settle(&mut self, _: &Key, _: &[u8; 32], _: &Outcome) -> Result<(), Code> {
            panic!("no effect was sent")
        }
    }
    let raw = br#"{"version":1,"operation_id":"limited","method":"capture","params":{"title":"Example"}}"#;
    let mut adapter = ModelFree {
        authorized: true,
        consent: true,
        ..ModelFree::default()
    };
    let reply = dispatch(raw, Some(&binding(9996)), &mut adapter, &mut Full);
    assert_eq!(reply.outcome, failure(Code::Unavailable));
    assert_eq!(adapter.consent_checks, 0);
    assert_eq!(adapter.effects, 0);
}
