use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tixology_identity::{SecretBinding, SecretFrame, public_key, sign_secret_event};

const NOW: i64 = 1234;

fn key(number: u8) -> String {
    format!("{number:064x}")
}

fn fixture() -> Value {
    json!({
        "deployment": "http://127.0.0.1:1/projects/fixture",
        "ticket": "ticket",
        "worker": public_key(&key(1)).unwrap(),
        "lease_generation": "a".repeat(64),
        "reference": "fixture",
        "manager": public_key(&key(2)).unwrap(),
        "checkout_generation": "b".repeat(64),
        "request_id": "fixture-request",
        "expires_at": NOW + 60
    })
}

fn scoped() -> SecretBinding {
    let mut binding = fixture();
    binding["recipient"] = json!({
        "key": public_key(&key(3)).unwrap(),
        "revision": 8,
        "policy_digest": "c".repeat(64)
    });
    serde_json::from_value(binding).unwrap()
}

#[test]
fn scoped_frames_require_the_independent_recipient_on_both_sides() {
    let binding = scoped();
    let bytes = serde_json::to_vec(&binding).unwrap();
    let recipient = public_key(&key(3)).unwrap();

    for signer in [1, 3, 4] {
        let event =
            sign_secret_event(&key(signer), false, &binding.manager, &bytes, "", NOW).unwrap();
        let request = SecretFrame::Request {
            binding: binding.clone(),
            event,
        };
        assert_eq!(request.verify(NOW).is_ok(), signer == 3);
    }

    let mut wire = [0u8; 99];
    wire[0] = 2;
    let ciphertext = STANDARD.encode(wire);
    for key in [&recipient, &binding.worker] {
        let event = sign_secret_event(&self::key(2), true, key, &bytes, &ciphertext, NOW).unwrap();
        let frame = SecretFrame::Delivery {
            binding: binding.clone(),
            event,
            recipe_version: "fixture-v1".into(),
        };
        assert_eq!(frame.verify(NOW).is_ok(), key == &recipient);
    }
}

#[test]
fn legacy_frame_canonical_binding_omits_the_absent_recipient() {
    let binding: SecretBinding = serde_json::from_value(fixture()).unwrap();
    let bytes = serde_json::to_vec(&binding).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), fixture());
    let event = sign_secret_event(&key(1), false, &binding.manager, &bytes, "", NOW).unwrap();
    assert!(SecretFrame::Request { binding, event }.verify(NOW).is_ok());
}

#[test]
fn a_signature_cannot_admit_the_worker_or_manager_as_the_scoped_recipient() {
    for signer in [1, 2] {
        let mut binding = scoped();
        binding.recipient.as_mut().unwrap().key = public_key(&key(signer)).unwrap();
        let bytes = serde_json::to_vec(&binding).unwrap();
        let event =
            sign_secret_event(&key(signer), false, &binding.manager, &bytes, "", NOW).unwrap();
        assert!(SecretFrame::Request { binding, event }.verify(NOW).is_err());
    }
}
