use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_turn_policy::{
    Generation, brief_content, canonical_json_bytes, parse_unique_json, verify_envelope,
};

fn make_envelope(payload: Value) -> Value {
    let wire = canonical_json_bytes(&payload).unwrap();
    let digest = hex::encode(Sha256::digest(&wire));
    json!({
        "payload": payload,
        "sha256": digest,
    })
}

fn valid_payload(generation: Value) -> Value {
    json!({
        "format": "execution-brief-v1",
        "project": "tixology",
        "generation": generation,
        "revision": 3,
        "task": {
            "id": "task-123",
            "document": {"title": "Sample café 🚀"},
        },
        "progress": {},
        "policy": {
            "ready": true,
            "requirements": [],
            "conflicts": [],
            "missing_permissions": [],
        },
        "input_revisions": {"pinned": 3},
        "rules": [],
        "references": [],
        "dependencies": [],
        "pending_changes": [],
        "workflow": {"role": "builder"},
        "state": null,
        "review": "pending",
        "blockers": null,
        "verification": null,
    })
}

#[test]
fn verifies_hex_and_int_generations_and_renders_canonical_brief() {
    let hex_gen = "a".repeat(64);
    let envelope = make_envelope(valid_payload(json!(hex_gen)));
    let wire = verify_envelope(
        &envelope,
        "tixology",
        "task-123",
        &Generation::Hex64(hex_gen.clone()),
        3,
    )
    .unwrap();
    let rendered = brief_content(envelope["sha256"].as_str().unwrap(), &wire).unwrap();
    assert!(rendered.starts_with("Tixology verified the execution brief below."));
    assert!(rendered.contains("Sample café 🚀"));
    assert!(rendered.contains(&format!(
        "\"sha256\":\"{}\"",
        envelope["sha256"].as_str().unwrap()
    )));

    let int_envelope = make_envelope(valid_payload(json!(42)));
    assert!(
        verify_envelope(
            &int_envelope,
            "tixology",
            "task-123",
            &Generation::PositiveInt(42),
            3
        )
        .is_ok()
    );
}

#[test]
fn rejects_tampered_digest_mismatched_identity_floats_and_duplicate_keys() {
    let hex_gen = "b".repeat(64);
    let mut envelope = make_envelope(valid_payload(json!(hex_gen)));
    envelope["sha256"] = json!("0".repeat(64));
    assert!(
        verify_envelope(
            &envelope,
            "tixology",
            "task-123",
            &Generation::Hex64(hex_gen.clone()),
            3
        )
        .is_err()
    );

    let valid = make_envelope(valid_payload(json!(hex_gen)));
    assert!(
        verify_envelope(
            &valid,
            "other-project",
            "task-123",
            &Generation::Hex64(hex_gen.clone()),
            3
        )
        .is_err()
    );
    assert!(
        verify_envelope(
            &valid,
            "tixology",
            "task-123",
            &Generation::Hex64(hex_gen.clone()),
            4
        )
        .is_err()
    );

    let mut float_payload = valid_payload(json!(hex_gen));
    float_payload["progress"] = json!({"ratio": 1.5});
    assert!(canonical_json_bytes(&float_payload).is_err());

    let mut huge_int_payload = valid_payload(json!(hex_gen));
    huge_int_payload["progress"] = json!({"big": 9007199254740992i64});
    assert!(canonical_json_bytes(&huge_int_payload).is_err());

    assert!(parse_unique_json(r#"{"a":1,"a":2}"#).is_err());
}

#[test]
fn canonical_bytes_sort_keys_recursively_without_ascii_escaping() {
    let val = json!({"z": 1, "a": {"d": "é", "b": true}});
    let bytes = canonical_json_bytes(&val).unwrap();
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        r#"{"a":{"b":true,"d":"é"},"z":1}"#
    );
}
