use tixology_identity::{SecretEvent, sign_secret_event, verify_secret_event};

#[test]
fn relay_signature_cannot_be_reused_for_another_binding_or_recipient() {
    let secret = "01".repeat(32);
    let signer = tixology_identity::public_key(&secret).unwrap();
    let recipient = tixology_identity::public_key(&"02".repeat(32)).unwrap();
    let event: SecretEvent =
        sign_secret_event(&secret, false, &recipient, b"worker lease 1", "", 100).unwrap();
    assert!(
        verify_secret_event(
            &event,
            false,
            &signer,
            &recipient,
            b"worker lease 1",
            100,
            200
        )
        .is_ok()
    );
    assert!(
        verify_secret_event(
            &event,
            false,
            &signer,
            &recipient,
            b"worker lease 2",
            100,
            200
        )
        .is_err()
    );
    assert!(
        verify_secret_event(&event, false, &signer, &signer, b"worker lease 1", 100, 200).is_err()
    );
    assert!(
        verify_secret_event(
            &event,
            false,
            &signer,
            &recipient,
            b"worker lease 1",
            200,
            200
        )
        .is_err()
    );
}

#[test]
fn relay_frame_signature_verifies_the_transport_binding() {
    use tixology_identity::SecretFrame;
    let fixture = serde_json::json!({
        "deployment":"https://example.com/projects/p", "ticket":"t",
        "worker":tixology_identity::public_key(&"01".repeat(32)).unwrap(), "lease_generation":"g",
        "reference":"deploy", "manager":tixology_identity::public_key(&"02".repeat(32)).unwrap(),
        "checkout_generation":"c", "request_id":"r", "expires_at":200
    });
    let binding: tixology_identity::SecretBinding = serde_json::from_value(fixture).unwrap();
    let event = sign_secret_event(
        &"01".repeat(32),
        false,
        &binding.manager,
        &serde_json::to_vec(&binding).unwrap(),
        "",
        100,
    )
    .unwrap();
    let frame = SecretFrame::Request { binding, event };
    frame.verify(100).unwrap();
    let mut wire = serde_json::to_value(frame).unwrap();
    wire["binding"]["reference"] = "registry".into();
    let modified: SecretFrame = serde_json::from_value(wire).unwrap();
    assert!(modified.verify(100).is_err());
}

#[test]
fn rejects_a_delivery_with_unencrypted_content_even_when_signed() {
    use tixology_identity::{SecretBinding, SecretFrame};
    let binding: SecretBinding = serde_json::from_value(serde_json::json!({
        "deployment":"https://example.com/projects/p", "ticket":"t",
        "worker":tixology_identity::public_key(&"01".repeat(32)).unwrap(), "lease_generation":"g",
        "reference":"deploy", "manager":tixology_identity::public_key(&"02".repeat(32)).unwrap(),
        "checkout_generation":"c", "request_id":"r", "expires_at":200
    }))
    .unwrap();
    let bytes = serde_json::to_vec(&binding).unwrap();
    for invalid in ["plaintext", "Ag=="] {
        let event = sign_secret_event(
            &"02".repeat(32),
            true,
            &binding.worker,
            &bytes,
            invalid,
            100,
        )
        .unwrap();
        let frame = SecretFrame::Delivery {
            binding: binding.clone(),
            event,
            recipe_version: "v1".into(),
        };
        assert!(frame.verify(100).is_err());
    }
}
