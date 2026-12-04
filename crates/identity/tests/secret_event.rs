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
