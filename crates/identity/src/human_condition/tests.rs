use super::*;

#[test]
fn signed_condition_proves_opaque_approval_for_one_gate() {
    let secret = format!("{:064x}", 1);
    let authority = fixture_authority();
    let evidence = sign_condition(&secret, &authority, 70, 20).unwrap();
    let verified = verify_condition(&evidence, &authority, 25).unwrap();
    let mut consumed = std::collections::BTreeSet::new();
    assert!(consumed.insert(verified.replay_key()));
    let fresh_signature = sign_condition(&secret, &authority, 75, 23).unwrap();
    assert_eq!(
        verify_condition(&evidence, &authority, 72),
        Err(Error::Validity)
    );
    let verified = verify_condition(&fresh_signature, &authority, 72).unwrap();
    assert!(!consumed.insert(verified.replay_key()));
}

#[test]
fn strict_policy_rejects_cross_gate_altered_expired_and_superseded_proofs() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};

    let secret = format!("{:064x}", 1);
    let alternate = format!("{:064x}", 2);
    let authority = fixture_authority();
    let evidence = sign_condition(&secret, &authority, 70, 20).unwrap();
    let before = verify_condition(&evidence, &authority, 20).unwrap();
    assert_eq!(before.revision(), 4);
    assert_eq!(before.expires_at(), 70);
    assert_eq!(
        verify_condition(&evidence, &authority, 19),
        Err(Error::Validity)
    );
    assert_eq!(
        verify_condition(&evidence, &authority, 70),
        Err(Error::Validity)
    );
    assert_eq!(
        sign_condition(&secret, &authority, 101, 20),
        Err(Error::Validity)
    );
    for invalid in [
        Authority {
            condition: "4d".repeat(32),
            ..authority.clone()
        },
        Authority {
            audience: "5e".repeat(32),
            ..authority.clone()
        },
        Authority {
            challenge: "6f".repeat(32),
            ..authority.clone()
        },
        Authority {
            revision: 5,
            ..authority.clone()
        },
    ] {
        assert_eq!(verify_condition(&evidence, &invalid, 25), Err(Error::Scope));
    }
    let rotated = Authority {
        issuer: crate::public_key(&alternate).unwrap(),
        revision: 5,
        ..authority.clone()
    };
    assert_eq!(
        verify_condition(&evidence, &rotated, 25),
        Err(Error::Signature)
    );
    assert_eq!(
        sign_condition(&alternate, &authority, 70, 20),
        Err(Error::Scope)
    );
    let new = sign_condition(&alternate, &rotated, 70, 25).unwrap();
    assert_eq!(
        verify_condition(&new, &rotated, 25).unwrap().replay_key(),
        before.replay_key()
    );

    let mut envelope: Value = serde_json::from_slice(&evidence).unwrap();
    assert!(
        !envelope["signatures"][0]
            .as_object()
            .unwrap()
            .contains_key("keyid")
    );
    let mut payload: Value = serde_json::from_slice(
        &STANDARD
            .decode(envelope["payload"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        payload,
        json!({
            "_type":STATEMENT_TYPE,
            "subject":[{"name":"condition","digest":{"sha256":authority.condition}}],
            "predicateType":PREDICATE_TYPE,
            "predicate":{
                "audience":authority.audience,
                "challenge":authority.challenge,
                "revision":authority.revision,
                "issued_at":20,
                "expires_at":70,
                "outcome":"satisfied"
            }
        })
    );
    payload["predicate"]["expires_at"] = json!(90);
    envelope["payload"] = json!(STANDARD.encode(serde_json::to_vec(&payload).unwrap()));
    assert_eq!(
        verify_condition(&serde_json::to_vec(&envelope).unwrap(), &authority, 25),
        Err(Error::Signature)
    );
}

#[test]
fn trusted_configuration_debug_redacts_opaque_handles() {
    let authority = fixture_authority();
    let diagnostic = format!("{authority:?}");
    for handle in [
        &authority.condition,
        &authority.audience,
        &authority.challenge,
    ] {
        assert!(!diagnostic.contains(handle));
    }
}

fn fixture_authority() -> Authority {
    Authority {
        condition: "1a".repeat(32),
        audience: "2b".repeat(32),
        challenge: "3c".repeat(32),
        issuer: crate::public_key(&format!("{:064x}", 1)).unwrap(),
        revision: 4,
        valid_from: 10,
        valid_until: 100,
    }
}

#[test]
fn rejects_invalid_authority_and_keeps_replay_keys_scoped() {
    let secret = format!("{:064x}", 1);
    let authority = fixture_authority();
    let proof = sign_condition(&secret, &authority, 70, 20).unwrap();
    for invalid in [
        Authority {
            revision: 0,
            ..authority.clone()
        },
        Authority {
            condition: authority.condition.to_ascii_uppercase(),
            ..authority.clone()
        },
        Authority {
            audience: "aa".into(),
            ..authority.clone()
        },
    ] {
        assert_eq!(verify_condition(&proof, &invalid, 25), Err(Error::Scope));
    }
    let impossible = Authority {
        valid_until: 9,
        ..authority.clone()
    };
    assert_eq!(
        verify_condition(&proof, &impossible, 25),
        Err(Error::Validity)
    );

    let original = verify_condition(&proof, &authority, 25)
        .unwrap()
        .replay_key();
    for other in [
        Authority {
            condition: "4a".repeat(32),
            ..authority.clone()
        },
        Authority {
            audience: "5b".repeat(32),
            ..authority.clone()
        },
        Authority {
            challenge: "6c".repeat(32),
            ..authority.clone()
        },
    ] {
        let proof = sign_condition(&secret, &other, 70, 20).unwrap();
        assert_ne!(
            verify_condition(&proof, &other, 25).unwrap().replay_key(),
            original
        );
    }
}

#[test]
fn signed_wrong_statement_and_malformed_envelopes_are_rejected() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};

    let secret = format!("{:064x}", 1);
    let key = crate::signing_key(&secret).unwrap();
    let authority = fixture_authority();
    let proof = sign_condition(&secret, &authority, 70, 20).unwrap();
    let mut envelope: Value = serde_json::from_slice(&proof).unwrap();
    let payload: Value = serde_json::from_slice(
        &STANDARD
            .decode(envelope["payload"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    for (pointer, value) in [
        ("/subject/0/name", json!("other")),
        ("/predicateType", json!("https://example.invalid/other")),
        (
            "/predicate",
            json!({ "private_text": "should not be accepted" }),
        ),
    ] {
        let mut wrong = payload.clone();
        let target = wrong.pointer_mut(pointer).unwrap();
        if pointer == "/predicate" {
            target["private_text"] = value["private_text"].clone();
        } else {
            *target = value;
        }
        let proof = crate::evidence::seal_payload(
            &serde_json::to_vec(&wrong).unwrap(),
            &key,
            None,
            &[5; 32],
        )
        .unwrap();
        assert_eq!(
            verify_condition(&proof, &authority, 25),
            Err(Error::Statement)
        );
    }
    let signature = envelope["signatures"][0].clone();
    envelope["signatures"]
        .as_array_mut()
        .unwrap()
        .push(signature);
    assert_eq!(
        verify_condition(&serde_json::to_vec(&envelope).unwrap(), &authority, 25),
        Err(Error::Envelope)
    );
    let oversized = vec![b' '; crate::evidence::MAX_ENVELOPE_BYTES + 1];
    assert_eq!(
        verify_condition(&oversized, &authority, 25),
        Err(Error::Envelope)
    );
}
