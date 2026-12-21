use super::*;

#[test]
fn signed_condition_proves_opaque_approval_for_one_gate() {
    let secret = format!("{:064x}", 1);
    let authority = Authority {
        condition: "1a".repeat(32),
        audience: "2b".repeat(32),
        challenge: "3c".repeat(32),
        issuer: crate::public_key(&secret).unwrap(),
        revision: 4,
        valid_from: 10,
        valid_until: 100,
    };
    let evidence = sign_condition(&secret, &authority, 70, 20).unwrap();
    let verified = verify_condition(&evidence, &authority, 25).unwrap();
    let mut consumed = std::collections::BTreeSet::new();
    assert!(consumed.insert(verified.replay_key()));
    let fresh_signature = sign_condition(&secret, &authority, 75, 23).unwrap();
    let verified = verify_condition(&fresh_signature, &authority, 25).unwrap();
    assert!(!consumed.insert(verified.replay_key()));
}

#[test]
fn strict_policy_rejects_cross_gate_altered_expired_and_superseded_proofs() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};

    let secret = format!("{:064x}", 1);
    let alternate = format!("{:064x}", 2);
    let authority = Authority {
        condition: "1a".repeat(32),
        audience: "2b".repeat(32),
        challenge: "3c".repeat(32),
        issuer: crate::public_key(&secret).unwrap(),
        revision: 4,
        valid_from: 10,
        valid_until: 100,
    };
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
