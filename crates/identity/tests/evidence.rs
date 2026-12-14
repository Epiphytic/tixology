use serde_json::Value;
use tixology_identity::evidence::{Authority, Decision, Error, VoteSet, verify_decision};

const VECTOR: &str = include_str!("fixtures/decision-v1.json");

fn fixture() -> (Value, Authority, i64) {
    let vectors: Value = serde_json::from_str(VECTOR).unwrap();
    let authority = serde_json::from_value(vectors["authority"].clone()).unwrap();
    let now = vectors["now"].as_i64().unwrap();
    (vectors, authority, now)
}

#[test]
fn accepts_the_original_signed_bytes_and_rejects_substitution() {
    let (fixture, authority, now) = fixture();
    for case in fixture["vectors"].as_array().unwrap() {
        let bytes = serde_json::to_vec(&case["envelope"]).unwrap();
        let actual = verify_decision(&bytes, &authority, now);
        match case["name"].as_str().unwrap() {
            "valid" | "valid-original-bytes-and-hint" => {
                let verified = actual.unwrap();
                assert_eq!(verified.envelope_bytes(), bytes);
                assert_eq!(verified.vote().decision, Decision::Approve);
                assert_eq!(verified.signer(), authority.signer);
                assert!(!verified.payload_bytes().is_empty());
            }
            "substituted-payload" | "untrusted-issuer" => {
                assert_eq!(actual.unwrap_err(), Error::Signature)
            }
            "wrong-type" => assert_eq!(actual.unwrap_err(), Error::Envelope),
            "signed-wrong-subject" | "signed-wrong-scope" => {
                assert_eq!(actual.unwrap_err(), Error::Scope)
            }
            unknown => panic!("unhandled fixture {unknown}"),
        }
    }
}

#[test]
fn enforces_freshness_and_counts_distinct_authorized_signers() {
    let (fixture, authority, now) = fixture();
    let bytes = serde_json::to_vec(&fixture["vectors"][0]["envelope"]).unwrap();
    assert!(verify_decision(&bytes, &authority, 149).is_ok());
    assert_eq!(
        verify_decision(&bytes, &authority, 150).unwrap_err(),
        Error::Validity
    );
    assert_eq!(
        verify_decision(&bytes, &authority, now - 1).unwrap_err(),
        Error::Validity
    );
    let verified = verify_decision(&bytes, &authority, now).unwrap();
    let mut votes = VoteSet::new(authority.subject.clone(), authority.scope.context.clone());
    assert_eq!(votes.record(&verified, 150), Err(Error::Validity));
    votes.record(&verified, now).unwrap();
    let alternative = serde_json::to_vec(&fixture["vectors"][1]["envelope"]).unwrap();
    let resign = verify_decision(&alternative, &authority, now).unwrap();
    assert_eq!(votes.record(&resign, now), Err(Error::DuplicateVote));
    let mut another_context = authority.scope.context.clone();
    another_context.operation_id = "another-operation".into();
    let mut other = VoteSet::new(authority.subject, another_context);
    assert_eq!(other.record(&verified, now), Err(Error::Scope));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn scoped_signing_requires_matching_key_and_window() {
    use tixology_identity::{
        evidence::{DecisionVote, sign_decision},
        public_key,
    };

    let (_, mut authority, now) = fixture();
    let secret = format!("{:064x}", 1);
    let second = format!("{:064x}", 2);
    let mut vote = DecisionVote {
        decision: Decision::Reject,
        issued_at: now,
        expires_at: 151,
        receipt: "test-negative-decision".into(),
    };
    assert_eq!(
        sign_decision(&second, &authority, &vote, now),
        Err(Error::Scope)
    );
    vote.expires_at = authority.valid_until + 1;
    assert_eq!(
        sign_decision(&secret, &authority, &vote, now),
        Err(Error::Validity)
    );
    vote.expires_at = 151;
    let bytes = sign_decision(&secret, &authority, &vote, now).unwrap();
    let first = verify_decision(&bytes, &authority, now).unwrap();
    assert_eq!(first.vote(), &vote);
    let mut votes = VoteSet::new(authority.subject.clone(), authority.scope.context.clone());
    votes.record(&first, now).unwrap();
    authority.scope.grant = "other-grant".into();
    vote.receipt = "another-receipt".into();
    let reissue = sign_decision(&secret, &authority, &vote, now).unwrap();
    assert_eq!(
        votes.record(&verify_decision(&reissue, &authority, now).unwrap(), now),
        Err(Error::DuplicateVote)
    );
    authority.signer = public_key(&second).unwrap();
    let proof = sign_decision(&second, &authority, &vote, now).unwrap();
    votes
        .record(&verify_decision(&proof, &authority, now).unwrap(), now)
        .unwrap();
}

#[test]
fn rejects_duplicate_signature_entries_and_oversized_envelopes() {
    use tixology_identity::evidence::MAX_ENVELOPE_BYTES;

    let (fixture, authority, now) = fixture();
    let mut envelope = fixture["vectors"][0]["envelope"].clone();
    let signature = envelope["signatures"][0].clone();
    envelope["signatures"]
        .as_array_mut()
        .unwrap()
        .push(signature);
    let bytes = serde_json::to_vec(&envelope).unwrap();
    assert_eq!(
        verify_decision(&bytes, &authority, now).unwrap_err(),
        Error::Envelope
    );
    let mut bytes = serde_json::to_vec(&fixture["vectors"][0]["envelope"]).unwrap();
    bytes.resize(MAX_ENVELOPE_BYTES, b' ');
    assert!(verify_decision(&bytes, &authority, now).is_ok());
    bytes.push(b' ');
    assert_eq!(
        verify_decision(&bytes, &authority, now).unwrap_err(),
        Error::Envelope
    );
}
