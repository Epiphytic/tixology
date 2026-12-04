use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use tixology_identity::{CredentialMechanism, FederatedConfig, FederatedEvidence, TrustCache};

const NOW: i64 = 1000;
const SPIFFE: &str = "spiffe://example.org/agents/w17";

fn signing_key(number: u8) -> SigningKey {
    let mut bytes = [0; 32];
    bytes[31] = number;
    SigningKey::from_slice(&bytes).unwrap()
}

fn jwk(number: u8, usage: &str) -> Value {
    let point = signing_key(number).verifying_key().to_encoded_point(false);
    json!({"kid":format!("key-{number}"),"use":usage,"kty":"EC","crv":"P-256",
        "x":B64.encode(point.x().unwrap()),"y":B64.encode(point.y().unwrap())})
}

fn token(key: u8, header: Value, claims: Value) -> String {
    let input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let signature: Signature = signing_key(key).sign(input.as_bytes());
    format!("Bearer {input}.{}", B64.encode(signature.to_bytes()))
}

fn configuration() -> Value {
    json!({"profiles":{
        "teams":{"kind":"oidc","issuer":"https://issuer.example","audience":"api",
                 "discovery_url":"https://issuer.example/.well-known/openid-configuration",
                 "jwks_origin":"https://keys.example"},
        "workload":{"kind":"jwt_svid","trust_domain":"example.org","audience":"svid",
                    "jwks":{"keys":[jwk(1, "jwt-svid"), {"use":"x509-svid","kty":"RSA","x5c":["irrelevant"]}]}}
    }})
}

#[test]
fn workload_bearer_enforces_audience_domain_type_and_exclusive_expiry() {
    let config = FederatedConfig::from_json(&configuration().to_string()).unwrap();
    let profile = config.profile("workload").unwrap();
    let claims = json!({"sub":SPIFFE,"aud":["svid"],"exp":NOW + 5});
    let header = json!({"alg":"ES256","kid":"key-1","typ":"JWT"});
    let verified = profile
        .verify_http(
            None,
            &token(1, header.clone(), claims.clone()),
            None,
            "alpha",
            "https://api.example",
            "GET",
            b"",
            NOW,
            true,
        )
        .unwrap();
    assert_eq!(verified.mechanism, CredentialMechanism::JwtSvid);
    assert_eq!(verified.credential_expires_at, Some(NOW + 5));
    assert_eq!(
        verified.principal,
        tixology_identity::spiffe_principal(SPIFFE, "alpha").unwrap()
    );
    assert_eq!(
        verified.evidence,
        Some(FederatedEvidence::Spiffe { id: SPIFFE.into() })
    );

    for (key, invalid_header, invalid_claims, time, read) in [
        (1, header.clone(), claims.clone(), NOW, false),
        (1, header.clone(), claims.clone(), NOW + 5, true),
        (2, header.clone(), claims.clone(), NOW, true),
        (
            1,
            json!({"alg":"ES256","typ":"at+jwt","kid":"key-1"}),
            claims.clone(),
            NOW,
            true,
        ),
        (
            1,
            json!({"alg":"ES256","kid":"key-1","jku":"https://outside.example/keys"}),
            claims.clone(),
            NOW,
            true,
        ),
        (
            1,
            header.clone(),
            json!({"sub":"spiffe://other.example/agents/w17","aud":"svid","exp":NOW+5}),
            NOW,
            true,
        ),
        (
            1,
            header.clone(),
            json!({"sub":SPIFFE,"aud":"api","exp":NOW+5}),
            NOW,
            true,
        ),
    ] {
        assert!(
            profile
                .verify_http(
                    None,
                    &token(key, invalid_header, invalid_claims),
                    None,
                    "alpha",
                    "https://api.example",
                    "GET",
                    b"",
                    time,
                    read
                )
                .is_err()
        );
    }
}

#[test]
fn exact_oidc_discovery_and_typed_claims_survive_key_rotation() {
    let mut profiles = configuration();
    profiles["profiles"]["teams"]["group_claims"] = json!(["groups"]);
    let config = FederatedConfig::from_json(&profiles.to_string()).unwrap();
    let profile = config.profile("teams").unwrap();
    let metadata = |issuer, url| json!({"issuer":issuer,"jwks_uri":url}).to_string();
    assert_eq!(
        profile
            .discovery_jwks_url(&metadata(
                "https://issuer.example",
                "https://keys.example/jwks"
            ))
            .unwrap(),
        "https://keys.example/jwks"
    );
    for (issuer, url) in [
        ("https://issuer.example/", "https://keys.example/jwks"),
        ("https://issuer.example", "http://keys.example/jwks"),
        ("https://issuer.example", "https://keys.example.evil/jwks"),
        ("https://issuer.example", "https://user@keys.example/jwks"),
    ] {
        assert!(profile.discovery_jwks_url(&metadata(issuer, url)).is_err());
    }
    let first = profile
        .trust_keys(&json!({"keys":[jwk(2,"sig")]}).to_string())
        .unwrap();
    let second = profile
        .trust_keys(&json!({"keys":[jwk(3,"sig")]}).to_string())
        .unwrap();
    let empty = profile.trust_keys(r#"{"keys":[]}"#).unwrap();
    let claims = json!({"iss":"https://issuer.example","sub":"alice","aud":"api",
        "iat":NOW-1,"exp":NOW+10,"groups":["workers"],"unrelated":["hidden"]});
    let verify = |key, keys: &_, claims| {
        profile.verify_http(
            Some(keys),
            &token(
                key,
                json!({"alg":"ES256","typ":"at+jwt","kid":format!("key-{key}")}),
                claims,
            ),
            None,
            "alpha",
            "https://api.example",
            "GET",
            b"",
            NOW,
            true,
        )
    };
    let before = verify(2, &first, claims.clone()).unwrap();
    let after = verify(3, &second, claims.clone()).unwrap();
    assert_eq!(before.principal, after.principal);
    let expected = FederatedEvidence::Oidc {
        issuer: "https://issuer.example".into(),
        audience: "api".into(),
        claims: [("groups".into(), vec!["workers".into()])].into(),
    };
    assert_eq!(before.evidence, Some(expected));
    assert!(verify(2, &second, claims.clone()).is_err());
    assert!(verify(3, &empty, claims.clone()).is_err());
    let mut malformed = claims;
    malformed["groups"] = json!("workers");
    let evidence = verify(3, &second, malformed).unwrap().evidence;
    assert!(matches!(evidence, Some(FederatedEvidence::Oidc { claims, .. }) if claims.is_empty()));
}

#[test]
fn cache_coalesces_refreshes_and_does_not_extend_stale_keys_on_failure() {
    let mut cache = TrustCache::default();
    assert!(cache.begin_refresh(NOW));
    assert!(!cache.begin_refresh(NOW + 1));
    cache.replace(NOW, "first");
    let matches = |value: &&str, kid: &str| *value == kid;
    assert_eq!(
        cache.lookup(NOW + 1, Some("first"), matches),
        Some(&"first")
    );
    assert!(cache.lookup(NOW + 1, Some("unknown"), matches).is_none());
    assert!(!cache.begin_refresh(NOW + 9));
    assert!(cache.begin_refresh(NOW + 10));
    cache.finish_failed();
    assert!(cache.lookup(NOW + 299, Some("first"), matches).is_some());
    assert!(cache.lookup(NOW + 300, Some("first"), matches).is_none());
}

#[test]
fn legacy_profile_and_federated_workloads_cannot_share_audience_or_keys() {
    use tixology_identity::JwtConfig;

    let config = FederatedConfig::from_json(&configuration().to_string()).unwrap();
    let legacy = |audience, key| {
        JwtConfig::from_json(
            &json!({"issuer":"https://legacy.example", "audience":audience,
                    "jwks":{"keys":[jwk(key, "sig")]}})
            .to_string(),
        )
        .unwrap()
    };
    assert!(config.validate_legacy(&legacy("legacy", 4)).is_ok());
    assert!(config.validate_legacy(&legacy("svid", 4)).is_err());
    assert!(config.validate_legacy(&legacy("legacy", 1)).is_err());

    assert!(config.validate_legacy(&legacy("api", 4)).is_err());
    let mut pinned = configuration();
    let teams = pinned["profiles"]["teams"].as_object_mut().unwrap();
    teams.remove("discovery_url");
    teams.remove("jwks_origin");
    teams.insert("jwks".into(), json!({"keys":[jwk(4, "sig")]}));
    let pinned = FederatedConfig::from_json(&pinned.to_string()).unwrap();
    assert!(pinned.validate_legacy(&legacy("legacy", 4)).is_err());

    let profile = config.profile("teams").unwrap();
    let snapshot = profile
        .trust_keys(&json!({"keys":[jwk(4, "sig")]}).to_string())
        .unwrap();
    assert!(snapshot.overlaps_legacy(&legacy("legacy", 4)));
    assert!(!snapshot.overlaps_legacy(&legacy("legacy", 5)));
}

#[test]
fn abandoned_refresh_releases_its_slot_at_the_retry_deadline() {
    let mut cache = TrustCache::<String>::default();
    assert!(cache.begin_refresh(NOW));
    assert!(!cache.begin_refresh(NOW + 9));
    assert!(cache.begin_refresh(NOW + 10));
}

#[test]
fn rejects_reserved_group_claims_and_bundle_entries_without_key_id() {
    let mut config = configuration();
    config["profiles"]["teams"]["group_claims"] = json!(["aud"]);
    assert!(FederatedConfig::from_json(&config.to_string()).is_err());
    config["profiles"]["teams"]["group_claims"] = json!(["groups"]);
    config["profiles"]["workload"]["jwks"]["keys"][0]
        .as_object_mut()
        .unwrap()
        .remove("kid");
    assert!(FederatedConfig::from_json(&config.to_string()).is_err());
}

#[test]
fn detects_signing_key_sharing_between_discovered_sources() {
    let mut config = configuration();
    let spiffe = config["profiles"]["workload"].as_object_mut().unwrap();
    spiffe.remove("jwks");
    spiffe.insert("bundle_url".into(), json!("https://spire.example/bundle"));
    let config = FederatedConfig::from_json(&config.to_string()).unwrap();
    let oidc = config
        .profile("teams")
        .unwrap()
        .trust_keys(&json!({"keys":[jwk(1, "sig")]}).to_string())
        .unwrap();
    let mut same_key = jwk(1, "jwt-svid");
    same_key["kid"] = json!("workload-key");
    let spiffe = config
        .profile("workload")
        .unwrap()
        .trust_keys(&json!({"keys":[same_key]}).to_string())
        .unwrap();
    assert!(oidc.overlaps(&spiffe));
}
