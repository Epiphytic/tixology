use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::{
    CLOCK_WINDOW, CredentialMechanism, Error, FederatedEvidence, MAX_HEADER_BYTES, Verified,
    framed_hash, valid_nonce,
};

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_KEYS: usize = 16;

#[derive(Clone)]
pub struct JwtConfig {
    issuer: String,
    pub(crate) audience: String,
    pub(crate) keys: BTreeMap<String, VerifyingKey>,
    max_token_lifetime_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    audience: String,
    jwks: Jwks,
    #[serde(default = "default_token_lifetime")]
    max_token_lifetime_seconds: i64,
}

pub(crate) fn default_token_lifetime() -> i64 {
    3600
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<PinnedKey>,
}

#[derive(Deserialize)]
struct PinnedKey {
    kid: String,
    kty: String,
    crv: String,
    x: String,
    y: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
}

impl JwtConfig {
    /// Load the issuer, resource audience, and pinned public keys. The verifier
    /// never discovers keys from the network or from access-token headers.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        if json.len() > MAX_CONFIG_BYTES {
            return Err(Error::JwtConfig);
        }
        let config: Config = serde_json::from_str(json).map_err(|_| Error::JwtConfig)?;
        if !valid_identifier(&config.issuer, 1024)
            || !valid_identifier(&config.audience, 1024)
            || !(1..=86_400).contains(&config.max_token_lifetime_seconds)
            || !(1..=MAX_KEYS).contains(&config.jwks.keys.len())
        {
            return Err(Error::JwtConfig);
        }
        let mut keys = BTreeMap::new();
        for key in config.jwks.keys {
            if !valid_identifier(&key.kid, 128)
                || key.alg.as_deref().is_some_and(|alg| alg != "ES256")
                || key.usage.as_deref().is_some_and(|usage| usage != "sig")
                || key.key_ops.as_deref().is_some_and(|ops| ops != ["verify"])
            {
                return Err(Error::JwtConfig);
            }
            let verifying =
                public_key(&key.kty, &key.crv, &key.x, &key.y).ok_or(Error::JwtConfig)?;
            if keys.insert(key.kid, verifying).is_some() {
                return Err(Error::JwtConfig);
            }
        }
        Ok(Self {
            issuer: config.issuer,
            audience: config.audience,
            keys,
            max_token_lifetime_seconds: config.max_token_lifetime_seconds,
        })
    }
}

pub(crate) fn valid_identifier(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

pub(crate) fn public_key(kty: &str, crv: &str, x: &str, y: &str) -> Option<VerifyingKey> {
    if kty != "EC" || crv != "P-256" || x.len() != 43 || y.len() != 43 {
        return None;
    }
    let mut point = [0; 65];
    point[0] = 4; // Uncompressed SEC1 point.
    BASE64URL.decode_slice(x, &mut point[1..33]).ok()?;
    BASE64URL.decode_slice(y, &mut point[33..65]).ok()?;
    VerifyingKey::from_sec1_bytes(&point).ok()
}

pub(crate) struct Compact<'a> {
    signed: &'a str,
    pub(crate) header: &'a str,
    pub(crate) payload: &'a str,
    signature: &'a str,
}

impl<'a> Compact<'a> {
    pub(crate) fn parse(value: &'a str) -> Option<Self> {
        if value.len() > MAX_HEADER_BYTES {
            return None;
        }
        let (signed, signature) = value.rsplit_once('.')?;
        let (header, payload) = signed.split_once('.')?;
        if header.is_empty() || payload.is_empty() || payload.contains('.') || signature.len() != 86
        {
            return None;
        }
        Some(Self {
            signed,
            header,
            payload,
            signature,
        })
    }

    pub(crate) fn verify(&self, key: &VerifyingKey) -> Option<()> {
        let mut raw = [0; 64];
        BASE64URL.decode_slice(self.signature, &mut raw).ok()?;
        let signature = Signature::from_slice(&raw).ok()?;
        key.verify(self.signed.as_bytes(), &signature).ok()
    }
}

pub(crate) fn decode<T: DeserializeOwned>(input: &str) -> Option<T> {
    serde_json::from_slice(&BASE64URL.decode(input).ok()?).ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessHeader {
    typ: String,
    alg: String,
    kid: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

impl Audience {
    pub(crate) fn includes(&self, audience: &str) -> bool {
        match self {
            Self::Single(value) => value == audience,
            Self::Multiple(values) => values.iter().any(|value| value == audience),
        }
    }
}

#[derive(Deserialize)]
struct AccessClaims {
    iss: String,
    aud: Audience,
    sub: String,
    iat: i64,
    exp: i64,
    #[serde(default, deserialize_with = "optional_claim")]
    nbf: Option<i64>,
    #[serde(default, deserialize_with = "optional_claim")]
    cnf: Option<Confirmation>,
}

pub(crate) fn optional_claim<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    jkt: String,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ProofHeader {
    typ: String,
    alg: String,
    jwk: PublicJwk,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PublicJwk {
    // This field order is the lexicographic order required for JWK thumbprints.
    crv: String,
    kty: String,
    x: String,
    y: String,
}

#[derive(Deserialize, serde::Serialize)]
struct ProofClaims<'a> {
    htm: std::borrow::Cow<'a, str>,
    htu: std::borrow::Cow<'a, str>,
    iat: i64,
    jti: std::borrow::Cow<'a, str>,
    ath: String,
    target: std::borrow::Cow<'a, str>,
    body_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce: Option<std::borrow::Cow<'a, str>>,
}

/// Map one exact issuer and subject to a project-local principal.
pub fn jwt_principal(issuer: &str, subject: &str, project: &str) -> String {
    framed_hash(
        "jwt",
        b"tixology/jwt-principal/v1",
        &[issuer, subject, project],
    )
}

/// Authenticate NIP-98 or a JWT authorization header with its optional DPoP
/// proof. Hosts classify routes before calling and use the returned replay ID
/// and inclusive deadline for mutations.
#[allow(clippy::too_many_arguments)]
pub fn verify_http(
    header: &str,
    proof: Option<&str>,
    config: Option<&JwtConfig>,
    project: &str,
    url: &str,
    method: &str,
    body: &[u8],
    now: i64,
    read_only: bool,
) -> Result<Verified, Error> {
    authenticate_http(header, proof, config, project, url, method, now, read_only)?
        .finish(body, now)
}

/// Authenticate an HTTP credential and defer verification of its body binding.
#[allow(clippy::too_many_arguments)]
pub fn authenticate_http(
    header: &str,
    proof: Option<&str>,
    config: Option<&JwtConfig>,
    project: &str,
    url: &str,
    method: &str,
    now: i64,
    read_only: bool,
) -> Result<crate::PendingVerification, Error> {
    if header.len() > MAX_HEADER_BYTES {
        return Err(Error::Header);
    }
    let (scheme, token) = header.split_once(' ').ok_or(Error::Header)?;
    if scheme.eq_ignore_ascii_case("Nostr") {
        if proof.is_some() {
            return Err(Error::Header);
        }
        return crate::authenticate_nostr(header, url, method, now);
    }
    let token = token.trim_start_matches(' ');
    let config = config.ok_or(Error::Jwt)?;
    verify_access(
        scheme,
        token,
        proof,
        &config.issuer,
        &config.audience,
        &config.keys,
        config.max_token_lifetime_seconds,
        project,
        url,
        method,
        now,
        read_only,
        None,
    )
}

pub(crate) fn access_key_id(token: &str) -> Result<String, Error> {
    let compact = Compact::parse(token).ok_or(Error::Jwt)?;
    let header: AccessHeader = decode(compact.header).ok_or(Error::Jwt)?;
    if header.alg != "ES256" || header.typ != "at+jwt" || !valid_identifier(&header.kid, 128) {
        return Err(Error::Jwt);
    }
    Ok(header.kid)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_access(
    scheme: &str,
    token: &str,
    proof: Option<&str>,
    issuer: &str,
    audience: &str,
    keys: &BTreeMap<String, VerifyingKey>,
    max_token_lifetime_seconds: i64,
    project: &str,
    url: &str,
    method: &str,
    now: i64,
    read_only: bool,
    group_claims: Option<&[String]>,
) -> Result<crate::PendingVerification, Error> {
    let compact = Compact::parse(token).ok_or(Error::Jwt)?;
    let key = keys.get(&access_key_id(token)?).ok_or(Error::Jwt)?;
    compact.verify(key).ok_or(Error::Jwt)?;
    let claims: AccessClaims = decode(compact.payload).ok_or(Error::Jwt)?;
    if claims.iss != issuer
        || !claims.aud.includes(audience)
        || !valid_identifier(&claims.sub, 1024)
        || now < 0
        || claims.iat < 0
        || claims.iat > now.saturating_add(CLOCK_WINDOW)
        || claims.exp <= now
        || claims.exp <= claims.iat
        || claims.exp - claims.iat > max_token_lifetime_seconds
        || claims.nbf.is_some_and(|nbf| {
            nbf < 0 || nbf >= claims.exp || nbf > now.saturating_add(CLOCK_WINDOW)
        })
    {
        return Err(Error::Jwt);
    }

    let principal = jwt_principal(&claims.iss, &claims.sub, project);
    let mut valid_until = claims.exp - 1;
    let (mechanism, event_id, body_binding) = match (claims.cnf, proof) {
        (None, None) if scheme.eq_ignore_ascii_case("Bearer") && read_only => (
            if group_claims.is_some() {
                CredentialMechanism::OidcBearer
            } else {
                CredentialMechanism::JwtBearer
            },
            framed_hash("jwt", b"tixology/jwt-bearer/v1", &[&principal, token]),
            crate::BodyBinding::Independent,
        ),
        (Some(confirmation), Some(proof)) if scheme.eq_ignore_ascii_case("DPoP") => {
            let request = ProofRequest { url, method, token };
            let (jti, deadline, digest) = request.verify(proof, &confirmation.jkt, now)?;
            valid_until = valid_until.min(deadline);
            (
                if group_claims.is_some() {
                    CredentialMechanism::OidcDpop
                } else {
                    CredentialMechanism::JwtDpop
                },
                framed_hash(
                    "jwt",
                    b"tixology/jwt-dpop/v1",
                    &[&claims.iss, &principal, &jti],
                ),
                crate::BodyBinding::Digest(digest, Error::Dpop),
            )
        }
        _ => return Err(Error::Dpop),
    };
    Ok(crate::PendingVerification {
        verified: Verified {
            principal,
            event_id,
            valid_until,
            evidence: group_claims.map(|names| FederatedEvidence::Oidc {
                issuer: issuer.to_owned(),
                audience: audience.to_owned(),
                claims: signed_groups(compact.payload, names),
            }),
            mechanism,
            credential_expires_at: Some(claims.exp),
            jwt_expires_at: Some(claims.exp),
        },
        body_binding,
    })
}

fn signed_groups(payload: &str, names: &[String]) -> BTreeMap<String, Vec<String>> {
    use serde::de::{MapAccess, Visitor};
    use serde_json::Value;
    use std::{collections::BTreeSet, fmt};

    struct GroupClaims<'a>(&'a [String]);

    impl<'de> Visitor<'de> for GroupClaims<'_> {
        type Value = BTreeMap<String, Vec<String>>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object of access token claims")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut seen = BTreeSet::new();
            let mut groups = BTreeMap::new();
            while let Some(name) = map.next_key::<String>()? {
                if !self.0.contains(&name) {
                    map.next_value::<serde::de::IgnoredAny>()?;
                    continue;
                }
                let value = map.next_value::<Value>()?;
                if !seen.insert(name.clone()) {
                    groups.remove(&name);
                    continue;
                }
                if let Ok(values) = serde_json::from_value::<Vec<String>>(value)
                    && values.len() <= 256
                    && values.iter().all(|value| valid_identifier(value, 512))
                {
                    groups.insert(name, values);
                }
            }
            if groups.values().map(Vec::len).sum::<usize>() > 256 {
                groups.clear();
            }
            Ok(groups)
        }
    }

    if names.is_empty() {
        return BTreeMap::new();
    }
    let Ok(payload) = BASE64URL.decode(payload) else {
        return BTreeMap::new();
    };
    let mut decoder = serde_json::Deserializer::from_slice(&payload);
    decoder
        .deserialize_map(GroupClaims(names))
        .unwrap_or_default()
}

struct ProofRequest<'a> {
    url: &'a str,
    method: &'a str,
    token: &'a str,
}

impl ProofRequest<'_> {
    fn claims<'a>(&'a self, iat: i64, jti: &'a str, body_sha256: String) -> ProofClaims<'a> {
        ProofClaims {
            htm: self.method.into(),
            htu: self
                .url
                .split_once('?')
                .map_or(self.url, |(path, _)| path)
                .into(),
            iat,
            jti: jti.into(),
            ath: BASE64URL.encode(Sha256::digest(self.token)),
            target: self.url.into(),
            body_sha256,
            nonce: None,
        }
    }

    fn verify(
        &self,
        proof: &str,
        thumbprint: &str,
        now: i64,
    ) -> Result<(String, i64, [u8; 32]), Error> {
        let compact = Compact::parse(proof).ok_or(Error::Dpop)?;
        let header: ProofHeader = decode(compact.header).ok_or(Error::Dpop)?;
        if header.typ != "dpop+jwt" || header.alg != "ES256" {
            return Err(Error::Dpop);
        }
        let jwk = &header.jwk;
        let key = public_key(&jwk.kty, &jwk.crv, &jwk.x, &jwk.y).ok_or(Error::Dpop)?;
        let canonical = serde_json::to_vec(jwk).map_err(|_| Error::Dpop)?;
        if BASE64URL.encode(Sha256::digest(canonical)) != thumbprint {
            return Err(Error::Dpop);
        }
        compact.verify(&key).ok_or(Error::Dpop)?;

        // Parse the payload as owned strings so JSON escapes have the same
        // semantics as literal text. Return only the validated replay ID.
        let payload = BASE64URL.decode(compact.payload).map_err(|_| Error::Dpop)?;
        let claims: ProofClaims<'_> = serde_json::from_slice(&payload).map_err(|_| Error::Dpop)?;
        let deadline = crate::event_expiry(claims.iat).map_err(|_| Error::Dpop)?;
        if claims.iat.abs_diff(now) > CLOCK_WINDOW as u64 || !valid_nonce(&claims.jti) {
            return Err(Error::Dpop);
        }
        let digest = crate::event_hex::<32>(&claims.body_sha256).map_err(|_| Error::Dpop)?;
        let expected = self.claims(claims.iat, &claims.jti, claims.body_sha256.clone());
        if claims.htm != expected.htm
            || claims.htu != expected.htu
            || claims.ath != expected.ath
            || claims.target != expected.target
            || claims
                .nonce
                .as_deref()
                .is_some_and(|nonce| !valid_dpop_nonce(nonce))
        {
            return Err(Error::Dpop);
        }
        Ok((claims.jti.into_owned(), deadline, digest))
    }
}

fn valid_dpop_nonce(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value
            .bytes()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

/// Sign a compact ES256 DPoP proof for one exact request, including its query
/// and body. The caller supplies a fresh cryptographically random JTI.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_dpop(
    secret_hex: &str,
    token: &str,
    method: &str,
    url: &str,
    body: &[u8],
    now: i64,
    jti: &str,
) -> Result<String, Error> {
    sign_dpop_with_nonce(secret_hex, token, method, url, body, now, jti, None)
}

/// Sign a resource proof including an optional nonce supplied by that resource.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn sign_dpop_with_nonce(
    secret_hex: &str,
    token: &str,
    method: &str,
    url: &str,
    body: &[u8],
    now: i64,
    jti: &str,
    nonce: Option<&str>,
) -> Result<String, Error> {
    if Compact::parse(token).is_none()
        || url.len() > MAX_HEADER_BYTES
        || url.contains('#')
        || !valid_identifier(method, 64)
    {
        return Err(Error::Dpop);
    }
    let request = ProofRequest { url, method, token };
    let mut claims = request.claims(now, jti, hex::encode(Sha256::digest(body)));
    claims.nonce = nonce.map(Into::into);
    sign_proof(secret_hex, now, jti, nonce, &claims)
}

/// Sign a DPoP proof for an authorization server's token endpoint.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_token_endpoint_dpop(
    secret_hex: &str,
    htu: &str,
    now: i64,
    jti: &str,
    nonce: Option<&str>,
) -> Result<String, Error> {
    if htu.len() > MAX_HEADER_BYTES
        || htu.contains('#')
        || htu
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || byte == b'\\')
    {
        return Err(Error::Dpop);
    }
    let url = url::Url::parse(htu).map_err(|_| Error::Dpop)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(Error::Dpop);
    }
    #[derive(serde::Serialize)]
    struct TokenProofClaims<'a> {
        htm: &'a str,
        htu: &'a str,
        iat: i64,
        jti: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        nonce: Option<&'a str>,
    }
    let htu = htu.split_once('?').map_or(htu, |(url, _)| url);
    let claims = TokenProofClaims {
        htm: "POST",
        htu,
        iat: now,
        jti,
        nonce,
    };
    sign_proof(secret_hex, now, jti, nonce, &claims)
}

#[cfg(not(target_arch = "wasm32"))]
fn sign_proof(
    secret_hex: &str,
    now: i64,
    jti: &str,
    nonce: Option<&str>,
    claims: &impl serde::Serialize,
) -> Result<String, Error> {
    use p256::ecdsa::{SigningKey, signature::Signer};
    use zeroize::Zeroizing;

    if !valid_nonce(jti)
        || crate::event_expiry(now).is_err()
        || nonce.is_some_and(|value| !valid_dpop_nonce(value))
    {
        return Err(Error::Dpop);
    }
    let mut secret = Zeroizing::new([0; 32]);
    hex::decode_to_slice(secret_hex, secret.as_mut()).map_err(|_| Error::DpopSecretKey)?;
    let key = SigningKey::from_slice(secret.as_ref()).map_err(|_| Error::DpopSecretKey)?;
    let point = key.verifying_key().to_encoded_point(false);
    let header = ProofHeader {
        typ: "dpop+jwt".into(),
        alg: "ES256".into(),
        jwk: PublicJwk {
            crv: "P-256".into(),
            kty: "EC".into(),
            x: BASE64URL.encode(point.x().ok_or(Error::DpopSecretKey)?),
            y: BASE64URL.encode(point.y().ok_or(Error::DpopSecretKey)?),
        },
    };
    let message = format!(
        "{}.{}",
        BASE64URL.encode(serde_json::to_vec(&header).map_err(|_| Error::Dpop)?),
        BASE64URL.encode(serde_json::to_vec(claims).map_err(|_| Error::Dpop)?),
    );
    let signature: Signature = key.sign(message.as_bytes());
    let proof = format!("{message}.{}", BASE64URL.encode(signature.to_bytes()));
    if proof.len() > MAX_HEADER_BYTES {
        return Err(Error::Dpop);
    }
    Ok(proof)
}
