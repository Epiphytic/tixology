use std::collections::{BTreeMap, BTreeSet};

use p256::ecdsa::VerifyingKey;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    CLOCK_WINDOW, CredentialMechanism, Error, FederatedEvidence, JwtConfig, MAX_HEADER_BYTES,
    Verified, framed_hash,
    jwt::{self, Audience, Compact, decode, default_token_lifetime, valid_identifier},
    spiffe::{spiffe_principal, spiffe_trust_domain, valid_trust_domain},
};

pub const MAX_TRUST_DOCUMENT_BYTES: usize = 64 * 1024;
pub const TRUST_FETCH_TIMEOUT_SECONDS: u64 = 5;
pub const TRUST_CACHE_MAX_AGE_SECONDS: i64 = 300;
pub const TRUST_REFRESH_INTERVAL_SECONDS: i64 = 10;
const MAX_PROFILES: usize = 16;
const MAX_KEYS: usize = 16;
const RESERVED_GROUP_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "iat",
    "nbf",
    "exp",
    "jti",
    "client_id",
    "cnf",
    "azp",
    "scope",
];

#[derive(Clone)]
pub struct FederatedConfig {
    profiles: BTreeMap<String, TrustProfile>,
}

#[derive(Clone)]
pub struct TrustProfile {
    kind: ProfileKind,
    audience: String,
    max_token_lifetime_seconds: i64,
    source: Option<TrustSource>,
    pinned: Option<TrustKeys>,
}

#[derive(Clone, PartialEq, Eq)]
enum ProfileKind {
    Oidc {
        issuer: String,
        group_claims: Vec<String>,
    },
    JwtSvid {
        trust_domain: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustSource {
    Oidc {
        discovery_url: String,
        jwks_origin: String,
    },
    SpiFFE {
        bundle_url: String,
    },
}

#[derive(Clone)]
pub struct TrustKeys {
    kind: ProfileKind,
    audience: String,
    source: Option<TrustSource>,
    keys: BTreeMap<String, VerifyingKey>,
}

impl TrustKeys {
    pub fn contains_key(&self, kid: &str) -> bool {
        self.keys.contains_key(kid)
    }

    /// Fingerprint the public key material independently of its label or use.
    pub fn key_fingerprints(&self) -> Vec<[u8; 32]> {
        self.keys
            .values()
            .map(|key| Sha256::digest(key.to_encoded_point(false).as_bytes()).into())
            .collect()
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.overlaps_keys(&other.keys)
    }

    pub fn overlaps_legacy(&self, legacy: &JwtConfig) -> bool {
        self.overlaps_keys(&legacy.keys)
    }

    fn overlaps_keys(&self, other: &BTreeMap<String, VerifyingKey>) -> bool {
        self.keys
            .values()
            .any(|key| other.values().any(|other| other == key))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    profiles: BTreeMap<String, ProfileConfig>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ProfileConfig {
    Oidc {
        issuer: String,
        audience: String,
        jwks: Option<Value>,
        discovery_url: Option<String>,
        jwks_origin: Option<String>,
        #[serde(default)]
        group_claims: Vec<String>,
        #[serde(default = "default_token_lifetime")]
        max_token_lifetime_seconds: i64,
    },
    JwtSvid {
        trust_domain: String,
        audience: String,
        jwks: Option<Value>,
        bundle_url: Option<String>,
        #[serde(default = "default_token_lifetime")]
        max_token_lifetime_seconds: i64,
    },
}

impl FederatedConfig {
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let config: Config = document(json)?;
        if !(1..=MAX_PROFILES).contains(&config.profiles.len()) {
            return Err(Error::TrustConfig);
        }
        let mut profiles: BTreeMap<String, TrustProfile> = BTreeMap::new();
        for (name, config) in config.profiles {
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                return Err(Error::TrustConfig);
            }
            let profile = TrustProfile::from_config(config)?;
            if profiles.values().any(|other| {
                profile.audience == other.audience
                    || match (&profile.pinned, &other.pinned) {
                        (Some(a), Some(b)) => a.overlaps(b),
                        _ => false,
                    }
            }) {
                return Err(Error::TrustConfig);
            }
            profiles.insert(name, profile);
        }
        Ok(Self { profiles })
    }

    pub fn profile(&self, name: &str) -> Option<&TrustProfile> {
        self.profiles.get(name)
    }

    /// Keep the original JWT verifier separate from every federated profile.
    pub fn validate_legacy(&self, legacy: &JwtConfig) -> Result<(), Error> {
        if self.profiles.values().any(|profile| {
            profile.audience == legacy.audience
                || profile
                    .pinned
                    .as_ref()
                    .is_some_and(|keys| keys.overlaps_legacy(legacy))
        }) {
            return Err(Error::TrustConfig);
        }
        Ok(())
    }

    /// Check a fetched snapshot against the other profiles' pinned key material.
    pub fn permits_snapshot(&self, selected: &str, snapshot: &TrustKeys) -> bool {
        self.profiles.iter().all(|(name, profile)| {
            name == selected
                || profile
                    .pinned
                    .as_ref()
                    .is_none_or(|other| !other.overlaps(snapshot))
        })
    }
}

impl TrustProfile {
    fn from_config(config: ProfileConfig) -> Result<Self, Error> {
        let (kind, audience, jwks, source, max_token_lifetime_seconds) = match config {
            ProfileConfig::Oidc {
                issuer,
                audience,
                jwks,
                discovery_url,
                jwks_origin,
                group_claims,
                max_token_lifetime_seconds,
            } => {
                let issuer_url = https_url(&issuer)?;
                if issuer_url.query().is_some()
                    || group_claims.len() > 16
                    || group_claims.iter().collect::<BTreeSet<_>>().len() != group_claims.len()
                    || group_claims.iter().any(|name| {
                        !valid_identifier(name, 512)
                            || RESERVED_GROUP_CLAIMS.contains(&name.as_str())
                    })
                {
                    return Err(Error::TrustConfig);
                }
                let source = match (jwks.is_some(), discovery_url, jwks_origin) {
                    (true, None, None) => None,
                    (false, Some(discovery_url), Some(jwks_origin)) => {
                        let discovery = https_url(&discovery_url)?;
                        let origin = https_url(&jwks_origin)?;
                        if discovery.origin() != issuer_url.origin()
                            || origin.path() != "/"
                            || origin.query().is_some()
                        {
                            return Err(Error::TrustConfig);
                        }
                        Some(TrustSource::Oidc {
                            discovery_url,
                            jwks_origin: origin.origin().ascii_serialization(),
                        })
                    }
                    _ => return Err(Error::TrustConfig),
                };
                (
                    ProfileKind::Oidc {
                        issuer,
                        group_claims,
                    },
                    audience,
                    jwks,
                    source,
                    max_token_lifetime_seconds,
                )
            }
            ProfileConfig::JwtSvid {
                trust_domain,
                audience,
                jwks,
                bundle_url,
                max_token_lifetime_seconds,
            } => {
                if !valid_trust_domain(&trust_domain) {
                    return Err(Error::TrustConfig);
                }
                let source = match (jwks.is_some(), bundle_url) {
                    (true, None) => None,
                    (false, Some(bundle_url)) => {
                        https_url(&bundle_url)?;
                        Some(TrustSource::SpiFFE { bundle_url })
                    }
                    _ => return Err(Error::TrustConfig),
                };
                (
                    ProfileKind::JwtSvid { trust_domain },
                    audience,
                    jwks,
                    source,
                    max_token_lifetime_seconds,
                )
            }
        };
        if !valid_identifier(&audience, 512) || !(1..=86_400).contains(&max_token_lifetime_seconds)
        {
            return Err(Error::TrustConfig);
        }
        let mut profile = Self {
            kind,
            audience,
            max_token_lifetime_seconds,
            source,
            pinned: None,
        };
        if let Some(jwks) = jwks {
            let keys = profile
                .parse_keys(serde_json::from_value(jwks).map_err(|_| Error::TrustConfig)?)?;
            if keys.keys.is_empty() {
                return Err(Error::TrustConfig);
            }
            profile.pinned = Some(keys);
        }
        Ok(profile)
    }

    pub fn source(&self) -> Option<&TrustSource> {
        self.source.as_ref()
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn discovery_jwks_url(&self, json: &str) -> Result<String, Error> {
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            jwks_uri: String,
        }
        let Some(TrustSource::Oidc { jwks_origin, .. }) = &self.source else {
            return Err(Error::TrustConfig);
        };
        let ProfileKind::Oidc { issuer, .. } = &self.kind else {
            return Err(Error::TrustConfig);
        };
        let discovery: Discovery = document(json)?;
        if &discovery.issuer != issuer || !same_https_origin(&discovery.jwks_uri, jwks_origin) {
            return Err(Error::TrustConfig);
        }
        Ok(discovery.jwks_uri)
    }

    /// Parse keys from an already fetched and origin-validated trust document.
    pub fn trust_keys(&self, json: &str) -> Result<TrustKeys, Error> {
        if self.source.is_none() {
            return Err(Error::TrustConfig);
        }
        self.parse_keys(document(json)?)
    }

    fn parse_keys(&self, document: KeyDocument) -> Result<TrustKeys, Error> {
        if document.keys.len() > MAX_KEYS {
            return Err(Error::TrustConfig);
        }
        let mut keys = BTreeMap::new();
        for key in document.keys {
            let appropriate_use = match self.kind {
                ProfileKind::Oidc { .. } => key.usage.as_deref().is_none_or(|value| value == "sig"),
                ProfileKind::JwtSvid { .. } => key.usage.as_deref() == Some("jwt-svid"),
            };
            if !appropriate_use
                || key.kty != "EC"
                || key.crv.as_deref() != Some("P-256")
                || key.alg.as_deref().is_some_and(|value| value != "ES256")
                || key
                    .key_ops
                    .as_ref()
                    .is_some_and(|value| value != &["verify"])
            {
                continue;
            }
            let kid = key.kid.unwrap_or_default();
            if !valid_identifier(&kid, 128) || key.d.is_some() {
                return Err(Error::TrustConfig);
            }
            let key = jwt::public_key(
                &key.kty,
                "P-256",
                key.x.as_deref().unwrap_or_default(),
                key.y.as_deref().unwrap_or_default(),
            )
            .ok_or(Error::TrustConfig)?;
            if keys.insert(kid, key).is_some() {
                return Err(Error::TrustConfig);
            }
        }
        Ok(TrustKeys {
            kind: self.kind.clone(),
            audience: self.audience.clone(),
            source: self.source.clone(),
            keys,
        })
    }

    /// Read an untrusted key hint from the selected token profile.
    pub fn token_key_id(&self, header: &str) -> Result<Option<String>, Error> {
        let (scheme, token) = authorization(header)?;
        match self.kind {
            ProfileKind::Oidc { .. }
                if scheme.eq_ignore_ascii_case("Bearer") || scheme.eq_ignore_ascii_case("DPoP") =>
            {
                Ok(Some(jwt::access_key_id(token)?))
            }
            ProfileKind::JwtSvid { .. } if scheme.eq_ignore_ascii_case("Bearer") => {
                let compact = Compact::parse(token).ok_or(Error::Svid)?;
                Ok(svid_header(&compact)?.kid)
            }
            _ => Err(Error::Header),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_http(
        &self,
        snapshot: Option<&TrustKeys>,
        header: &str,
        proof: Option<&str>,
        project: &str,
        url: &str,
        method: &str,
        body: &[u8],
        now: i64,
        read_only: bool,
    ) -> Result<Verified, Error> {
        self.authenticate_http(
            snapshot, header, proof, project, url, method, now, read_only,
        )?
        .finish(body, now)
    }

    /// Authenticate the configured profile before reading its request body.
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_http(
        &self,
        snapshot: Option<&TrustKeys>,
        header: &str,
        proof: Option<&str>,
        project: &str,
        url: &str,
        method: &str,
        now: i64,
        read_only: bool,
    ) -> Result<crate::PendingVerification, Error> {
        let keys = self
            .pinned
            .as_ref()
            .or(snapshot)
            .ok_or(Error::TrustConfig)?;
        if keys.kind != self.kind || keys.audience != self.audience || keys.source != self.source {
            return Err(Error::TrustConfig);
        }
        let (scheme, token) = authorization(header)?;
        match &self.kind {
            ProfileKind::Oidc {
                issuer,
                group_claims,
            } => jwt::verify_access(
                scheme,
                token,
                proof,
                issuer,
                &self.audience,
                &keys.keys,
                self.max_token_lifetime_seconds,
                project,
                url,
                method,
                now,
                read_only,
                Some(group_claims),
            ),
            ProfileKind::JwtSvid { trust_domain } => {
                if !scheme.eq_ignore_ascii_case("Bearer") || !read_only || proof.is_some() {
                    return Err(Error::Svid);
                }
                self.verify_svid(token, trust_domain, keys, project, now)
                    .map(crate::PendingVerification::from_transport)
            }
        }
    }

    fn verify_svid(
        &self,
        token: &str,
        trust_domain: &str,
        keys: &TrustKeys,
        project: &str,
        now: i64,
    ) -> Result<Verified, Error> {
        let compact = Compact::parse(token).ok_or(Error::Svid)?;
        let header = svid_header(&compact)?;
        let verified = match header.kid {
            Some(kid) => keys
                .keys
                .get(&kid)
                .and_then(|key| compact.verify(key))
                .is_some(),
            None => keys.keys.values().any(|key| compact.verify(key).is_some()),
        };
        if !verified {
            return Err(Error::Svid);
        }
        let claims: SvidClaims = decode(compact.payload).ok_or(Error::Svid)?;
        if spiffe_trust_domain(&claims.sub).map_err(|_| Error::Svid)? != trust_domain
            || !claims.aud.includes(&self.audience)
            || now < 0
            || claims.exp <= now
            || claims.exp - now > self.max_token_lifetime_seconds
            || claims.iat.is_some_and(|iat| {
                iat < 0
                    || iat >= claims.exp
                    || iat > now.saturating_add(CLOCK_WINDOW)
                    || claims.exp - iat > self.max_token_lifetime_seconds
            })
            || claims
                .nbf
                .is_some_and(|nbf| nbf < 0 || nbf >= claims.exp || nbf > now)
        {
            return Err(Error::Svid);
        }
        let principal = spiffe_principal(&claims.sub, project).map_err(|_| Error::Svid)?;
        Ok(Verified {
            event_id: framed_hash(
                "spiffe",
                b"tixology/jwt-svid-bearer/v1",
                &[&principal, token],
            ),
            principal,
            valid_until: claims.exp - 1,
            credential_expires_at: Some(claims.exp),
            jwt_expires_at: None,
            mechanism: CredentialMechanism::JwtSvid,
            evidence: Some(FederatedEvidence::Spiffe { id: claims.sub }),
        })
    }
}

#[derive(Deserialize)]
struct KeyDocument {
    keys: Vec<KeyRecord>,
}

#[derive(Deserialize)]
struct KeyRecord {
    kty: String,
    kid: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    d: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SvidHeader {
    alg: String,
    #[serde(default, deserialize_with = "jwt::optional_claim")]
    kid: Option<String>,
    #[serde(default, deserialize_with = "jwt::optional_claim")]
    typ: Option<String>,
}

fn svid_header(compact: &Compact<'_>) -> Result<SvidHeader, Error> {
    let header: SvidHeader = decode(compact.header).ok_or(Error::Svid)?;
    if header.alg != "ES256"
        || header
            .typ
            .as_deref()
            .is_some_and(|typ| !matches!(typ, "JWT" | "JOSE"))
        || header
            .kid
            .as_ref()
            .is_some_and(|kid| !valid_identifier(kid, 128))
    {
        return Err(Error::Svid);
    }
    Ok(header)
}

#[derive(Deserialize)]
struct SvidClaims {
    sub: String,
    aud: Audience,
    exp: i64,
    #[serde(default, deserialize_with = "jwt::optional_claim")]
    iat: Option<i64>,
    #[serde(default, deserialize_with = "jwt::optional_claim")]
    nbf: Option<i64>,
}

fn authorization(header: &str) -> Result<(&str, &str), Error> {
    if header.len() > MAX_HEADER_BYTES {
        return Err(Error::Header);
    }
    let (scheme, token) = header.split_once(' ').ok_or(Error::Header)?;
    Ok((scheme, token.trim_start_matches(' ')))
}

fn document<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, Error> {
    if json.len() > MAX_TRUST_DOCUMENT_BYTES {
        return Err(Error::TrustConfig);
    }
    serde_json::from_str(json).map_err(|_| Error::TrustConfig)
}

fn https_url(value: &str) -> Result<Url, Error> {
    if !value.starts_with("https://")
        || value.len() > 2048
        || value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || byte == b'\\')
    {
        return Err(Error::TrustConfig);
    }
    let url = Url::parse(value).map_err(|_| Error::TrustConfig)?;
    let authority = value["https://".len()..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if url.host_str().is_none()
        || authority.is_empty()
        || authority.contains('@')
        || url.fragment().is_some()
    {
        return Err(Error::TrustConfig);
    }
    Ok(url)
}

/// Check a candidate fetch or redirect URL against the preapproved HTTPS origin.
pub fn same_https_origin(candidate: &str, approved: &str) -> bool {
    match (https_url(candidate), https_url(approved)) {
        (Ok(candidate), Ok(approved)) => candidate.origin() == approved.origin(),
        _ => false,
    }
}

/// A bounded per-source cache. Hosts synchronize access and schedule fetches.
pub struct TrustCache<T> {
    entry: Option<(i64, T)>,
    last_attempt: Option<i64>,
}

impl<T> Default for TrustCache<T> {
    fn default() -> Self {
        Self {
            entry: None,
            last_attempt: None,
        }
    }
}

impl<T> TrustCache<T> {
    pub fn lookup(
        &self,
        now: i64,
        key_id: Option<&str>,
        has_key: impl FnOnce(&T, &str) -> bool,
    ) -> Option<&T> {
        let (fetched_at, entry) = self.entry.as_ref()?;
        if now < *fetched_at
            || now >= fetched_at.saturating_add(TRUST_CACHE_MAX_AGE_SECONDS)
            || key_id.is_some_and(|kid| !has_key(entry, kid))
        {
            return None;
        }
        Some(entry)
    }

    /// Claim a bounded refresh slot. A dropped fetch releases the slot when
    /// the retry interval elapses, even if its caller cannot report failure.
    pub fn begin_refresh(&mut self, now: i64) -> bool {
        if self
            .last_attempt
            .is_some_and(|last| now < last.saturating_add(TRUST_REFRESH_INTERVAL_SECONDS))
        {
            return false;
        }
        self.last_attempt = Some(now);
        true
    }

    pub fn replace(&mut self, fetched_at: i64, value: T) {
        self.entry = Some((fetched_at, value));
    }

    /// A failed fetch preserves the last good snapshot and retry interval.
    pub fn finish_failed(&mut self) {}
}
