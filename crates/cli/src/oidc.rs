use crate::{CliError, Credentials, canonical_origin, failure, http_agent, input_error, keystore};
use crate::{retry::Transient, session::recovery::Deadline};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::TcpListener,
    os::unix::fs::{FileExt, MetadataExt},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use ureq::unversioned::{
    resolver::DefaultResolver,
    transport::{ConnectionDetails, Connector, DefaultConnector, Transport},
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

type Result<T> = std::result::Result<T, CliError>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub(crate) origin: String,
    server_profile: String,
    issuer: String,
    client_id: String,
    #[serde(default)]
    issuer_ca: Option<std::path::PathBuf>,
    audience: String,
    #[serde(default)]
    dpop: bool,
}
#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Deserialize, Serialize, Zeroize)]
#[zeroize(drop)]
struct Session {
    configuration: String,
    subject: String,
    login_subject: String,
    access: String,
    refresh: Option<String>,
    proof: Option<String>,
    expires: i64,
}

#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    id_token: Option<String>,
}

pub(super) fn now() -> Result<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(failure)?
            .as_secs(),
    )
    .map_err(failure)
}

pub(super) fn random() -> Result<String> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut())
        .map_err(|_| failure("could not generate authorization randomness"))?;
    Ok(B64.encode(bytes.as_ref()))
}

// ureq's raw I/O errors can also occur after transmission. Label the
// reconnectable ones at the connector boundary, before a grant can be sent.
#[derive(Debug, Default)]
struct ProviderConnector(DefaultConnector);

impl Connector for ProviderConnector {
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> std::result::Result<Option<Self::Out>, ureq::Error> {
        self.0
            .connect(details, chained)
            .map_err(|error| match &error {
                ureq::Error::Io(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::HostUnreachable
                            | io::ErrorKind::NetworkUnreachable
                            | io::ErrorKind::NetworkDown
                    ) =>
                {
                    ureq::Error::ConnectionFailed
                }
                _ => error,
            })
    }
}

fn pre_send_failure(error: &ureq::Error) -> Option<&'static str> {
    match error {
        ureq::Error::Timeout(ureq::Timeout::Connect | ureq::Timeout::Resolve) => Some("timeout"),
        ureq::Error::ConnectionFailed => Some("connect"),
        _ => None,
    }
}

fn refresh_held(lock: &std::fs::File) -> Result<bool> {
    let metadata = lock.metadata().map_err(failure)?;
    // SAFETY: geteuid only reads the effective user ID of this process.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(input_error(
            "OIDC profile lock must be a private file owned by the current user",
        ));
    }
    if metadata.len() == 0 {
        return Ok(false);
    }
    let mut byte = [0];
    if metadata.len() == 1 && lock.read_at(&mut byte, 0).map_err(failure)? == 1 && byte == [0] {
        return Ok(true);
    }
    Err(input_error("OIDC profile lock has unrecognized contents"))
}

fn check_refresh(lock: &std::fs::File) -> Result<()> {
    if refresh_held(lock)? {
        return Err(input_error(
            "OIDC refresh may already have been consumed; run login again",
        ));
    }
    Ok(())
}

fn hold_refresh(lock: &std::fs::File) -> Result<()> {
    check_refresh(lock)?;
    // The existing profile lock serializes refresh and login. Store only a
    // flag, so a crash after submission cannot expose or replay the token.
    lock.set_len(1)
        .and_then(|()| lock.sync_data())
        .map_err(failure)
}

fn release_refresh(lock: &std::fs::File) -> Result<()> {
    if refresh_held(lock)? {
        lock.set_len(0)
            .and_then(|()| lock.sync_data())
            .map_err(failure)?;
    }
    Ok(())
}

fn uncertain_exchange() -> CliError {
    crate::unknown_outcome("OIDC token exchange outcome is uncertain; run login again")
}

impl Config {
    fn provider_agent(&self, url: &Url, timeout: Duration) -> Result<ureq::Agent> {
        #[cfg(test)]
        if let Some(agent) = tests::AGENT.with(|agent| agent.borrow().clone()) {
            return Ok(agent);
        }
        let agent = if let Some(path) = &self.issuer_ca {
            if !path.is_absolute() {
                return Err(input_error("issuer_ca requires an absolute PEM path"));
            }
            let roots = crate::workload_tls::root_certificates(path)?;
            let roots: Vec<_> = roots
                .iter()
                .map(|c| ureq::tls::Certificate::from_der(c).to_owned())
                .collect();
            let tls = ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(&roots))
                .build();
            crate::http_agent_tls(url, timeout, Some(&tls))
        } else {
            http_agent(url, timeout)
        };
        Ok(ureq::Agent::with_parts(
            agent.config().clone(),
            ProviderConnector::default(),
            DefaultResolver::default(),
        ))
    }

    fn provider_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &Url,
        deadline: Deadline,
        operation: &'static str,
    ) -> Result<T> {
        let mut recovery = deadline.attempt(operation);
        while let Some(remaining) = recovery.remaining() {
            let agent = self
                .provider_agent(url, remaining.min(Duration::from_secs(3)))
                .inspect_err(|_| recovery.event("provider_config", "permanent"))?;
            let mut response = match agent.get(url.as_str()).call() {
                Ok(response) => response,
                Err(error) => {
                    if let Ok(interruption) = Transient::transport(error, false) {
                        recovery.retry(interruption.reason);
                        continue;
                    }
                    recovery.event("transport", "permanent");
                    return Err(failure("provider request failed"));
                }
            };
            let status = response.status();
            if !status.is_success() {
                if let Some(interruption) = Transient::status(status, response.headers()) {
                    recovery.retry_after(interruption.reason, interruption.retry_after);
                    continue;
                }
                recovery.event("provider_rejected", "permanent");
                return Err(failure("provider request rejected"));
            }
            let body = match response.body_mut().with_config().limit(65536).read_to_vec() {
                Ok(body) => body,
                Err(error) => {
                    if let Ok(interruption) = Transient::transport(error, true) {
                        recovery.retry(interruption.reason);
                        continue;
                    }
                    recovery.event("protocol", "permanent");
                    return Err(failure("invalid provider response"));
                }
            };
            let value = serde_json::from_slice(&body).map_err(|_| {
                recovery.event("protocol", "permanent");
                failure("invalid provider response")
            })?;
            recovery.recovered();
            return Ok(value);
        }
        Err(failure(
            "provider request did not recover within the recovery deadline",
        ))
    }
}
impl Config {
    fn binding(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(
            serde_json::to_vec(self).map_err(failure)?,
        )))
    }
    fn check(&self, origin: Option<&str>) -> Result<()> {
        let (expected, _) = canonical_origin(&self.origin).map_err(input_error)?;
        if let Some(actual) = origin
            && canonical_origin(actual).map_err(input_error)?.0 != expected
        {
            return Err(input_error("credential profile origin mismatch"));
        }
        keystore::profile_name(&self.server_profile)?;
        if self.client_id.is_empty() || self.audience.is_empty() {
            return Err(input_error("OIDC client and API audience are required"));
        }
        Ok(())
    }
    fn discover(&self, deadline: Deadline) -> Result<Discovery> {
        let issuer = Url::parse(&self.issuer).map_err(input_error)?;
        let origin = issuer.origin().ascii_serialization();
        canonical_origin(&origin).map_err(input_error)?;
        if issuer.scheme() != "https"
            || issuer.query().is_some()
            || issuer.fragment().is_some()
            || !issuer.username().is_empty()
            || issuer.password().is_some()
        {
            return Err(input_error("invalid OIDC issuer"));
        }
        let url = Url::parse(&format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        ))
        .map_err(input_error)?;
        let doc: Discovery = self.provider_json(&url, deadline, "oidc_discovery")?;
        if doc.issuer != self.issuer {
            return Err(input_error("OIDC discovery issuer mismatch"));
        }
        for endpoint in [
            &doc.authorization_endpoint,
            &doc.token_endpoint,
            &doc.jwks_uri,
        ] {
            let url = Url::parse(endpoint).map_err(input_error)?;
            if url.origin() != issuer.origin()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
                || url.query().is_some()
            {
                return Err(input_error(
                    "OIDC endpoint must share its configured issuer origin",
                ));
            }
        }
        Ok(doc)
    }
    fn verified(
        &self,
        keys: &JwkSet,
        token: &str,
        audience: &str,
        access: bool,
    ) -> Result<serde_json::Value> {
        verify_token(&self.issuer, keys, token, audience, access)
    }
}

pub(super) fn verify_token(
    issuer: &str,
    keys: &JwkSet,
    token: &str,
    audience: &str,
    access: bool,
) -> Result<serde_json::Value> {
    let invalid = || input_error("invalid OIDC token");
    let header = decode_header(token).map_err(|_| invalid())?;
    if token.len() > 16384
        || !matches!(header.alg, Algorithm::ES256 | Algorithm::RS256)
        || (access && (header.typ.as_deref() != Some("at+jwt") || header.alg != Algorithm::ES256))
        || (!access
            && header
                .typ
                .as_deref()
                .is_some_and(|t| !t.eq_ignore_ascii_case("JWT")))
    {
        return Err(invalid());
    }
    let kid = header.kid.as_deref().ok_or_else(invalid)?;
    let mut candidates = keys
        .keys
        .iter()
        .filter(|k| k.common.key_id.as_deref() == Some(kid));
    let jwk = candidates.next().ok_or_else(invalid)?;
    if candidates.next().is_some()
        || keys.keys.len() > 16
        || jwk
            .common
            .key_algorithm
            .is_some_and(|a| a.to_string() != format!("{:?}", header.alg))
    {
        return Err(invalid());
    }
    use jsonwebtoken::jwk::{KeyOperations, PublicKeyUse};
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|u| *u != PublicKeyUse::Signature)
        || jwk
            .common
            .key_operations
            .as_ref()
            .is_some_and(|ops| ops != &[KeyOperations::Verify])
    {
        return Err(invalid());
    }
    let key = DecodingKey::from_jwk(jwk).map_err(|_| invalid())?;
    let mut v = Validation::new(header.alg);
    v.leeway = 0;
    v.validate_nbf = true;
    v.set_required_spec_claims(&["iss", "sub", "aud", "iat", "exp"]);
    v.set_issuer(&[issuer]);
    v.set_audience(&[audience]);
    let claims = decode::<serde_json::Value>(token, &key, &v)
        .map_err(|_| invalid())?
        .claims;
    let iat = claims["iat"].as_i64().ok_or_else(invalid)?;
    let exp = claims["exp"].as_i64().ok_or_else(invalid)?;
    if claims["sub"].as_str().is_none_or(str::is_empty)
        || iat > now()? + 60
        || exp <= now()?
        || exp <= iat
    {
        return Err(invalid());
    }
    Ok(claims)
}

fn callback(line: &str, host: &str, expected_host: &str, state: &str) -> Result<String> {
    let invalid = || input_error("invalid OIDC callback");
    if host != expected_host {
        return Err(invalid());
    }
    let target = line
        .strip_prefix("GET ")
        .and_then(|s| {
            s.strip_suffix(" HTTP/1.1")
                .or_else(|| s.strip_suffix(" HTTP/1.0"))
        })
        .and_then(|s| s.strip_prefix("/callback?"))
        .ok_or_else(invalid)?;
    let mut values = BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(target.as_bytes()) {
        if values.insert(key, value).is_some() {
            return Err(invalid());
        }
    }
    if values.get("state").map(|v| v.as_ref()) != Some(state) || values.contains_key("error") {
        return Err(invalid());
    }
    values
        .remove("code")
        .filter(|s| !s.is_empty())
        .map(|s| s.into_owned())
        .ok_or_else(invalid)
}

fn wait_callback(listener: TcpListener, state: &str) -> Result<String> {
    wait_callback_with(listener, |request, actual, expected| {
        callback(request, actual, expected, state)
    })
}

pub(super) fn wait_callback_with<T>(
    listener: TcpListener,
    parse: impl FnOnce(&str, &str, &str) -> Result<T>,
) -> Result<T> {
    let host = listener.local_addr().map_err(failure)?.to_string();
    listener.set_nonblocking(true).map_err(failure)?;
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25))
            }
            _ => return Err(failure("OIDC callback timed out")),
        }
    };
    stream.set_nonblocking(false).map_err(failure)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(failure)?;
    let mut data = Vec::new();
    let mut chunk = [0; 1024];
    while !data.windows(4).any(|w| w == b"\r\n\r\n")
        && data.len() < 8192
        && Instant::now() < deadline
    {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| failure("invalid OIDC callback"))?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
    }
    let data = std::str::from_utf8(&data).map_err(|_| input_error("invalid OIDC callback"))?;
    let (headers, _) = data
        .split_once("\r\n\r\n")
        .ok_or_else(|| input_error("incomplete callback"))?;
    let mut lines = headers.split("\r\n");
    let request = lines.next().unwrap_or("");
    let mut hosts = lines
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"));
    let actual = hosts.next().map(|(_, v)| v.trim()).unwrap_or("");
    let result = parse(request, actual, &host);
    let ok = result.is_ok() && hosts.next().is_none();
    let status = if ok { "200 OK" } else { "400 Bad Request" };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    if !ok {
        return Err(input_error("invalid OIDC callback"));
    }
    result
}

impl Config {
    fn exchange(
        &self,
        endpoint: &str,
        fields: &[(&str, &str)],
        proof: Option<&str>,
        deadline: Deadline,
    ) -> Result<Tokens> {
        let mut recovery = deadline.attempt("oidc_token_exchange");
        let url = Url::parse(endpoint).map_err(input_error)?;
        let mut nonce = None;
        while let Some(remaining) = recovery.remaining() {
            let agent = self
                .provider_agent(&url, remaining)
                .inspect_err(|_| recovery.event("provider_config", "permanent"))?;
            let phase_timeout = Some(Duration::from_secs(3));
            let mut req = agent
                .post(endpoint)
                .config()
                .timeout_resolve(phase_timeout)
                .timeout_connect(phase_timeout)
                .build();
            if let Some(secret) = proof {
                let jti = hex::encode(B64.decode(random()?).map_err(failure)?);
                let signed = tixology_identity::sign_token_endpoint_dpop(
                    secret,
                    endpoint,
                    now()?,
                    &jti,
                    nonce.as_deref(),
                )
                .map_err(input_error)?;
                req = req.header("DPoP", signed);
            }
            let mut res = match req.send_form(fields.iter().copied()) {
                Ok(response) => response,
                Err(error) => {
                    if let Some(reason) = pre_send_failure(&error) {
                        recovery.retry(reason);
                        continue;
                    }
                    match error {
                        ureq::Error::Tls(_)
                        | ureq::Error::Rustls(_)
                        | ureq::Error::TlsRequired
                        | ureq::Error::HostNotFound
                        | ureq::Error::InvalidProxyUrl
                        | ureq::Error::BadUri(_)
                        | ureq::Error::Http(_) => {
                            recovery.event("transport", "permanent");
                            return Err(failure("token exchange failed"));
                        }
                        _ => {
                            let reason = Transient::transport(error, false)
                                .map_or("transport", |interruption| interruption.reason);
                            recovery.event(reason, "uncertain");
                            return Err(uncertain_exchange());
                        }
                    }
                }
            };
            let status = res.status();
            if status.is_success() {
                let bytes = res.body_mut().with_config().limit(65536).read_to_vec();
                let tokens = bytes
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&Zeroizing::new(bytes)).ok())
                    .ok_or_else(|| {
                        recovery.event("protocol", "uncertain");
                        uncertain_exchange()
                    })?;
                recovery.recovered();
                return Ok(tokens);
            }
            if status.is_server_error()
                || status.is_redirection()
                || matches!(status.as_u16(), 408 | 429)
            {
                recovery.event(
                    Transient::status(status, res.headers())
                        .map_or("provider_rejected", |interruption| interruption.reason),
                    "uncertain",
                );
                return Err(uncertain_exchange());
            }
            if proof.is_some() && nonce.is_none() && matches!(status.as_u16(), 400 | 401) {
                let challenge = res
                    .headers()
                    .get("DPoP-Nonce")
                    .and_then(|s| s.to_str().ok())
                    .filter(|s| !s.is_empty() && s.len() <= 512)
                    .map(str::to_owned);
                if challenge.is_some()
                    && res
                        .body_mut()
                        .with_config()
                        .limit(65536)
                        .read_to_vec()
                        .ok()
                        .is_some_and(|bytes| {
                            serde_json::from_slice::<serde_json::Value>(&Zeroizing::new(bytes))
                                .ok()
                                .is_some_and(|v| v["error"] == "use_dpop_nonce")
                        })
                {
                    // This protocol response explicitly rejects the previous proof.
                    nonce = challenge;
                    continue;
                }
            }
            recovery.event("provider_rejected", "permanent");
            return Err(input_error(
                "provider rejected token exchange; run login again if the session expired",
            ));
        }
        Err(failure(
            "token provider did not recover within the recovery deadline",
        ))
    }
    fn accept(
        &self,
        doc: &Discovery,
        tokens: Tokens,
        proof: Option<String>,
        nonce: Option<&str>,
        previous: Option<&Session>,
        deadline: Deadline,
    ) -> Result<Session> {
        let keys: JwkSet = self.provider_json(
            &Url::parse(&doc.jwks_uri).map_err(input_error)?,
            deadline,
            "oidc_jwks",
        )?;
        let mut login_subject = previous
            .map(|s| s.login_subject.clone())
            .unwrap_or_default();
        if nonce.is_some() || tokens.id_token.is_some() {
            let token = tokens
                .id_token
                .as_deref()
                .ok_or_else(|| input_error("OIDC provider omitted ID token"))?;
            let id = self.verified(&keys, token, &self.client_id, false)?;
            let sub = id["sub"]
                .as_str()
                .ok_or_else(|| input_error("missing login subject"))?;
            if previous.is_some_and(|s| s.login_subject != sub)
                || id.get("at_hash").is_some_and(|h| {
                    h.as_str()
                        != Some(&B64.encode(&Sha256::digest(tokens.access_token.as_bytes())[..16]))
                })
            {
                return Err(input_error(
                    "ID token access hash or refreshed login subject mismatch",
                ));
            }
            login_subject = sub.to_owned();
            if nonce.is_some_and(|n| id["nonce"].as_str() != Some(n))
                || (id["aud"].as_array().is_some_and(|a| a.len() > 1) || id.get("azp").is_some())
                    && id["azp"].as_str() != Some(&self.client_id)
            {
                return Err(input_error("ID token nonce or authorized party mismatch"));
            }
        }
        let claims = self.verified(&keys, &tokens.access_token, &self.audience, true)?;
        let subject = claims["sub"].as_str().unwrap();
        if previous.is_some_and(|s| s.subject != subject) {
            return Err(input_error("refreshed API token changed subject"));
        }
        let proof = match proof {
            Some(key) if tokens.token_type.eq_ignore_ascii_case("DPoP") => {
                let secret = Zeroizing::new(hex::decode(&key).map_err(failure)?);
                let signing = p256::ecdsa::SigningKey::from_slice(&secret)
                    .map_err(|_| failure("invalid proof key"))?;
                let p = signing.verifying_key().to_encoded_point(false);
                let jwk = serde_json::json!({"crv":"P-256","kty":"EC","x":B64.encode(p.x().unwrap()),"y":B64.encode(p.y().unwrap())});
                let expected = B64.encode(Sha256::digest(jwk.to_string().as_bytes()));
                if claims["cnf"]["jkt"].as_str() != Some(&expected) {
                    return Err(input_error("access token has an unexpected proof key"));
                }
                Some(key)
            }
            _ if !self.dpop
                && tokens.token_type.eq_ignore_ascii_case("Bearer")
                && claims.get("cnf").is_none()
                && previous.is_none_or(|s| s.proof.is_none()) =>
            {
                None
            }
            _ => return Err(input_error("invalid token binding")),
        };
        Ok(Session {
            configuration: self.binding()?,
            subject: subject.to_owned(),
            login_subject,
            expires: claims["exp"].as_i64().unwrap(),
            proof,
            access: tokens.access_token,
            refresh: tokens
                .refresh_token
                .or_else(|| previous.and_then(|s| s.refresh.clone())),
        })
    }
    pub(crate) fn login(&self, name: &str, project: &str, origin: Option<&str>) -> Result<()> {
        self.check(origin)?;
        let lock = super::federation::profile_lock(name)?;
        let doc = self.discover(Deadline::new())?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(failure)?;
        let redirect = format!(
            "http://{}/callback",
            listener.local_addr().map_err(failure)?
        );
        let verifier = Zeroizing::new(random()?);
        let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
        let state = random()?;
        let nonce = random()?;
        let mut url = Url::parse(&doc.authorization_endpoint).map_err(input_error)?;
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", &self.client_id),
            ("scope", "openid offline_access"),
            ("audience", &self.audience),
            ("redirect_uri", &redirect),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let launcher = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        let child = std::process::Command::new(launcher)
            .arg(url.as_str())
            .spawn()
            .map_err(|_| failure("could not open system browser"))?;
        std::thread::spawn(move || {
            let mut child = child;
            let _ = child.wait();
        });
        let code = Zeroizing::new(wait_callback(listener, &state)?);
        let proof = if self.dpop {
            let secret = Zeroizing::new(B64.decode(random()?).map_err(failure)?);
            p256::ecdsa::SigningKey::from_slice(&secret)
                .map_err(|_| failure("invalid proof key"))?;
            Some(hex::encode(&*secret))
        } else {
            None
        };
        let deadline = Deadline::new();
        let tokens = self.exchange(
            &doc.token_endpoint,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &self.client_id),
                ("redirect_uri", &redirect),
                ("code", code.as_str()),
                ("code_verifier", verifier.as_str()),
            ],
            proof.as_deref(),
            deadline,
        )?;
        let session = self.accept(&doc, tokens, proof, Some(&nonce), None, deadline)?;
        let principal = tixology_identity::jwt_principal(&self.issuer, &session.subject, project);
        keystore::store_session(
            name,
            Some(&Zeroizing::new(
                serde_json::to_vec(&session).map_err(failure)?,
            )),
        )?;
        release_refresh(&lock)?;
        println!(
            "{}",
            serde_json::json!({"principal":principal,"credential":if session.proof.is_some() {"dpop"} else {"bearer-read-only"}})
        );
        Ok(())
    }
    pub(crate) fn logout(&self, name: &str) -> Result<()> {
        let lock = super::federation::profile_lock(name)?;
        keystore::store_session(name, None)?;
        release_refresh(&lock)
    }
    pub(crate) fn bearer_credentials(&self, name: &str, origin: &str) -> Result<Credentials> {
        let forbidden =
            || input_error("the dashboard requires an OIDC bearer profile with dpop disabled");
        if self.dpop {
            return Err(forbidden());
        }
        let credentials = self.credentials(name, Some(origin))?;
        if !matches!(
            &credentials,
            Credentials::Oidc {
                dpop_secret: None,
                ..
            }
        ) {
            return Err(forbidden());
        }
        Ok(credentials)
    }

    pub(crate) fn credentials(&self, name: &str, origin: Option<&str>) -> Result<Credentials> {
        self.check(origin)?;
        let lock = super::federation::profile_lock(name)?;
        let bytes = keystore::session(name)?.ok_or_else(|| {
            Deadline::new()
                .attempt("oidc_token_exchange")
                .event("authority_ended", "permanent");
            input_error("OIDC profile requires login")
        })?;
        let mut s: Session = serde_json::from_slice(&bytes)
            .map_err(|_| input_error("invalid saved OIDC session"))?;
        if s.configuration != self.binding()? {
            return Err(input_error("OIDC profile changed; run login"));
        }
        if s.expires <= now()?.saturating_add(15) {
            let deadline = Deadline::new();
            let recovery = deadline.attempt("oidc_token_exchange");
            let refresh = s.refresh.as_deref().ok_or_else(|| {
                recovery.event("authority_ended", "permanent");
                input_error("OIDC session expired; run login")
            })?;
            check_refresh(&lock).inspect_err(|_| recovery.event("refresh_pending", "permanent"))?;
            let doc = self.discover(deadline)?;
            hold_refresh(&lock)?;
            let tokens = match self.exchange(
                &doc.token_endpoint,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", &self.client_id),
                    ("refresh_token", refresh),
                ],
                s.proof.as_deref(),
                deadline,
            ) {
                Ok(tokens) => tokens,
                Err(error) => {
                    if error.0 != 3 {
                        release_refresh(&lock)?;
                    }
                    return Err(error);
                }
            };
            s = self.accept(&doc, tokens, s.proof.clone(), None, Some(&s), deadline)?;
            keystore::store_session(
                name,
                Some(&Zeroizing::new(serde_json::to_vec(&s).map_err(failure)?)),
            )?;
            release_refresh(&lock)?;
        }
        Ok(Credentials::Oidc {
            subject: std::mem::take(&mut s.subject),
            issuer: self.issuer.clone(),
            token: Zeroizing::new(std::mem::take(&mut s.access)),
            dpop_secret: s.proof.take().map(Zeroizing::new),
            origin: canonical_origin(&self.origin)
                .map_err(input_error)?
                .0
                .to_owned(),
            selector: self.server_profile.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_config() -> Config {
        serde_json::from_value(serde_json::json!({
            "origin": "https://api.example", "issuer": "https://issuer.example",
            "client_id": "test", "audience": "test", "server_profile": "test"
        }))
        .unwrap()
    }

    #[test]
    fn verifies_oidc_rsa_id_and_ecdsa_access_tokens() {
        // Disposable public keys and independently signed tokens that expire in 2100.
        let rsa = serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "RSA", "kid": "fixture", "alg": "RS256", "use": "sig",
                "n": "6Di4PeOY4erzuasb9QcSVGvL2jUqQdxdm44qCOM84_nbeVWrHFrrPdq-cxWBborUn3h9BecAMqybXLlB-Sm3EZwvVIvnqpCgyU4j-e4ghxgLxrwpQQsoj4FF_qfgPc3tMbjph4gFnI4zQCxxd9atJYayBVmjUixqaTtdYgY10wvytX39jI2eucG4-x_yGw2ZuMtJSx3CegOrZnoWsTwnewXELeB9tSViHzTSVLUyb_UeKVN4OacCp8Rz4WXA5W4l4OxKSdng0FMVlCTmx-6TISujdAHMfs-C4lKCAZkOvnKItqHzKxai1j7f9nTLhsqWLJWqY8CZysya_yR3oxz1nQ",
                "e": "AQAB"
            }]
        }))
        .unwrap();
        let ec = serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "EC", "kid": "fixture", "alg": "ES256", "use": "sig",
                "crv": "P-256",
                "x": "Ju9-1XiE5VJ4RnKlA6KnrqTozOf2uBAZT9wfhtFrZTs",
                "y": "_j2Y_l7d5DSygACpaABk8nRxm1MduHnL4A3CMIQd37M"
            }]
        }))
        .unwrap();
        let id = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImZpeHR1cmUifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoic3ViamVjdCIsImF1ZCI6InRlc3QiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6NDEwMjQ0NDgwMH0.f8z7rcgIP3Om0k-E4EqOg_XcfRKJd6Vtdj1PY770SfL8EJ_7xZVEkM7if_vu8-c11DKbEvXw0rZNHGshDsVwe4SeQhHkqPNFLX5O8Dy47foHnffVLXIODfsROXPTTU2evFLW6O57rguSI9slr8kUOJhfGVELtAFt0riZFjJhHFbuiLwnSlDdcZ_WNNFaspDaq5Qg-3Et5saFloLroxXPVYPAqUG8HBKVhQGC0AcJBgZj0A6S5UCEVeV_CBKm384TBlYrytFJZCDdJAwBMF2pCQksaYE4HvEgLADf7GnatXt4RZ77grIl-tyyuYP01q_JCAJ4ALAuMsaxEDIhAgLluQ";
        let access = "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6ImZpeHR1cmUifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoic3ViamVjdCIsImF1ZCI6InRlc3QiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6NDEwMjQ0NDgwMH0.gjb5a5zdrF1l6hkIby_RvuXumrkSduiU2j3jMOxXG87U1VqWtXrGczm_4H0Lp-P5pEOrGTYfwIF0dJJuW77Z7A";
        let config = test_config();
        assert_eq!(
            config.verified(&rsa, id, "test", false).unwrap()["sub"],
            "subject"
        );
        assert_eq!(
            config.verified(&ec, access, "test", true).unwrap()["sub"],
            "subject"
        );
        assert!(config.verified(&rsa, id, "test", true).is_err());
        assert!(config.verified(&rsa, id, "other", false).is_err());
        let (body, signature) = id.rsplit_once('.').unwrap();
        let mut bytes = B64.decode(signature).unwrap();
        bytes[0] ^= 1;
        let tampered = format!("{body}.{}", B64.encode(bytes));
        assert!(config.verified(&rsa, &tampered, "test", false).is_err());
    }

    #[test]
    fn rejects_oidc_rsa_key_below_jwa_minimum() {
        // RFC 7518 requires at least 2048 bits for RS256.
        let jwks = serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "RSA", "kid": "fixture", "alg": "RS256",
                "n": "5IjTl6_0GJo8rALXQ0k3xx_ntWfu13dCDA31nBnXG8bm0frNHYJJTINbY79SBlUNhkD4w6F4Bg9G--GKd0x13Vipon1HpPwprWzJezcOD0w-CTDYkTog9YUia0VhDUOPNvlKNrednW2DeyyQulmZA6dHgxB70uMaXBJIxiQKJWs",
                "e": "AQAB"
            }]
        }))
        .unwrap();
        let token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImZpeHR1cmUifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoic3ViamVjdCIsImF1ZCI6InRlc3QiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6NDEwMjQ0NDgwMH0.j9_wbSAP7zrkt9DyAHnpVQcfAiDj5hEOtPx-Iw-WpYqOvdJY1O-wtEpeefPr0a4CcL4czRCbquyH2t0L3oI77P-3pgJhUKSR3vh5Bf9YWhWOYnYR2MmYFBClchiFow3T9EvhBc6lh_ndfPzHfgTQV58fFimfAZRwyhmezRTLNtE";
        assert!(test_config().verified(&jwks, token, "test", false).is_err());
    }

    use std::{
        cell::RefCell,
        collections::VecDeque,
        sync::{Arc, Mutex},
    };
    use ureq::{
        Body, SendBody,
        http::{Request, Response},
        middleware::MiddlewareNext,
    };

    thread_local! {
        pub(super) static AGENT: RefCell<Option<ureq::Agent>> = const { RefCell::new(None) };
    }

    fn provider(
        replies: Vec<std::result::Result<Response<Body>, ureq::Error>>,
        check: impl FnOnce(&Url),
    ) {
        let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
        let script = replies.clone();
        let handler = move |_: Request<SendBody>, _: MiddlewareNext<'_>| {
            script
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected provider replay")
        };
        let agent = ureq::Agent::config_builder()
            .middleware(handler)
            .build()
            .into();
        AGENT.with(|slot| {
            slot.replace(Some(agent));
            check(&Url::parse("https://issuer.example").unwrap());
            slot.replace(None);
        });
        assert!(
            replies.lock().unwrap().is_empty(),
            "missing provider requests"
        );
    }

    fn response(status: u16, body: Body) -> std::result::Result<Response<Body>, ureq::Error> {
        Ok(Response::builder().status(status).body(body).unwrap())
    }

    #[test]
    fn provider_documents_recover_from_unavailable_and_truncated_responses() {
        struct Truncated;
        impl Read for Truncated {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::UnexpectedEof.into())
            }
        }
        for endpoint in ["/.well-known/openid-configuration", "/jwks"] {
            provider(
                vec![
                    response(503, Body::builder().data("")),
                    response(200, Body::builder().reader(Truncated)),
                    response(200, Body::builder().data("{}")),
                ],
                |issuer| {
                    let url = issuer.join(endpoint).unwrap();
                    assert_eq!(
                        test_config()
                            .provider_json::<serde_json::Value>(
                                &url,
                                Deadline::new(),
                                "oidc_discovery"
                            )
                            .unwrap(),
                        serde_json::json!({})
                    );
                },
            );
        }
    }

    #[test]
    fn provider_exchange_reports_ambiguous_grants_without_replay() {
        for grant in ["authorization_code", "refresh_token"] {
            provider(
                vec![Err(ureq::Error::Io(io::ErrorKind::ConnectionReset.into()))],
                |url| {
                    let error = test_config()
                        .exchange(
                            url.as_str(),
                            &[("grant_type", grant), ("code", "grant-secret")],
                            None,
                            Deadline::new(),
                        )
                        .err()
                        .unwrap()
                        .1
                        .to_string();
                    assert!(error.contains("outcome is uncertain"), "{error}");
                    assert!(error.contains("run login"), "{error}");
                    assert!(!error.contains("secret"));
                },
            );
        }
    }

    #[test]
    fn provider_exchange_does_not_assume_unstaged_io_errors_occur_before_send() {
        provider(
            vec![Err(ureq::Error::Io(
                io::ErrorKind::ConnectionRefused.into(),
            ))],
            |url| {
                let error = test_config()
                    .exchange(
                        url.as_str(),
                        &[("grant_type", "refresh_token")],
                        None,
                        Deadline::new(),
                    )
                    .err()
                    .unwrap();
                assert_eq!(error.0, 3);
            },
        );
    }

    #[test]
    fn provider_exchange_recovers_a_pre_send_connect_failure() {
        provider(
            vec![
                Err(ureq::Error::ConnectionFailed),
                response(
                    200,
                    Body::builder().data(r#"{"access_token":"test","token_type":"Bearer"}"#),
                ),
            ],
            |url| {
                let result = test_config()
                    .exchange(
                        url.as_str(),
                        &[("grant_type", "refresh_token")],
                        None,
                        Deadline::new(),
                    )
                    .unwrap();
                assert_eq!(result.access_token, "test");
            },
        );
    }

    #[test]
    fn provider_exchange_retries_an_explicit_dpop_nonce_challenge_once() {
        const CHILD: &str = "TIX_TEST_ZERO_NONCE";
        if std::env::var_os(CHILD).is_none() {
            let test =
                "oidc::tests::provider_exchange_retries_an_explicit_dpop_nonce_challenge_once";
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env(CHILD, "1")
                .env("TIXOLOGY_RECOVERY_BUDGET_MS", "0")
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            return;
        }
        crate::recovery_budget::initialize();
        let challenge = Response::builder()
            .status(400)
            .header("DPoP-Nonce", "fixture-nonce")
            .body(Body::builder().data(r#"{"error":"use_dpop_nonce"}"#))
            .unwrap();
        provider(
            vec![
                Ok(challenge),
                response(
                    200,
                    Body::builder().data(r#"{"access_token":"test","token_type":"DPoP"}"#),
                ),
            ],
            |url| {
                let result = test_config()
                    .exchange(
                        url.as_str(),
                        &[("grant_type", "refresh_token")],
                        Some(&"01".repeat(32)),
                        Deadline::new(),
                    )
                    .unwrap();
                assert_eq!(result.access_token, "test");
            },
        );
    }

    #[test]
    fn provider_exchange_treats_a_gateway_error_as_uncertain() {
        provider(
            vec![response(503, Body::builder().data("provider-secret"))],
            |url| {
                let error = test_config()
                    .exchange(
                        url.as_str(),
                        &[("grant_type", "refresh_token")],
                        None,
                        Deadline::new(),
                    )
                    .err()
                    .unwrap();
                assert_eq!(error.0, 3);
                assert!(!error.1.to_string().contains("provider-secret"));
            },
        );
    }

    #[test]
    fn a_refresh_with_unrecorded_outcome_cannot_be_reused() {
        let directory = std::env::temp_dir().join(format!("tix-oidc-{}", random().unwrap()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("fixture.json");
        let before = crate::setup::config::open_lock(&path).unwrap();
        hold_refresh(&before).unwrap();
        drop(before);
        let after = crate::setup::config::open_lock(&path).unwrap();
        let denied = hold_refresh(&after);
        release_refresh(&after).unwrap();
        assert!(hold_refresh(&after).is_ok());
        std::fs::remove_dir_all(directory).unwrap();
        assert!(denied.unwrap_err().1.to_string().contains("run login"));
    }

    #[test]
    fn clearing_refresh_state_preserves_unrecognized_lock_contents() {
        let directory = std::env::temp_dir().join(format!("tix-oidc-{}", random().unwrap()));
        std::fs::create_dir(&directory).unwrap();
        let lock = crate::setup::config::open_lock(&directory.join("fixture.json")).unwrap();
        let fixture = b"unrecognized";
        (&lock).write_all(fixture).unwrap();
        let result = release_refresh(&lock);
        let contents = std::fs::read(directory.join("fixture.json.lock")).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
        assert_eq!(&contents, fixture);
        assert!(result.is_err());
    }

    #[test]
    fn callback_accepts_only_the_registered_endpoint_and_unique_state() {
        let host = "127.0.0.1:5000";
        assert_eq!(
            callback("GET /callback?code=c&state=s HTTP/1.1", host, host, "s").unwrap(),
            "c"
        );
        for line in [
            "GET /callback?code=c&state=x HTTP/1.1",
            "GET /callback?code=c&state=s&state=s HTTP/1.1",
            "GET /other?code=c&state=s HTTP/1.1",
        ] {
            assert!(callback(line, host, host, "s").is_err());
        }
        assert!(
            callback(
                "GET /callback?code=c&state=s HTTP/1.1",
                "foreign",
                host,
                "s"
            )
            .is_err()
        );
    }
}
