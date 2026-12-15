use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};

use tixology_identity::{public_key, sign, sign_dpop_with_nonce};
use ureq::http::{
    HeaderMap, HeaderValue,
    header::{AUTHORIZATION, HeaderName},
};
use url::Url;
use zeroize::Zeroizing;

use crate::{CliError, Request, Result, failure, input_error, keystore};

pub(crate) enum Credentials {
    Nostr(Zeroizing<String>),
    Session(crate::session::Signer),
    X509(Box<crate::workload_tls::Transport>),
    Oidc {
        issuer: String,
        subject: String,
        token: Zeroizing<String>,
        dpop_secret: Option<Zeroizing<String>>,
        origin: String,
        selector: String,
    },
    Workload {
        token: Zeroizing<String>,
        selector: String,
        origin: String,
    },
    Jwt {
        token: Zeroizing<String>,
        dpop_secret: Option<Zeroizing<String>>,
    },
}

impl Credentials {
    pub(crate) fn from_env(profile: Option<&str>) -> std::result::Result<Self, CliError> {
        if crate::session::active() {
            return crate::session::Signer::connect(profile).map(Self::Session);
        }
        let nostr = secret("TIXOLOGY_SECRET_KEY")?;
        let token = secret("TIXOLOGY_ACCESS_TOKEN")?;
        let dpop_secret = secret("TIXOLOGY_DPOP_SECRET_KEY")?;
        Self::select(profile, nostr, token, dpop_secret, keystore::load)
    }

    fn select(
        profile: Option<&str>,
        nostr: Option<Zeroizing<String>>,
        token: Option<Zeroizing<String>>,
        dpop_secret: Option<Zeroizing<String>>,
        load: impl FnOnce(&str) -> std::result::Result<Zeroizing<String>, CliError>,
    ) -> std::result::Result<Self, CliError> {
        if let Some(name) = profile {
            if token.is_some() || dpop_secret.is_some() {
                return Err(input_error("choose either --profile or JWT credentials"));
            }
            if nostr.is_some() {
                return Err(input_error(
                    "choose either --profile or TIXOLOGY_SECRET_KEY",
                ));
            }
            return Ok(Self::Nostr(load(name)?));
        }
        match (nostr, token, dpop_secret) {
            (Some(_), _, Some(_)) | (Some(_), Some(_), _) => Err(input_error(
                "choose either TIXOLOGY_SECRET_KEY or JWT credentials",
            )),
            (Some(nostr), None, None) => Ok(Self::Nostr(nostr)),
            (None, Some(token), dpop_secret) => {
                if token.is_empty()
                    || !token.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
                {
                    return Err(input_error("invalid TIXOLOGY_ACCESS_TOKEN"));
                }
                Ok(Self::Jwt { token, dpop_secret })
            }
            (None, None, Some(_)) => Err(input_error(
                "set TIXOLOGY_ACCESS_TOKEN to use TIXOLOGY_DPOP_SECRET_KEY",
            )),
            (None, None, None) => Ok(Self::Nostr(load(keystore::DEFAULT_PROFILE)?)),
        }
    }

    pub(crate) fn is_nostr(&self) -> bool {
        matches!(self, Self::Nostr(_) | Self::Session(_))
    }

    pub(crate) fn sign_nostr(
        &self,
        url: &Url,
        method: &str,
        body: &[u8],
    ) -> std::result::Result<Zeroizing<String>, CliError> {
        match self {
            Self::Session(signer) => signer.sign(url, method, body),
            Self::Nostr(secret) => {
                let (now, nonce) = signing_inputs()?;
                sign(secret, url.as_str(), method, body, now, &nonce)
                    .map(Zeroizing::new)
                    .map_err(|error| match error {
                        tixology_identity::Error::SecretKey => input_error(error),
                        _ => failure(error),
                    })
            }
            _ => Err(input_error("Nostr signing credentials are required")),
        }
    }

    pub(crate) fn public_key(&self) -> Result<String> {
        match self {
            Self::Nostr(secret) => Ok(public_key(secret)?),
            Self::Session(signer) => Ok(signer.public_key().to_owned()),
            Self::X509(_) | Self::Oidc { .. } | Self::Jwt { .. } | Self::Workload { .. } => {
                Err("pubkey requires a Nostr signing key".into())
            }
        }
    }

    pub(crate) fn working_principal(&self, project: &str) -> Result<String> {
        match self {
            Self::Oidc {
                issuer, subject, ..
            } => Ok(tixology_identity::jwt_principal(issuer, subject, project)),
            Self::X509(tls) => Ok(tixology_identity::spiffe_principal(&tls.id, project)?),
            Self::Nostr(_) | Self::Session(_) => self.public_key(),
            Self::Jwt { .. } | Self::Workload { .. } => {
                Err("managed leases require a named signing profile or a Nostr key".into())
            }
        }
    }
    pub(crate) fn headers(
        &self,
        request: &Request,
        url: &Url,
        headers: &mut HeaderMap,
    ) -> std::result::Result<(), CliError> {
        self.headers_with_nonce(request, url, headers, None)
    }

    pub(crate) fn headers_with_nonce(
        &self,
        request: &Request,
        url: &Url,
        headers: &mut HeaderMap,
        server_nonce: Option<&str>,
    ) -> std::result::Result<(), CliError> {
        let method = request.method.as_str();
        let body = request
            .body
            .as_ref()
            .map(|bytes| bytes.as_slice())
            .unwrap_or_default();
        let authorization = match self {
            Self::X509(tls) => {
                if tls.origin != url.origin().ascii_serialization() || url.scheme() != "https" {
                    return Err(input_error("credential profile origin mismatch"));
                }
                if !tixology::is_read_only(method, &request.route) {
                    let (now, nonce) = signing_inputs()?;
                    headers.insert(
                        HeaderName::from_static("tixology-mutation-id"),
                        HeaderValue::from_str(&nonce).map_err(failure)?,
                    );
                    headers.insert(
                        HeaderName::from_static("tixology-issued-at"),
                        HeaderValue::from_str(&now.to_string()).map_err(failure)?,
                    );
                }
                return Ok(());
            }
            Self::Nostr(_) | Self::Session(_) => {
                sensitive_header(&self.sign_nostr(url, method, body)?)?
            }
            Self::Workload {
                token,
                selector,
                origin,
            } => {
                if origin != &url.origin().ascii_serialization() {
                    return Err(input_error("credential profile origin mismatch"));
                }
                if !tixology::is_read_only(method, &request.route) {
                    return Err(input_error(
                        "JWT-SVID bearer credentials can only read and watch",
                    ));
                }
                headers.insert(
                    HeaderName::from_static("tixology-auth-profile"),
                    HeaderValue::from_str(selector).map_err(input_error)?,
                );
                sensitive_header(&Zeroizing::new(format!("Bearer {}", token.as_str())))?
            }
            Self::Jwt { token, dpop_secret }
            | Self::Oidc {
                token, dpop_secret, ..
            } => {
                if let Self::Oidc {
                    origin, selector, ..
                } = self
                {
                    if origin != &url.origin().ascii_serialization() {
                        return Err(input_error("credential profile origin mismatch"));
                    }
                    if dpop_secret.is_none() && !tixology::is_read_only(method, &request.route) {
                        return Err(input_error(
                            "OIDC bearer credentials can only read and watch",
                        ));
                    }
                    headers.insert(
                        HeaderName::from_static("tixology-auth-profile"),
                        HeaderValue::from_str(selector).map_err(input_error)?,
                    );
                }

                let scheme = if let Some(secret) = dpop_secret {
                    let (now, nonce) = signing_inputs()?;
                    let proof = sign_dpop_with_nonce(
                        secret,
                        token,
                        method,
                        url.as_str(),
                        body,
                        now,
                        &nonce,
                        server_nonce,
                    )
                    .map_err(|error| match error {
                        tixology_identity::Error::DpopSecretKey
                        | tixology_identity::Error::Dpop => input_error(error),
                        _ => failure(error),
                    })?;
                    headers.insert(HeaderName::from_static("dpop"), sensitive_header(&proof)?);
                    "DPoP"
                } else {
                    "Bearer"
                };
                let value = Zeroizing::new(format!("{scheme} {}", token.as_str()));
                sensitive_header(&value)?
            }
        };
        headers.insert(AUTHORIZATION, authorization);
        Ok(())
    }

    pub(crate) fn redact_error(&self, message: &str) -> String {
        match self {
            Self::Oidc { token, .. } | Self::Jwt { token, .. } | Self::Workload { token, .. } => {
                message.replace(token.as_str(), "[redacted]")
            }
            Self::Nostr(_) | Self::Session(_) | Self::X509(_) => message.to_owned(),
        }
    }
}

fn secret(name: &'static str) -> std::result::Result<Option<Zeroizing<String>>, CliError> {
    match env::var(name) {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(input_error(format!("{name} must be UTF-8"))),
    }
}

pub(crate) fn signing_inputs() -> std::result::Result<(i64, String), CliError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(failure)?;
    let now = i64::try_from(elapsed.as_secs()).map_err(failure)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| failure("could not generate a request nonce"))?;
    Ok((now, hex::encode(nonce)))
}

fn sensitive_header(value: &str) -> std::result::Result<HeaderValue, CliError> {
    let mut header = HeaderValue::from_str(value).map_err(failure)?;
    header.set_sensitive(true);
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(scalar: u8) -> Zeroizing<String> {
        Zeroizing::new(format!("{scalar:064x}"))
    }

    #[test]
    fn named_profile_signs_the_exact_request_as_its_own_principal() {
        let credentials =
            Credentials::select(Some("operator"), None, None, None, |name| match name {
                "default" => Ok(fixture(3)),
                "operator" => Ok(fixture(1)),
                _ => Err(input_error("profile missing")),
            })
            .unwrap();
        let url = Url::parse("https://example.test/projects/sample/nodes?x=%2F").unwrap();
        let body = br#"{"id":"node"}"#;
        let request = Request::new(
            ureq::http::Method::POST,
            "/nodes?x=%2F",
            Some(body.to_vec()),
        );
        let mut headers = HeaderMap::new();
        credentials.headers(&request, &url, &mut headers).unwrap();
        let (now, _) = signing_inputs().unwrap();
        let verified = tixology_identity::verify(
            headers[AUTHORIZATION].to_str().unwrap(),
            url.as_str(),
            "POST",
            body,
            now,
        )
        .unwrap();
        assert_eq!(
            verified.principal,
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
    }

    #[test]
    fn missing_named_profile_cannot_fall_back_to_default() {
        let result = Credentials::select(Some("missing"), None, None, None, |name| {
            if name == "default" {
                Ok(fixture(3))
            } else {
                Err(input_error("profile missing"))
            }
        });
        assert!(matches!(result, Err((2, _))));
    }

    #[test]
    fn no_credentials_selects_the_default_profile() {
        let credentials = Credentials::select(None, None, None, None, |name| {
            assert_eq!(name, "default");
            Ok(fixture(3))
        })
        .unwrap();
        assert_eq!(
            credentials.public_key().unwrap(),
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
        );
    }

    #[test]
    fn existing_environment_credentials_do_not_read_native_storage() {
        let nostr = Credentials::select(None, Some(fixture(3)), None, None, |_| {
            panic!("environment signing key should work independently of storage")
        });
        assert!(matches!(nostr, Ok(Credentials::Nostr(_))));
        let jwt = Credentials::select(
            None,
            None,
            Some(Zeroizing::new("a.b.c".to_owned())),
            None,
            |_| panic!("JWT should work independently of storage"),
        );
        assert!(matches!(jwt, Ok(Credentials::Jwt { .. })));
    }
}

#[cfg(test)]
mod federated_tests {
    use super::*;
    #[test]
    fn workload_bearer_can_use_read_only_post_queries() {
        let c = Credentials::Workload {
            token: Zeroizing::new("fixture".into()),
            selector: "workload".into(),
            origin: "https://api.example".into(),
        };
        let r = Request::new(ureq::http::Method::POST, "/search", Some(b"{}".to_vec()));
        let mut h = HeaderMap::new();
        assert!(
            c.headers(
                &r,
                &Url::parse("https://api.example/projects/p/search").unwrap(),
                &mut h
            )
            .is_ok()
        );
        assert_eq!(h["tixology-auth-profile"], "workload");
    }
}

#[cfg(test)]
mod nonce_challenges {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    #[test]
    fn resource_proof_retries_a_watch_challenge_with_one_new_jti() {
        let server = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let origin = format!("http://{}", server.local_addr().unwrap());
        let url = Url::parse(&format!("{origin}/projects/p/watch?task=a")).unwrap();
        let (sent, received) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut first = None;
            for attempt in 0..2 {
                let (mut stream, _) = server.accept().unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                let mut proof = None;
                while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                    if let Some((k, v)) = line.trim_end().split_once(':')
                        && k.eq_ignore_ascii_case("dpop")
                    {
                        let claims: serde_json::Value = serde_json::from_slice(
                            &B64.decode(v.trim().split('.').nth(1).unwrap()).unwrap(),
                        )
                        .unwrap();
                        proof = Some(claims);
                    }
                    line.clear();
                }
                let proof = proof.unwrap();
                if attempt == 0 {
                    assert!(proof.get("nonce").is_none());
                    first = Some(proof["jti"].clone());
                } else {
                    assert_eq!(proof["nonce"], "resource-challenge");
                    assert_ne!(first.as_ref(), Some(&proof["jti"]));
                }
                stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: dpop error=\"use_dpop_nonce\"\r\nDPoP-Nonce: resource-challenge\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
            sent.send(()).unwrap();
        });
        let c = Credentials::Oidc {
            issuer: "https://issuer.example".into(),
            subject: "agent".into(),
            origin,
            selector: "staff".into(),
            token: Zeroizing::new(format!("e30.e30.{}", "A".repeat(86))),
            dpop_secret: Some(Zeroizing::new(format!("{:064x}", 1))),
        };
        let request = Request::new(ureq::http::Method::GET, "/watch?task=a", None);
        assert!(crate::connect_watch(request, url, &c).is_err());
        // If the client skips the retry, fail before waiting on the server.
        received.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
    }
    use std::time::Duration;
}
