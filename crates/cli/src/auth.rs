use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};

use tixology_identity::{public_key, sign, sign_dpop};
use ureq::http::{
    HeaderMap, HeaderValue,
    header::{AUTHORIZATION, HeaderName},
};
use url::Url;
use zeroize::Zeroizing;

use crate::{CliError, Request, Result, failure, input_error};

pub(crate) enum Credentials {
    Nostr(Zeroizing<String>),
    Jwt {
        token: Zeroizing<String>,
        dpop_secret: Option<Zeroizing<String>>,
    },
}

impl Credentials {
    pub(crate) fn from_env() -> std::result::Result<Self, CliError> {
        let nostr = secret("TIXOLOGY_SECRET_KEY")?;
        let token = secret("TIXOLOGY_ACCESS_TOKEN")?;
        let dpop_secret = secret("TIXOLOGY_DPOP_SECRET_KEY")?;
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
            (None, None, None) => Err(input_error(
                "set TIXOLOGY_SECRET_KEY or TIXOLOGY_ACCESS_TOKEN",
            )),
        }
    }

    pub(crate) fn public_key(&self) -> Result<String> {
        match self {
            Self::Nostr(secret) => Ok(public_key(secret)?),
            Self::Jwt { .. } => Err("pubkey requires TIXOLOGY_SECRET_KEY".into()),
        }
    }

    pub(crate) fn headers(
        &self,
        request: &Request,
        url: &Url,
        headers: &mut HeaderMap,
    ) -> std::result::Result<(), CliError> {
        let method = request.method.as_str();
        let body = request
            .body
            .as_ref()
            .map(|bytes| bytes.as_slice())
            .unwrap_or_default();
        let authorization = match self {
            Self::Nostr(secret) => {
                let (now, nonce) = signing_inputs()?;
                let signed =
                    sign(secret, url.as_str(), method, body, now, &nonce).map_err(|error| {
                        match error {
                            tixology_identity::Error::SecretKey => input_error(error),
                            _ => failure(error),
                        }
                    })?;
                sensitive_header(&signed)?
            }
            Self::Jwt { token, dpop_secret } => {
                let scheme = if let Some(secret) = dpop_secret {
                    let (now, nonce) = signing_inputs()?;
                    let proof = sign_dpop(secret, token, method, url.as_str(), body, now, &nonce)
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
            Self::Jwt { token, .. } => message.replace(token.as_str(), "[redacted]"),
            Self::Nostr(_) => message.to_owned(),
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

fn signing_inputs() -> std::result::Result<(i64, String), CliError> {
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
