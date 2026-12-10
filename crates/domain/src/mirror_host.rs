//! Host configuration for the GitHub transport.

use serde::Deserialize;

use crate::mirror_delivery::Target;

pub const CONFIG: &str = "TIXOLOGY_GITHUB_MIRROR_TARGETS";
pub const API: &str = "https://api.github.com/graphql";
pub const TIMEOUT_SECONDS: u64 = 10;
pub const INTERVAL_SECONDS: i64 = 60;
pub const MAX_EVENTS_PER_PASS: usize = 8;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

pub const CREDENTIALS_DENIED: &str = "credentials_denied";
pub const REMOTE_UNAVAILABLE: &str = "remote_unavailable";

pub fn http_failure(status: u16, rate_limit_remaining: Option<&str>) -> &'static str {
    match status {
        429 => "rate_limited",
        403 if rate_limit_remaining == Some("0") => "rate_limited",
        401 | 403 => CREDENTIALS_DENIED,
        _ => REMOTE_UNAVAILABLE,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub project: String,
    repository: String,
    branch: String,
    pub base_sha: String,
    pub alias: Option<String>,
    pub token: Option<String>,
}

impl Credential {
    pub fn matches(&self, project: &str, target: &Target) -> bool {
        self.project == project
            && self.repository == target.repository
            && self.branch == target.branch
    }
}

pub fn credentials(input: &str) -> Option<Vec<Credential>> {
    let credentials: Vec<Credential> = serde_json::from_str(input).ok()?;
    let mut targets = std::collections::HashSet::new();
    for credential in &credentials {
        if tixology::validate_id(&credential.project).is_err()
            || credential.repository.is_empty()
            || credential.branch.is_empty()
            || !match (&credential.alias, &credential.token) {
                (Some(alias), None) => tixology::validate_id(alias).is_ok(),
                (None, Some(token)) => valid_token(token),
                _ => false,
            }
            || credential.base_sha.len() != 40
            || !credential
                .base_sha
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            || !targets.insert((
                &credential.project,
                &credential.repository,
                &credential.branch,
            ))
        {
            return None;
        }
    }
    Some(credentials)
}

pub fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic())
}

#[cfg(feature = "mirror-fixture")]
pub const FIXTURE_URL: &str = "TIXOLOGY_GITHUB_MIRROR_FIXTURE_URL";

#[cfg(feature = "mirror-fixture")]
pub fn valid_fixture_url(url: &str) -> bool {
    url.strip_prefix("http://127.0.0.1:")
        .and_then(|url| url.strip_suffix("/graphql"))
        .is_some_and(|port| {
            !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        })
}
