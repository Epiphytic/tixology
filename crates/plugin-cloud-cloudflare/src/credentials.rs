//! Cloudflare credential onboarding policy, R2 key derivation, environment
//! scrubbing, and token issuance with fail-closed rollback.
//! Native replacement for the retired `deploy/cloudflare/credentials.py`.

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

pub const CLOUDFLARE_API_TOKEN_ENV: &str = "CLOUDFLARE_API_TOKEN";

pub const SCRUBBED_ENV_VARS: &[&str] = &[
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_TOKEN_ISSUER",
    "CLOUDFLARE_R2_BOOTSTRAP_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "CF_ACCOUNT_ID",
    "CLOUDFLARE_API_KEY",
    "CF_API_KEY",
    "CLOUDFLARE_EMAIL",
    "CF_EMAIL",
    "CF_API_TOKEN",
    "CLOUDFLARE_API_BASE_URL",
    "WRANGLER_API_BASE_URL",
    "DEBUG",
    "WRANGLER_LOG",
    "WRANGLER_LOG_SANITIZE",
    "R2_SECRET_ACCESS_KEY",
    "AWS_SECRET_ACCESS_KEY",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialPurpose {
    Terraform,
    R2,
}

#[derive(Clone, PartialEq, Eq)]
pub struct IssuedToken {
    pub id: String,
    pub value: String,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToken")
            .field("id", &self.id)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct R2Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl fmt::Debug for R2Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("R2Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .finish()
    }
}

pub fn validate_hex_id(value: &str) -> Result<&str, PluginError> {
    if value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(value)
    } else {
        Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_cloudflare_id",
            "expected a lowercase 32-digit hexadecimal Cloudflare resource ID",
        ))
    }
}

pub fn validate_bucket_name(value: &str) -> Result<&str, PluginError> {
    let bytes = value.as_bytes();
    let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if (3..=63).contains(&bytes.len())
        && valid_edge(bytes[0])
        && valid_edge(bytes[bytes.len() - 1])
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        Ok(value)
    } else {
        Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_bucket_name",
            "bucket name must be 3..=63 lowercase alphanumeric or hyphen characters",
        ))
    }
}

pub fn build_token_policies(
    purpose: CredentialPurpose,
    account: &str,
    groups: &BTreeMap<String, String>,
    zones: &[String],
    bucket: Option<&str>,
) -> Result<Vec<Value>, PluginError> {
    let acct = validate_hex_id(account)?;
    let allow = |group: &str, resources: Value| -> Result<Value, PluginError> {
        let gid = groups.get(group).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "missing_permission_group",
                format!("missing Cloudflare permission group '{group}'"),
            )
        })?;
        validate_hex_id(gid)?;
        Ok(json!({
            "effect": "allow",
            "resources": resources,
            "permission_groups": [{ "id": gid }]
        }))
    };

    match purpose {
        CredentialPurpose::Terraform => {
            if zones.is_empty() {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "missing_zone_ids",
                    "at least one deployment zone ID is required for terraform credentials",
                ));
            }
            let account_res = json!({ format!("com.cloudflare.api.account.{acct}"): "*" });
            let mut zone_map = serde_json::Map::new();
            for z in zones {
                validate_hex_id(z)?;
                zone_map.insert(
                    format!("com.cloudflare.api.account.zone.{z}"),
                    Value::String("*".to_owned()),
                );
            }
            Ok(vec![
                allow("Workers Scripts Write", account_res)?,
                allow("Workers Routes Write", Value::Object(zone_map))?,
            ])
        }
        CredentialPurpose::R2 => {
            let b = validate_bucket_name(bucket.ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "missing_bucket_name",
                    "R2 bucket name is required for r2 credentials",
                )
            })?)?;
            let resource = format!("com.cloudflare.edge.r2.bucket.{acct}_default_{b}");
            Ok(vec![allow(
                "Workers R2 Storage Bucket Item Write",
                json!({ resource: "*" }),
            )?])
        }
    }
}

pub fn derive_r2_credentials(token: &IssuedToken) -> Result<R2Credentials, PluginError> {
    let access_key_id = validate_hex_id(&token.id)?.to_owned();
    let secret_access_key = hex::encode(Sha256::digest(token.value.as_bytes()));
    Ok(R2Credentials {
        access_key_id,
        secret_access_key,
    })
}

pub fn scrub_env(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    env.iter()
        .filter(|(k, _)| !SCRUBBED_ENV_VARS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

pub fn parse_env_settings(raw: &str) -> Result<BTreeMap<String, String>, PluginError> {
    let mut result = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, mut value)) = line.split_once('=') else {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_env_line",
                "expected KEY=VALUE literal assignment",
            ));
        };
        let valid_key = !key.is_empty()
            && (key.as_bytes()[0].is_ascii_uppercase() || key.as_bytes()[0] == b'_')
            && key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !valid_key || result.contains_key(key) || value.contains('\0') {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_env_key",
                "expected unique valid uppercase assignment key",
            ));
        }
        if value.starts_with('"') || value.starts_with('\'') {
            let quote = value.chars().next().unwrap();
            if value.len() < 2 || !value.ends_with(quote) {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "unclosed_env_quote",
                    "unclosed quote in environment assignment",
                ));
            }
            value = &value[1..value.len() - 1];
        }
        result.insert(key.to_owned(), value.to_owned());
    }
    Ok(result)
}

/// Update or append literal `KEY=VALUE` lines in raw `.env` bytes while
/// preserving comments, quoting, and existing line endings on untouched lines.
/// Native replacement for the retired `deploy/cloudflare/credentials.py::save_env`.
pub fn save_env_bytes(raw: &[u8], changes: &[(String, String)]) -> Vec<u8> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\n' {
            lines.push(raw[start..=i].to_vec());
            i += 1;
            start = i;
        } else if raw[i] == b'\r' {
            if i + 1 < raw.len() && raw[i + 1] == b'\n' {
                lines.push(raw[start..=i + 1].to_vec());
                i += 2;
            } else {
                lines.push(raw[start..=i].to_vec());
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    if start < raw.len() {
        lines.push(raw[start..].to_vec());
    }

    let mut remaining: Vec<(&str, &str)> = changes
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    for line in &mut lines {
        let name = line
            .iter()
            .position(|&b| b == b'=')
            .map_or(&line[..], |idx| &line[..idx]);
        if let Ok(name_str) = std::str::from_utf8(name)
            && let Some(pos) = remaining.iter().position(|(k, _)| *k == name_str)
        {
            let (k, v) = remaining.remove(pos);
            *line = format!("{k}={v}\n").into_bytes();
        }
    }

    if let Some(last) = lines.last_mut()
        && !last.ends_with(b"\n")
    {
        last.push(b'\n');
    }
    for (k, v) in remaining {
        lines.push(format!("{k}={v}\n").into_bytes());
    }

    let mut out = Vec::with_capacity(lines.iter().map(Vec::len).sum());
    for line in lines {
        out.extend_from_slice(&line);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketMetadata {
    pub name: String,
    pub jurisdiction: Option<String>,
    pub managed_domain_enabled: bool,
    pub custom_domains: Vec<String>,
}

pub trait CloudflareTokenApi {
    fn create_token(
        &mut self,
        account: &str,
        name: &str,
        policies: &[Value],
    ) -> Result<IssuedToken, PluginError>;
    /// Create a token while keeping its ID available for rollback even when
    /// `value` is missing or empty.
    fn create_token_maybe_value(
        &mut self,
        account: &str,
        name: &str,
        policies: &[Value],
    ) -> Result<(String, Option<String>), PluginError> {
        let token = self.create_token(account, name, policies)?;
        Ok((token.id, Some(token.value)))
    }
    fn delete_token(
        &mut self,
        account: &str,
        token_id: &str,
    ) -> Result<Option<String>, PluginError>;
    fn get_token_exists(&mut self, account: &str, token_id: &str) -> Result<bool, PluginError>;
    fn get_bucket(
        &mut self,
        account: &str,
        name: &str,
    ) -> Result<Option<BucketMetadata>, PluginError>;
    fn create_bucket(&mut self, account: &str, name: &str) -> Result<BucketMetadata, PluginError>;
}

pub fn issue_token_with_rollback<A, F>(
    api: &mut A,
    account: &str,
    name: &str,
    grants: &[Value],
    deliver: F,
) -> Result<(), PluginError>
where
    A: CloudflareTokenApi,
    F: FnOnce(&IssuedToken) -> Result<(), PluginError>,
{
    let acct = validate_hex_id(account)?;
    let (raw_id, raw_value) = api.create_token_maybe_value(acct, name, grants)?;
    let token_id = validate_hex_id(&raw_id)
        .map_err(|_| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "malformed_token_id_unrevoked",
                "Cloudflare returned a malformed token ID; newly created token could not be revoked automatically",
            )
        })?
        .to_owned();
    let valid_value = raw_value.as_deref().filter(|v| {
        !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    let outcome = if let Some(val) = valid_value {
        let token = IssuedToken {
            id: token_id.clone(),
            value: val.to_owned(),
        };
        deliver(&token)
    } else {
        Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_token_value",
            "Cloudflare returned an invalid or missing token value",
        ))
    };

    if let Err(orig_err) = outcome {
        let deleted = api.delete_token(acct, &token_id);
        match deleted {
            Ok(None) => {
                if api.get_token_exists(acct, &token_id).unwrap_or(true) {
                    return Err(PluginError::new(
                        PluginErrorKind::Lifecycle,
                        "token_revocation_unconfirmed",
                        format!(
                            "token still exists after deletion attempt ({token_id}); original error: {}",
                            orig_err.message
                        ),
                    ));
                }
            }
            Ok(Some(confirmed)) if confirmed == token_id => {}
            _ => {
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "token_revocation_unconfirmed",
                    format!(
                        "could not confirm revocation for token ID {token_id}; original error: {}",
                        orig_err.message
                    ),
                ));
            }
        }
        return Err(orig_err);
    }
    Ok(())
}

pub fn ensure_private_r2_bucket<A: CloudflareTokenApi>(
    api: &mut A,
    account: &str,
    name: &str,
) -> Result<BucketMetadata, PluginError> {
    let acct = validate_hex_id(account)?;
    let bucket = validate_bucket_name(name)?;
    let meta = match api.get_bucket(acct, bucket)? {
        Some(existing) => existing,
        None => api.create_bucket(acct, bucket)?,
    };
    if meta.name != bucket || !matches!(meta.jurisdiction.as_deref(), None | Some("default")) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "unexpected_bucket_jurisdiction",
            "expected the configured default-jurisdiction R2 bucket",
        ));
    }
    if meta.managed_domain_enabled {
        return Err(PluginError::new(
            PluginErrorKind::PermissionDenied,
            "public_r2_bucket",
            "state bucket is public through r2.dev",
        ));
    }
    if !meta.custom_domains.is_empty() {
        return Err(PluginError::new(
            PluginErrorKind::PermissionDenied,
            "public_r2_custom_domain",
            "state bucket has custom domains attached",
        ));
    }
    Ok(meta)
}
