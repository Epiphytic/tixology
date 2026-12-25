//! Cloudflare account, zone, and state-bucket discovery helpers.
//! Native replacement for the retired `deploy/cloudflare/discovery.py` with zero hardcoded bucket defaults.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

use crate::credentials::{validate_bucket_name, validate_hex_id};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneSummary {
    pub id: String,
    pub name: String,
    pub account_id: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryRequest {
    pub account_id: Option<String>,
    pub dev_hostname: Option<String>,
    pub prod_hostname: Option<String>,
    pub state_bucket: Option<String>,
}

pub fn validate_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for (idx, label) in labels.iter().enumerate() {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        let is_last = idx + 1 == labels.len();
        let first_ok = if is_last {
            bytes[0].is_ascii_lowercase()
        } else {
            bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()
        };
        let last_ok =
            bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit();
        if !first_ok
            || !last_ok
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }
    true
}

pub fn collect_unique_pages<'a, T>(
    pages: impl IntoIterator<Item = &'a [T]>,
    id_of: impl Fn(&T) -> &str,
) -> Result<Vec<&'a T>, PluginError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for page in pages {
        if page.is_empty() {
            break;
        }
        for row in page {
            let id = id_of(row);
            if !seen.insert(id) {
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "duplicate_page_id",
                    "Cloudflare returned duplicate IDs while paging",
                ));
            }
            out.push(row);
        }
    }
    Ok(out)
}

pub fn choose_account(
    accounts: &[AccountSummary],
    selected: Option<&str>,
) -> Result<String, PluginError> {
    if let Some(sel) = selected {
        validate_hex_id(sel)?;
        if accounts.iter().any(|a| a.id == sel) {
            return Ok(sel.to_owned());
        }
        return Err(PluginError::new(
            PluginErrorKind::PermissionDenied,
            "account_inaccessible",
            "configured Cloudflare account is inaccessible in the current identity",
        ));
    }
    match accounts {
        [] => Err(PluginError::new(
            PluginErrorKind::NotFound,
            "no_accounts",
            "no accessible Cloudflare accounts were returned",
        )),
        [single] => Ok(single.id.clone()),
        _ => Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "ambiguous_account",
            "multiple Cloudflare accounts are accessible; supply an explicit account_id",
        )),
    }
}

pub fn select_authoritative_zone<'a>(
    zones: &'a [ZoneSummary],
    account_id: &str,
    hostname: &str,
) -> Result<&'a ZoneSummary, PluginError> {
    if !validate_dns_hostname(hostname) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_hostname",
            "expected a lowercase DNS hostname",
        ));
    }
    let mut matches: Vec<&ZoneSummary> = zones
        .iter()
        .filter(|z| {
            z.status == "active"
                && z.account_id == account_id
                && (hostname == z.name || hostname.ends_with(&format!(".{}", z.name)))
        })
        .collect();
    matches.sort_by_key(|z| std::cmp::Reverse(z.name.len()));
    match matches.as_slice() {
        [] => Err(PluginError::new(
            PluginErrorKind::NotFound,
            "zone_not_found",
            "could not identify one active authoritative zone for hostname",
        )),
        [first, second, ..] if first.name == second.name => Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "ambiguous_zone",
            "multiple active authoritative zones match hostname",
        )),
        [best, ..] => Ok(*best),
    }
}

pub fn discover_deployment_settings(
    req: &DiscoveryRequest,
    existing: &BTreeMap<String, String>,
    accounts: &[AccountSummary],
    zones: &[ZoneSummary],
) -> Result<BTreeMap<String, String>, PluginError> {
    let mut changes = BTreeMap::new();
    let mut select = |key: &str, supplied: Option<&str>| -> Result<Option<String>, PluginError> {
        let current = existing
            .get(key)
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty());
        if let (Some(curr), Some(sup)) = (current, supplied)
            && curr != sup
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "setting_conflict",
                format!("{key} differs from the existing configuration"),
            ));
        }
        if let Some(sup) = supplied
            && current.is_none()
        {
            changes.insert(key.to_owned(), sup.to_owned());
        }
        Ok(supplied.or(current).map(str::to_owned))
    };

    let selected_acct = select("CLOUDFLARE_ACCOUNT_ID", req.account_id.as_deref())?;
    let account = choose_account(accounts, selected_acct.as_deref())?;
    let account = validate_hex_id(&account)?.to_owned();
    select("CLOUDFLARE_ACCOUNT_ID", Some(&account))?;

    let mut seen_hosts = BTreeSet::new();
    for (site, supplied) in [
        ("DEV", req.dev_hostname.as_deref()),
        ("PROD", req.prod_hostname.as_deref()),
    ] {
        let host_key = format!("{site}_HOSTNAME");
        let host = select(&host_key, supplied)?.ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "missing_hostname",
                format!("supply a lowercase DNS hostname for {site}"),
            )
        })?;
        if !validate_dns_hostname(&host) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_hostname",
                format!("{host_key} must be a lowercase DNS hostname"),
            ));
        }
        if !seen_hosts.insert(host.clone()) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "duplicate_hostname",
                "dev and prod hostnames must be distinct",
            ));
        }
        let zone = select_authoritative_zone(zones, &account, &host)?;
        let zone_id = validate_hex_id(&zone.id)?.to_owned();
        select(&format!("{site}_ZONE_ID"), Some(&zone_id))?;
    }

    let bucket = select("R2_STATE_BUCKET", req.state_bucket.as_deref())?.ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_bucket_name",
            "supply an explicit R2 state bucket name (no hardcoded default)",
        )
    })?;
    validate_bucket_name(&bucket)?;

    Ok(changes)
}
