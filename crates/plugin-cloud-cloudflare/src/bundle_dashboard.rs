//! Deterministic dashboard asset bundling for Cloudflare Workers.
//! Mirrors `deploy/cloudflare/bundle_dashboard.py`.

use std::{collections::BTreeMap, fs, path::Path};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tixology_plugin_sdk::{PluginError, PluginErrorKind, validate::is_safe_relative_path};

pub const DASHBOARD_FILES: &[(&str, &[&str])] = &[
    ("text/html; charset=utf-8", &["index.html"]),
    ("text/css", &["dashboard.css"]),
    (
        "text/javascript",
        &[
            "dashboard.mjs",
            "client-worker.mjs",
            "explorer.mjs",
            "platform.mjs",
            "status.mjs",
            "session.mjs",
            "selection.mjs",
            "auth.js",
            "graph.js",
            "platform.js",
            "status.js",
        ],
    ),
    (
        "application/wasm",
        &[
            "auth_bg.wasm",
            "graph_bg.wasm",
            "platform_bg.wasm",
            "status_bg.wasm",
        ],
    ),
];

const WORKER_ENTRY: &str = r#"
import Worker from "./index.js";
export { Project } from "./index.js";
export default class extends Worker {
    fetch(request) {
        return serve(request, assets) ?? super.fetch(request);
    }
}
"#;

pub fn build_dashboard_assets(
    source_dir: &Path,
) -> Result<BTreeMap<String, [String; 2]>, PluginError> {
    let mut assets = BTreeMap::new();
    for (mime, names) in DASHBOARD_FILES {
        for name in *names {
            if !is_safe_relative_path(name) {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_asset_path",
                    "dashboard asset path must be a safe relative path",
                ));
            }
            let full = source_dir.join(name);
            let meta = fs::symlink_metadata(&full).map_err(|_| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "missing_dashboard_asset",
                    format!("missing dashboard asset '{name}'"),
                )
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(PluginError::new(
                    PluginErrorKind::Io,
                    "unsafe_asset_file",
                    format!("dashboard asset '{name}' must be a regular file"),
                ));
            }
            let bytes = fs::read(&full).map_err(|_| {
                PluginError::new(
                    PluginErrorKind::Io,
                    "asset_read_failed",
                    format!("failed to read dashboard asset '{name}'"),
                )
            })?;
            let route = if *name == "index.html" {
                "/dashboard/".to_owned()
            } else {
                format!("/dashboard/{name}")
            };
            assets.insert(route, [(*mime).to_owned(), STANDARD.encode(bytes)]);
        }
    }
    Ok(assets)
}

pub fn bundle_dashboard_files(
    source_dir: &Path,
    onboarding_mjs: &str,
) -> Result<String, PluginError> {
    let assets = build_dashboard_assets(source_dir)?;
    let encoded = serde_json::to_string(&assets).map_err(|_| {
        PluginError::new(
            PluginErrorKind::Io,
            "bundle_serialize_failed",
            "failed to serialize dashboard assets",
        )
    })?;
    Ok(format!(
        "{onboarding_mjs}\nconst assets = {encoded};\n{WORKER_ENTRY}"
    ))
}
