use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::Result;

pub(super) fn adjacent_helper(current: &Path, name: &str) -> Result<PathBuf> {
    let path = current.with_file_name(name);
    let uid = unsafe { libc::geteuid() };
    for ancestor in path.ancestors().skip(1) {
        let info = fs::symlink_metadata(ancestor)?;
        if !info.is_dir() || ![0, uid].contains(&info.uid()) || info.mode() & 0o022 != 0 {
            return Err("unsafe agent helper directory".into());
        }
    }
    let info = fs::symlink_metadata(&path)?;
    if !info.is_file()
        || ![0, uid].contains(&info.uid())
        || info.mode() & 0o7022 != 0
        || info.mode() & 0o111 == 0
    {
        return Err("unsafe agent helper executable".into());
    }
    Ok(path)
}

pub(super) fn private_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != unsafe { libc::geteuid() }
        || info.mode() & 0o7777 != 0o600
        || info.nlink() != 1
    {
        return Err("expected an owned, private mode 0600 file".into());
    }
    Ok(file)
}

fn private_json(file: &File, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("private input exceeds its size limit".into());
    }
    Ok(bytes)
}

pub(super) fn signed_input(path: &Path, expected: &str) -> Result<File> {
    let file = private_file(path)?;
    let bytes = private_json(&file, 16 * 1024)?;
    let value: Value = serde_json::from_slice(&bytes)?;
    let action = &value["value"]["action"];
    let matches = action.as_str() == Some(expected)
        || (expected == "register"
            && action
                .as_object()
                .is_some_and(|row| row.len() == 1 && row.contains_key(expected)));
    if !matches {
        return Err("signed lifecycle action does not match the requested operation".into());
    }
    // Supply the same inspected bytes even if the source file is later replaced.
    use std::io::Write;
    let mut snapshot = tempfile::tempfile()?;
    snapshot.write_all(&bytes)?;
    snapshot.rewind()?;
    Ok(snapshot)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Desired {
    revision: u64,
    #[serde(default, rename = "ci_generation")]
    _ci_generation: u64,
    config: ListenerConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListenerConfig {
    agents: Vec<Listener>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Listener {
    id: String,
    ci: Option<Value>,
}

pub(super) fn effective_config(root: &Path) -> Result<Value> {
    let info = fs::symlink_metadata(root)?;
    if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o7777 != 0o700 {
        return Err("expected an owned, private mode 0700 daemon root".into());
    }
    let file = private_file(&root.join("desired.json"))?;
    let desired: Desired = serde_json::from_slice(&private_json(&file, 128 * 1024)?)?;
    let mut ids = std::collections::BTreeSet::new();
    if desired.revision == 0
        || desired.config.agents.len() > 500
        || !desired.config.agents.iter().all(|agent| {
            !agent.id.is_empty()
                && agent.id.len() <= 64
                && agent
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                && ids.insert(agent.id.as_str())
        })
    {
        return Err("invalid accepted daemon configuration".into());
    }
    let ci: Vec<_> = desired
        .config
        .agents
        .iter()
        .filter(|listener| listener.ci.is_some())
        .map(|listener| &listener.id)
        .collect();
    let mut result = json!({"revision": desired.revision, "agents": ids});
    if !ci.is_empty() {
        result["ci_listeners"] = json!(ci);
    }
    Ok(result)
}
