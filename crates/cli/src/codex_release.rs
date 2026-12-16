//! Run the trusted release selector inside the existing signing broker.

use std::{env, ffi::OsString, path::PathBuf};

const REGISTRY: &str =
    include_str!("../../../integrations/agent-turn/scripts/codex_release_registry.py");
const LAUNCHER: &str =
    include_str!("../../../integrations/agent-turn/scripts/codex_release_launch.py");
const BOOTSTRAP: &str = r#"
import sys
import types
registry = types.ModuleType("codex_release_registry")
sys.modules[registry.__name__] = registry
exec(compile(sys.argv.pop(1), "<bundled Codex release registry>", "exec"), registry.__dict__)
exec(compile(sys.argv.pop(1), "<bundled Codex release launcher>", "exec"))
"#;

pub(super) fn command(host: Vec<OsString>, expected_signer: String) -> Vec<OsString> {
    let home = env::var_os("CODEX_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".codex")));
    if !home.is_some_and(|path| path.join("tixology-releases").is_dir()) {
        return host;
    }
    [
        OsString::from("python3"),
        "-I".into(),
        "-B".into(),
        "-c".into(),
        BOOTSTRAP.into(),
        REGISTRY.into(),
        LAUNCHER.into(),
        expected_signer.into(),
    ]
    .into_iter()
    .chain(host)
    .collect()
}
