//! Run the trusted release selector inside the existing signing broker.

use std::{
    env,
    ffi::{OsStr, OsString},
    path::PathBuf,
};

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
    with_selector(
        host,
        expected_signer,
        home,
        env::var_os("TIXOLOGY_CODEX_RELEASE_PIN").as_deref(),
    )
}

fn with_selector(
    host: Vec<OsString>,
    expected_signer: String,
    home: Option<PathBuf>,
    pin: Option<&OsStr>,
) -> Vec<OsString> {
    if pin.is_none() && !home.is_some_and(|path| path.join("tixology-releases").is_dir()) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_pin_always_enters_selector_even_without_a_registry() {
        let host = vec![OsString::from("codex"), OsString::from("exec")];
        let home = tempfile::tempdir().unwrap();
        let home = Some(home.path().to_owned());
        assert_eq!(
            with_selector(host.clone(), "signer".into(), home.clone(), None),
            host
        );
        for pin in ["", "explicit-pin"] {
            let selected = with_selector(
                host.clone(),
                "signer".into(),
                home.clone(),
                Some(OsStr::new(pin)),
            );
            assert_eq!(selected[0], "python3");
            assert!(selected.ends_with(&host));
        }
    }
}
