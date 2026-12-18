use std::{env, path::PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::{keystore, nostr_public_key, validate_id};

use super::{Check, json_file};

#[derive(Deserialize)]
struct Pointer {
    profile: String,
    public_key: String,
}

pub(super) struct Selection {
    pub(super) origin: Option<String>,
    pub(super) project: Option<String>,
    pub(super) profile: String,
    pub(super) keys: Vec<String>,
}

pub(super) fn select(
    mut origin: Option<String>,
    mut project: Option<String>,
    mut profile: Option<String>,
    pointer: Option<PathBuf>,
    expected: Option<String>,
) -> Result<Selection, Check> {
    let mut keys = Vec::new();
    if let Some(expected) = expected {
        if nostr_public_key(&expected).is_err() {
            return Err(Check::warning(
                "expected_signer_invalid",
                "Use the public signer key from the original enrollment.",
            ));
        }
        keys.push(expected);
    }
    let workspace = env::var_os("TIXOLOGY_TURN_WORKSPACE").map(PathBuf::from);
    let pin = env::var("TIXOLOGY_TURN_WORKSPACE_PIN").ok();
    if workspace.is_some() || pin.is_some() {
        let invalid = || {
            Check::warning(
                "workspace_pin_invalid",
                "Relaunch from the enrolled workspace with its original launcher pin.",
            )
        };
        if workspace.is_none_or(|path| !path.is_absolute() || !path.is_dir())
            || profile.is_some()
            || pointer.is_some()
        {
            return Err(invalid());
        }
        let pin = pin.filter(|pin| pin.len() <= 4096).ok_or_else(invalid)?;
        let pin: Vec<String> = serde_json::from_str(&pin).map_err(|_| invalid())?;
        let [kind, pinned_origin, pinned_project, pinned_profile, key] = pin.as_slice() else {
            return Err(invalid());
        };
        if kind != "workspace"
            || nostr_public_key(key).is_err()
            || crate::canonical_origin(pinned_origin).is_err()
            || validate_id(pinned_project).is_err()
        {
            return Err(invalid());
        }
        if origin.as_ref().is_some_and(|value| value != pinned_origin)
            || project
                .as_ref()
                .is_some_and(|value| value != pinned_project)
        {
            return Err(Check::warning(
                "workspace_target_mismatch",
                "Use the origin and project already pinned by the launcher.",
            ));
        }
        origin = Some(pinned_origin.clone());
        project = Some(pinned_project.clone());
        profile = Some(pinned_profile.clone());
        keys.push(key.clone());
    }
    if let Some(path) = pointer {
        let invalid = || {
            Check::warning(
                "identity_pointer_invalid",
                "Select the enrollment's absolute public identity pointer.",
            )
        };
        if !path.is_absolute() {
            return Err(invalid());
        }
        let pointer: Pointer = serde_json::from_value(json_file(&path).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        if nostr_public_key(&pointer.public_key).is_err()
            || profile
                .as_ref()
                .is_some_and(|profile| profile != &pointer.profile)
        {
            return Err(invalid());
        }
        profile = Some(pointer.profile);
        keys.push(pointer.public_key);
    }
    if profile.is_none() && crate::session::active()
        && let Some(binding) = crate::scope_config::default_signing_binding(origin.as_deref(),project.as_deref())
            .map_err(|_| Check::warning(
                "git_scope_selection_failed",
                "Check the Git enrollment and launcher target, or select the original session profile explicitly.",
            ))?
    {
        origin = Some(binding.origin);
        project = Some(binding.project);
        profile = Some(binding.profile);
        keys.push(binding.public_key);
    }
    let profile = profile.unwrap_or_else(|| keystore::DEFAULT_PROFILE.to_owned());
    if keystore::profile_name(&profile).is_err() {
        return Err(Check::warning(
            "profile_invalid",
            "Select the inherited session's valid profile.",
        ));
    }
    Ok(Selection {
        origin,
        project,
        profile,
        keys,
    })
}

pub(super) struct Turn {
    pub(super) claim: String,
    pub(super) ticket: String,
    value: Value,
}

impl Turn {
    pub(super) fn read(selection: &Selection) -> Result<Option<Self>, Check> {
        let Some(path) = env::var_os("TIXOLOGY_TURN_BINDING").map(PathBuf::from) else {
            return Ok(None);
        };
        let invalid = || {
            Check::warning(
                "binding_invalid",
                "Recover the original private turn binding from the launcher.",
            )
        };
        if !path.is_absolute() {
            return Err(invalid());
        }
        let value = super::private_json_file(&path).map_err(|_| invalid())?;
        let id = |name: &str| value[name].as_str().filter(|id| validate_id(id).is_ok());
        let (Some(claim), Some(ticket), Some(project)) = (id("claim"), id("ticket"), id("project"))
        else {
            return Err(invalid());
        };
        if selection
            .project
            .as_deref()
            .is_some_and(|configured| configured != project)
            || value.get("origin").is_some_and(|raw| {
                selection
                    .origin
                    .as_ref()
                    .is_some_and(|origin| raw != origin.as_str())
            })
        {
            return Err(Check::warning(
                "binding_target_mismatch",
                "Recover the original binding in the same project and origin.",
            ));
        }
        Ok(Some(Self {
            claim: claim.to_owned(),
            ticket: ticket.to_owned(),
            value,
        }))
    }

    pub(super) fn matches(&self, selection: &Selection, signer: &str) -> bool {
        if ["generation", "origin", "signer"]
            .iter()
            .any(|name| self.value.get(name).is_some())
        {
            return selection
                .origin
                .as_deref()
                .zip(selection.project.as_deref())
                .is_some_and(|(origin, project)| {
                    crate::agent::validate_execution_binding(&self.value, origin, project, signer)
                        .is_ok()
                });
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn inherited_doctor_uses_primary_repo_enrollment_without_keychain() {
        if env::var_os("TIX_DOCTOR_SCOPE_CHILD").is_none() {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            assert!(
                Command::new("git")
                    .args(["init", "-q"])
                    .current_dir(&root)
                    .status()
                    .unwrap()
                    .success()
            );
            let output=Command::new(env::current_exe().unwrap())
                .args(["--exact","doctor::binding::tests::inherited_doctor_uses_primary_repo_enrollment_without_keychain"])
                .current_dir(&root).env_clear().env("PATH","/usr/bin:/bin")
                .env("HOME",&root).env("XDG_CONFIG_HOME",root.join("config"))
                .env("TIX_DOCTOR_SCOPE_CHILD","1").env("TIXOLOGY_SESSION_SOCKET",root.join("fixture.sock"))
                .output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let root = env::current_dir().unwrap().canonicalize().unwrap();
        let checkout = crate::scope_config::Checkout::discover(&root)
            .unwrap()
            .unwrap();
        let public_key = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
        let origin = "https://fixture.invalid".to_owned();
        let project = "fixture".to_owned();
        crate::scope_config::Binding {
            origin: origin.clone(),
            project: project.clone(),
            profile: "repo-fixture".into(),
            public_key: public_key.clone(),
            checkout_root: Some(root),
        }
        .write(&checkout.repository_binding().unwrap())
        .unwrap();
        let selected = select(
            Some(origin.clone()),
            Some(project.clone()),
            None,
            None,
            None,
        )
        .unwrap_or_else(|check| panic!("{}", check.code));
        assert_eq!(selected.profile, "repo-fixture");
        assert_eq!(selected.keys, [public_key]);
        let explicit = select(
            Some(origin.clone()),
            Some(project),
            Some("explicit-fixture".into()),
            None,
            None,
        )
        .unwrap_or_else(|check| panic!("{}", check.code));
        assert_eq!(explicit.profile, "explicit-fixture");
        assert!(select(Some(origin), Some("wrong-project".into()), None, None, None).is_err());
    }
}
