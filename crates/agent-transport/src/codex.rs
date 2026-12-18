use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};

use crate::{
    Error, Launch, Result, StartupReceipt, TurnOutcome, native_id,
    wire::{Budget, Wire},
};

#[derive(Default)]
pub(crate) struct Codex {
    next_request: u64,
    early_completion: Option<Value>,
}

impl Codex {
    pub(crate) fn command(command: &mut Command) {
        command.args([
            "-c",
            "cli_auth_credentials_store=\"file\"",
            "-c",
            "features.apps=false",
            "-c",
            "web_search=\"disabled\"",
            "-c",
            "sandbox_workspace_write.network_access=false",
            "-c",
            "sandbox_workspace_write.exclude_slash_tmp=true",
            "-c",
            "sandbox_workspace_write.exclude_tmpdir_env_var=true",
            "app-server",
            "--listen",
            "stdio://",
        ]);
    }

    pub(crate) fn start(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        launch: &Launch,
        manifests: &[PathBuf],
    ) -> Result<StartupReceipt> {
        let initialized = self.request(
            wire,
            budget,
            "initialize",
            json!({
                "clientInfo":{"name":"tix-agent-transport","version":"1"},
                "capabilities":{"experimentalApi":true}
            }),
        )?;
        let codex_home = reported_path(&initialized["codexHome"]).ok_or(Error::IdentityMismatch)?;
        if codex_home != launch.home.join("codex") {
            return Err(Error::IdentityMismatch);
        }
        let home = codex_home
            .parent()
            .ok_or(Error::IdentityMismatch)?
            .to_owned();
        wire.send(&json!({"method":"initialized","params":{}}), budget)?;
        let mut added = BTreeSet::new();
        for (plugin, manifest) in launch.plugins.iter().zip(manifests) {
            let source = plugin.source.as_ref().ok_or(Error::InvalidLaunch)?;
            let (name, origin) = plugin.id.split_once('@').ok_or(Error::InvalidLaunch)?;
            if added.insert((source, origin)) {
                let installed =
                    self.request(wire, budget, "marketplace/add", json!({"source":source}))?;
                if installed["marketplaceName"].as_str() != Some(origin)
                    || reported_path(&installed["installedRoot"]).as_ref() != Some(source)
                {
                    return Err(Error::IdentityMismatch);
                }
            }
            let reply = self.request(
                wire,
                budget,
                "plugin/install",
                json!({"pluginName":name, "marketplacePath":manifest}),
            )?;
            if !reply["appsNeedingAuth"]
                .as_array()
                .is_some_and(Vec::is_empty)
            {
                return Err(Error::IdentityMismatch);
            }
        }
        let receipt = self.request(
            wire,
            budget,
            "thread/start",
            json!({
                "cwd":launch.worktree, "approvalPolicy":"never", "sandbox":"workspace-write",
                "model":launch.model, "ephemeral":true
            }),
        )?;
        let model = receipt["model"].as_str().ok_or(Error::IdentityMismatch)?;
        let sandbox = &receipt["sandbox"];
        if model != launch.model
            || receipt["thread"]
                .get("model")
                .is_some_and(|thread_model| thread_model.as_str() != Some(model))
            || reported_path(&receipt["cwd"]).as_ref() != Some(&launch.worktree)
            || receipt["approvalPolicy"] != "never"
            || sandbox["type"] != "workspaceWrite"
            || sandbox["networkAccess"] != false
            || sandbox["excludeSlashTmp"] != true
            || sandbox["excludeTmpdirEnvVar"] != true
            || !sandbox["writableRoots"]
                .as_array()
                .is_some_and(Vec::is_empty)
            || (launch.loopback.is_some() && receipt["modelProvider"] != "tix_loopback")
        {
            return Err(Error::IdentityMismatch);
        }
        let plugins = self.inventory(wire, budget, &launch.worktree)?;
        let expected = launch
            .plugins
            .iter()
            .map(|plugin| plugin.id.clone())
            .collect();
        if plugins != expected
            || receipt["disabledPluginIds"]
                .as_array()
                .is_some_and(|ids| !ids.is_empty())
        {
            return Err(Error::IdentityMismatch);
        }
        Ok(StartupReceipt {
            engine: launch.engine,
            session_id: native_id(&receipt["thread"]["id"])?,
            model: model.to_owned(),
            plugins,
            home,
        })
    }

    pub(crate) fn inventory(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        cwd: &Path,
    ) -> Result<BTreeSet<String>> {
        let list = self.request(wire, budget, "plugin/installed", json!({"cwds":[cwd]}))?;
        let mut plugins = BTreeSet::new();
        for market in markets(&list)? {
            let items = market["plugins"]
                .as_array()
                .ok_or(Error::IdentityMismatch)?;
            for item in items {
                if !item["installed"].as_bool().ok_or(Error::IdentityMismatch)? {
                    continue;
                }
                if item["enabled"] != true || !plugins.insert(native_id(&item["id"])?) {
                    return Err(Error::IdentityMismatch);
                }
            }
        }
        Ok(plugins)
    }

    pub(crate) fn submit(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        session: &str,
        prompt: &str,
    ) -> Result<String> {
        let reply = self.request(
            wire,
            budget,
            "turn/start",
            json!({
                "threadId":session, "input":[{"type":"text","text":prompt,"text_elements":[]}],
            }),
        )?;
        if reply["turn"]["status"] != "inProgress" {
            return Err(Error::Protocol);
        }
        native_id(&reply["turn"]["id"])
    }

    pub(crate) fn wait(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        session: &str,
        turn: &str,
    ) -> Result<TurnOutcome> {
        loop {
            let frame = match self.early_completion.take() {
                Some(frame) => frame,
                None => receive(wire, budget)?,
            };
            if frame.get("id").is_some() {
                return Err(Error::Protocol);
            }
            let method = frame["method"].as_str().ok_or(Error::Protocol)?;
            if method == "turn/completed" {
                return completion(&frame["params"], session, turn);
            }
        }
    }

    fn request(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.next_request += 1;
        let id = self.next_request;
        wire.send(&json!({"id":id,"method":method,"params":params}), budget)?;
        loop {
            let frame = receive(wire, budget)?;
            if let Some(reply_id) = frame.get("id") {
                if reply_id.as_u64() != Some(id) {
                    return Err(Error::Protocol);
                }
                if frame["error"]["code"] == -32601 {
                    return Err(Error::Unsupported);
                }
                if frame.get("error").is_some() {
                    return Err(Error::Protocol);
                }
                return frame.get("result").cloned().ok_or(Error::Protocol);
            }
            match frame["method"].as_str().ok_or(Error::Protocol)? {
                "turn/completed" if method == "turn/start" && self.early_completion.is_none() => {
                    self.early_completion = Some(frame);
                }
                "turn/completed" => return Err(Error::Protocol),
                _ => {}
            }
        }
    }
}

fn receive(wire: &mut Wire, budget: &mut Budget) -> Result<Value> {
    let frame = wire.read(budget)?;
    if let (Some(id), Some(_)) = (frame.get("id"), frame.get("method")) {
        wire.send(
            &json!({"id":id,"error":{"code":-32601,"message":"Request denied"}}),
            budget,
        )?;
        return Err(Error::Protocol);
    }
    if frame["method"] == "model/rerouted" {
        return Err(Error::IdentityMismatch);
    }
    Ok(frame)
}

fn markets(reply: &Value) -> Result<&[Value]> {
    if reply
        .get("marketplaceLoadErrors")
        .is_some_and(|errors| !errors.as_array().is_some_and(Vec::is_empty))
    {
        return Err(Error::IdentityMismatch);
    }
    reply["marketplaces"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or(Error::IdentityMismatch)
}

fn completion(params: &Value, session: &str, turn: &str) -> Result<TurnOutcome> {
    if params["threadId"].as_str() != Some(session) || params["turn"]["id"].as_str() != Some(turn) {
        return Err(Error::Protocol);
    }
    match params["turn"]["status"].as_str() {
        Some("completed") if params["turn"]["error"].is_null() => Ok(TurnOutcome::Succeeded),
        Some("failed") => Ok(TurnOutcome::Failed),
        Some("interrupted") => Ok(TurnOutcome::Interrupted),
        _ => Err(Error::Protocol),
    }
}

fn reported_path(value: &Value) -> Option<PathBuf> {
    let path = Path::new(value.as_str()?);
    if !path.is_absolute() {
        return None;
    }
    path.canonicalize().ok()
}
