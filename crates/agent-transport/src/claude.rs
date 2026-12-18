use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};

use crate::{
    Engine, Error, Launch, Result, StartupReceipt, TurnOutcome, native_id,
    wire::{Budget, Wire},
};

const PROBE: &str = "Reply with READY. Do not use any tools.";

pub(crate) struct Claude {
    session: String,
    model: String,
    plugins: BTreeMap<String, Option<PathBuf>>,
    results: BTreeSet<String>,
}

struct InitIdentity {
    session_id: String,
    model: String,
    plugins: BTreeSet<String>,
}

impl Claude {
    pub(crate) fn command(command: &mut Command, launch: &Launch) -> Result<Self> {
        let session = uuid()?;
        command
            .env("CLAUDE_CODE_SUBAGENT_MODEL", &launch.model)
            .args([
                "-p",
                "--bare",
                "--verbose",
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
                "--replay-user-messages",
                "--forward-subagent-text",
                "--no-session-persistence",
                "--setting-sources",
                "",
                "--strict-mcp-config",
                "--restricted",
                "--permission-mode",
                "dontAsk",
                "--model",
            ])
            .arg(&launch.model)
            .args(["--session-id", &session]);
        let mut plugins = BTreeMap::new();
        for plugin in &launch.plugins {
            if let Some(path) = &plugin.source {
                command.arg("--plugin-dir").arg(path);
            }
            plugins.insert(plugin.id.clone(), plugin.source.clone());
        }
        Ok(Self {
            session,
            model: launch.model.clone(),
            plugins,
            results: BTreeSet::new(),
        })
    }

    pub(crate) fn start(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        home: &Path,
    ) -> Result<StartupReceipt> {
        wire.send(
            &json!({
                "type":"control_request","request_id":"startup","request":{"subtype":"initialize"}
            }),
            budget,
        )?;
        let reply = read(wire, budget)?;
        if reply["type"] != "control_response"
            || reply["response"]["request_id"] != "startup"
            || reply["response"]["subtype"] != "success"
        {
            return Err(Error::Unsupported);
        }
        wire.mark_startup_probe();
        let (turn, identity) = self.send_prompt(wire, budget, PROBE)?;
        if self.wait(wire, budget, &turn)? != TurnOutcome::Succeeded {
            return Err(Error::Unsupported);
        }
        Ok(StartupReceipt {
            engine: Engine::Claude,
            session_id: identity.session_id,
            model: identity.model,
            plugins: identity.plugins,
            home: home.to_owned(),
        })
    }

    pub(crate) fn submit(
        &self,
        wire: &mut Wire,
        budget: &mut Budget,
        prompt: &str,
    ) -> Result<String> {
        self.send_prompt(wire, budget, prompt).map(|(turn, _)| turn)
    }

    fn send_prompt(
        &self,
        wire: &mut Wire,
        budget: &mut Budget,
        prompt: &str,
    ) -> Result<(String, InitIdentity)> {
        let turn = uuid()?;
        wire.send(
            &json!({
                "type":"user", "uuid":turn, "session_id":self.session, "parent_tool_use_id":null,
                "message":{"role":"user","content":prompt}
            }),
            budget,
        )?;
        let mut init = None;
        loop {
            let frame = read(wire, budget)?;
            let kind = frame["type"].as_str().ok_or(Error::Protocol)?;
            self.require_session(&frame)?;
            match kind {
                "system" if frame["subtype"] == "init" => {
                    if init.is_some() {
                        return Err(Error::Protocol);
                    }
                    init = Some(self.verify_init(&frame)?);
                }
                "user" if frame["isReplay"] == true => {
                    let identity = init.ok_or(Error::Protocol)?;
                    if frame["uuid"].as_str() != Some(&turn)
                        || !frame["parent_tool_use_id"].is_null()
                        || !same_prompt(&frame["message"], prompt)
                    {
                        return Err(Error::Protocol);
                    }
                    return Ok((turn, identity));
                }
                "result" | "assistant" | "control_response" => return Err(Error::Protocol),
                _ => {}
            }
        }
    }

    pub(crate) fn wait(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        turn: &str,
    ) -> Result<TurnOutcome> {
        let mut model_seen = false;
        loop {
            let frame = read(wire, budget)?;
            self.require_session(&frame)?;
            match frame["type"].as_str().ok_or(Error::Protocol)? {
                "assistant" => {
                    if frame["message"]["model"].as_str() != Some(&self.model) {
                        return Err(Error::IdentityMismatch);
                    }
                    model_seen |= frame["parent_tool_use_id"].is_null();
                }
                "result" => {
                    let result = native_id(&frame["uuid"])?;
                    if result == turn || !self.results.insert(result) {
                        return Err(Error::Protocol);
                    }
                    return match (frame["subtype"].as_str(), frame["is_error"].as_bool()) {
                        (Some("success"), Some(false)) if model_seen => Ok(TurnOutcome::Succeeded),
                        (Some("success"), Some(true))
                        | (
                            Some(
                                "error_during_execution"
                                | "error_max_turns"
                                | "error_max_budget_usd"
                                | "error_max_structured_output_retries",
                            ),
                            Some(true),
                        ) => Ok(TurnOutcome::Failed),
                        _ => Err(Error::Protocol),
                    };
                }
                "user" if frame["isReplay"] == true => return Err(Error::Protocol),
                "system" if frame["subtype"] == "init" => return Err(Error::Protocol),
                "control_response" => return Err(Error::Protocol),
                _ => {}
            }
        }
    }

    fn require_session(&self, frame: &Value) -> Result<()> {
        if frame["session_id"].as_str() == Some(&self.session) {
            return Ok(());
        }
        Err(Error::Protocol)
    }

    fn verify_init(&self, frame: &Value) -> Result<InitIdentity> {
        let session_id = native_id(&frame["session_id"])?;
        let model = frame["model"].as_str().ok_or(Error::IdentityMismatch)?;
        if model != self.model || frame["permissionMode"] != "dontAsk" {
            return Err(Error::IdentityMismatch);
        }
        let inventory = frame["plugins"].as_array().ok_or(Error::IdentityMismatch)?;
        let mut seen = BTreeSet::new();
        for plugin in inventory {
            let id = plugin["source"].as_str().ok_or(Error::IdentityMismatch)?;
            let expected = self.plugins.get(id).ok_or(Error::IdentityMismatch)?;
            let path = expected
                .as_ref()
                .map_or(Some("builtin"), |path| path.to_str());
            if path.is_none() || plugin["path"].as_str() != path || !seen.insert(id) {
                return Err(Error::IdentityMismatch);
            }
        }
        if seen.len() != self.plugins.len() {
            return Err(Error::IdentityMismatch);
        }
        Ok(InitIdentity {
            session_id,
            model: model.to_owned(),
            plugins: seen.into_iter().map(ToOwned::to_owned).collect(),
        })
    }
}

fn read(wire: &mut Wire, budget: &mut Budget) -> Result<Value> {
    let value = wire.read(budget)?;
    if value["type"] == "control_request" {
        if let Some(id) = value["request_id"].as_str() {
            wire.send(
                &json!({"type":"control_response","response":{
                    "subtype":"error","request_id":id,"error":"Request denied"
                }}),
                budget,
            )?;
        }
        return Err(Error::Protocol);
    }
    Ok(value)
}

fn same_prompt(message: &Value, prompt: &str) -> bool {
    if message["role"] != "user" {
        return false;
    }
    let content = &message["content"];
    content.as_str() == Some(prompt) || content.as_array().is_some_and(|blocks| {
        matches!(blocks.as_slice(), [block] if block["type"] == "text" && block["text"].as_str() == Some(prompt))
    })
}

fn uuid() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Error::Io)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = bytes;
    Ok(format!(
        "{a:02x}{b:02x}{c:02x}{d:02x}-{e:02x}{f:02x}-{g:02x}{h:02x}-{i:02x}{j:02x}-{k:02x}{l:02x}{m:02x}{n:02x}{o:02x}{p:02x}"
    ))
}
