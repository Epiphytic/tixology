use std::{collections::BTreeSet, process::Command};

use serde_json::{Value, json};

use crate::{
    Engine, Error, Launch, Result, StartupReceipt, TurnOutcome, native_id,
    wire::{Budget, Wire},
};

#[derive(Default)]
pub(crate) struct OpenCode {
    next: u64,
    early_completion: Option<TurnOutcome>,
}

impl OpenCode {
    pub(crate) fn command(command: &mut Command, launch: &Launch) -> Result<()> {
        let endpoint = launch.loopback.ok_or(Error::InvalidLaunch)?;
        let model = format!("fixture/{}", launch.model);
        let config = json!({
            "model": &model,
            "small_model": &model,
            "providers": {"fixture": {
                "name":"Tix fixture", "package":"@opencode/ai/providers/openai-compatible",
                "settings":{"baseURL":format!("http://{endpoint}/v1"),"apiKey":"tix-loopback-fixture"},
                "models":{(&launch.model):{"name":&launch.model}}
            }},
            "permission":"deny",
            "compaction":{"auto":false},
            "snapshot":false
        });
        command
            .args(["acp"])
            .env("OPENCODE_CONFIG_CONTENT", config.to_string())
            .env("OPENCODE_DISABLE_PROJECT_CONFIG", "1")
            .env("OPENCODE_DISABLE_DEFAULT_PLUGINS", "1")
            .env("OPENCODE_DISABLE_AUTOUPDATE", "1")
            .env("OPENCODE_DISABLE_MODELS_FETCH", "1")
            .env("OPENCODE_DISABLE_FREE_MODELS", "1")
            .env("OPENCODE_DISABLE_FILEWATCHER", "1");
        Ok(())
    }

    fn send(
        &mut self,
        wire: &mut Wire,
        budget: &Budget,
        method: &str,
        params: Value,
    ) -> Result<u64> {
        self.next += 1;
        wire.send(
            &json!({"jsonrpc":"2.0","id":self.next,"method":method,"params":params}),
            budget,
        )?;
        Ok(self.next)
    }

    fn reply(frame: &Value, request: u64) -> Result<&Value> {
        if frame["jsonrpc"] != "2.0"
            || frame["id"].as_u64() != Some(request)
            || frame.get("method").is_some()
            || frame.get("error").is_some()
        {
            return Err(Error::Protocol);
        }
        frame.get("result").ok_or(Error::Protocol)
    }

    pub(crate) fn start(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        launch: &Launch,
    ) -> Result<StartupReceipt> {
        let request = self.send(wire, budget, "initialize", json!({
            "protocolVersion":1,"clientCapabilities":{},"clientInfo":{"name":"tixology","version":"1"}
        }))?;
        let init = wire.read(budget)?;
        let init = Self::reply(&init, request)?;
        if init["protocolVersion"] != 1 || init["agentInfo"]["name"] != "OpenCode" {
            return Err(Error::IdentityMismatch);
        }
        let request = self.send(
            wire,
            budget,
            "session/new",
            json!({"cwd":launch.worktree,"mcpServers":[]}),
        )?;
        let response = wire.read(budget)?;
        let response = Self::reply(&response, request)?;
        let options = response["configOptions"]
            .as_array()
            .ok_or(Error::IdentityMismatch)?;
        let mut models = options.iter().filter(|item| item["id"] == "model");
        let selected = models.next().ok_or(Error::IdentityMismatch)?;
        if selected["currentValue"] != format!("fixture/{}", launch.model)
            || models.next().is_some()
        {
            return Err(Error::IdentityMismatch);
        }
        Ok(StartupReceipt {
            engine: Engine::OpenCode,
            session_id: native_id(&response["sessionId"])?,
            model: launch.model.clone(),
            plugins: BTreeSet::new(),
            home: launch.home.clone(),
        })
    }

    pub(crate) fn submit(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        session: &str,
        prompt: &str,
    ) -> Result<String> {
        let request = self.send(
            wire,
            budget,
            "session/prompt",
            json!({
                "sessionId":session,"prompt":[{"type":"text","text":prompt}]
            }),
        )?;
        loop {
            let first = wire.read(budget)?;
            if !Self::update(&first, session) {
                self.early_completion = Some(Self::outcome(Self::reply(&first, request)?)?);
                break;
            }
            let update = &first["params"]["update"];
            if matches!(
                update["sessionUpdate"].as_str(),
                Some("user_message_chunk" | "agent_message_chunk")
            ) {
                native_id(&update["messageId"])?;
                break;
            }
        }
        Ok(request.to_string())
    }

    pub(crate) fn wait(
        &mut self,
        wire: &mut Wire,
        budget: &mut Budget,
        session: &str,
        turn: &str,
    ) -> Result<TurnOutcome> {
        if let Some(outcome) = self.early_completion.take() {
            return Ok(outcome);
        }
        let request = turn.parse::<u64>().map_err(|_| Error::Protocol)?;
        loop {
            let frame = wire.read(budget)?;
            if !Self::update(&frame, session) {
                return Self::outcome(Self::reply(&frame, request)?);
            }
        }
    }

    fn update(frame: &Value, session: &str) -> bool {
        frame["jsonrpc"] == "2.0"
            && frame["method"] == "session/update"
            && frame.get("id").is_none()
            && frame["params"]["sessionId"] == session
            && frame["params"]["update"]["sessionUpdate"]
                .as_str()
                .is_some()
    }

    fn outcome(reply: &Value) -> Result<TurnOutcome> {
        match reply["stopReason"].as_str() {
            Some("end_turn") => Ok(TurnOutcome::Succeeded),
            Some("cancelled") => Ok(TurnOutcome::Interrupted),
            Some("max_tokens" | "max_turn_requests" | "refusal") => Ok(TurnOutcome::Failed),
            _ => Err(Error::Protocol),
        }
    }
}
