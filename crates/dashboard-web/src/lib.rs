#[cfg(feature = "auth")]
mod auth;

#[cfg(feature = "status")]
mod status;

#[cfg(feature = "status")]
mod status_wasm {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    pub fn project_status_board(raw_json: &str) -> Result<String, JsValue> {
        crate::status::project_status_board(raw_json).map_err(JsValue::from_str)
    }

    #[wasm_bindgen]
    pub fn project_task_detail(raw_json: &str) -> Result<String, JsValue> {
        crate::status::project_task_detail(raw_json).map_err(JsValue::from_str)
    }

    #[wasm_bindgen]
    pub fn project_phase_detail(raw_json: &str) -> Result<String, JsValue> {
        crate::status::project_phase_detail(raw_json).map_err(JsValue::from_str)
    }

    #[wasm_bindgen]
    pub fn parse_deep_link(fragment: &str) -> String {
        crate::status::parse_deep_link(fragment)
    }

    #[wasm_bindgen]
    pub fn project_fleet_status(raw_json: &str) -> Result<String, JsValue> {
        crate::status::project_fleet_status(raw_json).map_err(JsValue::from_str)
    }

    #[wasm_bindgen]
    pub fn project_doctor_status(raw_json: &str) -> Result<String, JsValue> {
        crate::status::project_doctor_status(raw_json).map_err(JsValue::from_str)
    }
}

#[cfg(feature = "graph")]
mod graph {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    pub fn phase_graph(page: &str, root: &str, branch: &str) -> Result<String, JsValue> {
        tixology_ontology::navigation::phase_graph_json(page, root, branch)
            .map_err(JsValue::from_str)
    }

    #[wasm_bindgen]
    pub fn tokenize_code_query(input: &str) -> String {
        tixology_code_search::tokenize::tokenize_text(input)
    }
}

#[cfg(feature = "platform")]
mod platform {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    pub fn validate_central_config(toml_input: &str) -> String {
        tixology_config_core::wasm_api::validate_central_config_json(toml_input)
    }

    #[wasm_bindgen]
    pub fn resolve_central_config(
        repo_toml: &str,
        overlay_toml: &str,
        cli_overrides_json: &str,
    ) -> String {
        tixology_config_core::wasm_api::resolve_central_config_json(
            repo_toml,
            overlay_toml,
            cli_overrides_json,
        )
    }

    #[wasm_bindgen]
    pub fn project_central_config(
        repo_toml: &str,
        overlay_toml: &str,
        cli_overrides_json: &str,
    ) -> String {
        tixology_config_core::wasm_api::project_central_config_json(
            repo_toml,
            overlay_toml,
            cli_overrides_json,
        )
    }

    #[wasm_bindgen]
    pub fn validate_harness_mapping(json_input: &str) -> String {
        tixology_config_core::wasm_api::validate_harness_mapping_json_envelope(json_input)
    }

    #[wasm_bindgen]
    pub fn validate_runtime_profiles(json_input: &str) -> String {
        tixology_config_core::wasm_api::validate_runtime_profiles_json_envelope(json_input)
    }

    #[wasm_bindgen]
    pub fn admit_local_placement(request_json: &str) -> String {
        tixology_config_core::wasm_api::admit_local_placement_json(request_json)
    }

    #[wasm_bindgen]
    pub fn central_config_schema() -> String {
        tixology_config_core::wasm_api::central_config_schema_json()
    }

    #[wasm_bindgen]
    pub fn validate_plugin_manifest_toml(toml_input: &str) -> String {
        tixology_plugin_sdk::wasm_api::validate_plugin_manifest_toml_json(toml_input)
    }

    #[wasm_bindgen]
    pub fn validate_plugin_manifest_json(json_input: &str) -> String {
        tixology_plugin_sdk::wasm_api::validate_plugin_manifest_json_envelope(json_input)
    }

    #[wasm_bindgen]
    pub fn validate_plugin_registry_startup(request_json: &str) -> String {
        tixology_plugin_sdk::wasm_api::validate_plugin_registry_startup_json(request_json)
    }

    #[wasm_bindgen]
    pub fn project_plugin_registry(request_json: &str) -> String {
        tixology_plugin_sdk::wasm_api::project_plugin_registry_json(request_json)
    }

    #[wasm_bindgen]
    pub fn plugin_manifest_schema() -> String {
        tixology_plugin_sdk::wasm_api::plugin_manifest_schema_json()
    }

    #[wasm_bindgen]
    pub fn verify_execution_brief(request_json: &str) -> String {
        tixology_turn_policy::wasm_api::verify_execution_brief_json(request_json)
    }

    #[wasm_bindgen]
    pub fn evaluate_path_policy(request_json: &str) -> String {
        tixology_turn_policy::wasm_api::evaluate_path_policy_json(request_json)
    }

    #[wasm_bindgen]
    pub fn classify_tool_access(request_json: &str) -> String {
        tixology_turn_policy::wasm_api::classify_tool_access_json(request_json)
    }

    #[wasm_bindgen]
    pub fn project_role_guidance(request_json: &str) -> String {
        tixology_turn_policy::wasm_api::project_role_guidance_json(request_json)
    }

    #[wasm_bindgen]
    pub fn resolve_hook_event(request_json: &str) -> String {
        tixology_turn_policy::wasm_api::resolve_hook_event_json(request_json)
    }
}
