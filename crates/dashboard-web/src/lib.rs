#[cfg(feature = "auth")]
mod auth;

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
}
