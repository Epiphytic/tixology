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
}
