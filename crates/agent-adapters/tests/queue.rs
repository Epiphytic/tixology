use tixology_agent_adapters::{Engine, SOL_MODEL};

#[test]
fn sol_uses_the_pinned_codex_model() {
    assert_eq!(SOL_MODEL, "gpt-6.2-sol");
    assert_ne!(Engine::Codex, Engine::Sol);
}
