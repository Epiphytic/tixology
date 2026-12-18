use tixology_agent_services::Intent;

#[test]
fn rejects_untyped_urls_and_arguments() {
    for value in [
        r#"{"not_before":100,"action":{"kind":"approved_http","id":"report","url":"http://unexpected"}}"#,
        r#"{"not_before":100,"action":{"kind":"local_process","id":"report","argv":["shell"]}}"#,
        r#"{"not_before":100,"action":{"kind":"unknown","id":"report"}}"#,
    ] {
        assert!(serde_json::from_str::<Intent>(value).is_err());
    }
}
