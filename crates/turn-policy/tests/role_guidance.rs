use tixology_turn_policy::{RoleGuidanceInput, WorkflowRole, next_information, shlex_quote};

#[test]
fn renders_reviewer_guidance_with_feedback_instructions() {
    let out = next_information(&RoleGuidanceInput {
        role: WorkflowRole::Reviewer,
        task: Some("task-1".into()),
        proposal: None,
        ontology: None,
        review_turn: None,
    })
    .unwrap();
    assert!(out.contains("tix status task-1"));
    assert!(out.contains("tix read task-1"));
    assert!(out.contains("tix request GET /tasks/task-1/detached-review"));
    assert!(out.contains("builder_feedback_supported"));
    assert!(out.contains("tix request POST /tasks/task-1/detached-review/decision --json -"));
}

#[test]
fn handles_leading_dash_ids_ontology_quoting_and_invalid_scopes() {
    let out = next_information(&RoleGuidanceInput {
        role: WorkflowRole::Ontology,
        task: None,
        proposal: Some("-prop".into()),
        ontology: Some(("/spec/repository/".into(), "specification".into())),
        review_turn: None,
    })
    .unwrap();
    assert!(out.contains("tix approvals show -- -prop"));
    assert!(out.contains(
        r#"printf '%s\n' '{"mode":"import","destination":"/spec/repository/","source":"specification"}' | tix export turtle -"#
    ));
    assert_eq!(shlex_quote("a'b"), "'a'\"'\"'b'");

    assert!(
        next_information(&RoleGuidanceInput {
            role: WorkflowRole::Approver,
            task: None,
            proposal: None,
            ontology: Some(("/spec/".into(), "src".into())),
            review_turn: None,
        })
        .is_err()
    );
    assert!(
        next_information(&RoleGuidanceInput {
            role: WorkflowRole::Reviewer,
            task: Some("task-1".into()),
            proposal: None,
            ontology: None,
            review_turn: Some("bad-turn".into()),
        })
        .is_err()
    );
}
