use serde::Deserialize;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Text,
    TextOrItems,
}

pub type FieldRule = (&'static str, Format, &'static str);

pub type TypeRules = (&'static str, &'static [FieldRule]);

pub fn built_in_rules() -> &'static [TypeRules] {
    use Format::{Text, TextOrItems};
    &[
        (
            "bug",
            &[
                (
                    "actual_behavior",
                    Text,
                    "Describe the behavior you observed.",
                ),
                (
                    "expected_behavior",
                    Text,
                    "Describe the behavior you expected.",
                ),
                (
                    "reproduction",
                    TextOrItems,
                    "Add steps that reproduce the bug.",
                ),
            ],
        ),
        (
            "feature",
            &[(
                "acceptance_criteria",
                TextOrItems,
                "Add observable acceptance criteria for the feature.",
            )],
        ),
        (
            "epic",
            &[(
                "success_criteria",
                TextOrItems,
                "Add observable success criteria for the epic.",
            )],
        ),
        (
            "decision",
            &[("rationale", Text, "Explain why you made the decision.")],
        ),
    ]
}

pub const TYPES: &[&str] = &[
    "bug",
    "feature",
    "task",
    "epic",
    "chore",
    "investigation",
    "decision",
];
