use std::ffi::OsStr;

pub(super) const ROOT_GUIDE: &str = "\
Start by purpose
  Find work and keep a lease        tix help agent
  Inspect queues and assignments    tix help coordinator
  Verify and review an artifact     tix help reviewer
  Find or record project knowledge  tix help knowledge
  Diagnose failures and verify writes  tix help recovery";

const TOPICS: [(&str, &str); 5] = [
    ("agent", include_str!("role_help/agent.txt")),
    ("coordinator", include_str!("role_help/coordinator.txt")),
    ("reviewer", include_str!("role_help/reviewer.txt")),
    ("knowledge", include_str!("role_help/knowledge.txt")),
    ("recovery", include_str!("role_help/recovery.txt")),
];

/// The exact role-help form leaves Clap's native command help and errors intact.
pub(super) fn page(arguments: &[impl AsRef<OsStr>]) -> Option<&'static str> {
    let [_, help, topic] = arguments else {
        return None;
    };
    if help.as_ref() != "help" {
        return None;
    }
    TOPICS
        .iter()
        .find_map(|(name, page)| (topic.as_ref() == *name).then_some(*page))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Options;
    use clap::Parser;

    #[test]
    fn reviewer_help_explains_resume_with_an_existing_signer_and_receipt() {
        let help = page(&["tix", "help", "reviewer"]).unwrap();
        for guide in [
            "tix session check",
            "tix credentials binding",
            "tix review inspect",
            "same enrolled reviewer",
            "operation key",
            "before retrying",
            "next_owner",
            "handoff_operation_id",
            "requeues",
        ] {
            assert!(help.contains(guide), "{help}");
        }
    }

    #[test]
    fn role_examples_parse_without_executing() {
        for (name, page) in TOPICS {
            let commands: Vec<_> = page
                .replace("\\\n", " ")
                .lines()
                .filter_map(|line| line.strip_prefix("  tix "))
                .filter(|line| !line.starts_with("help "))
                .map(str::to_owned)
                .collect();
            assert!(commands.len() >= 4, "{name} needs examples");
            for example in commands {
                if let Err(error) = Options::try_parse_from(
                    std::iter::once("tix").chain(example.split_ascii_whitespace()),
                ) {
                    panic!("{name}: tix {example}\n{error}");
                }
            }
        }
    }
}
