use serde::{Deserialize, Serialize};

/// The configured execution location is separate from the human run lease.
#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Placement {
    #[default]
    Local,
}
