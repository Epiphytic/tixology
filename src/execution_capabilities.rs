//! Public labels that a task requires and that a worker can supply.

pub mod eligibility;
pub mod environment;

use std::{collections::BTreeMap, fmt};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};

pub const REQUIREMENTS_FIELD: &str = "execution_requirements";
pub const MAX_KEYS: usize = 32;
pub const MAX_ALTERNATIVES: usize = 16;
pub const MAX_LABEL_BYTES: usize = 64;

/// Wire options for optional worker selection. These labels do not confer authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerSelection {
    pub version: u8,
    #[serde(default)]
    pub capabilities: WorkerCapabilities,
    #[serde(default)]
    pub ignore_preferences: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<u64>,
}

pub const SELECTION_VERSION: u8 = 1;

impl Default for WorkerSelection {
    fn default() -> Self {
        Self {
            version: SELECTION_VERSION,
            capabilities: WorkerCapabilities::default(),
            ignore_preferences: false,
            policy_revision: None,
        }
    }
}

/// Use one label or several alternative labels for each required key.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ExecutionRequirements(Labels);

/// Use public labels to describe the execution environment.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct WorkerCapabilities(Labels);

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(transparent)]
struct Labels {
    entries: BTreeMap<String, Values>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
enum Values {
    Single(String),
    List(Vec<String>),
}

impl Values {
    fn as_slice(&self) -> &[String] {
        match self {
            Self::Single(value) => std::slice::from_ref(value),
            Self::List(values) => values,
        }
    }
}

fn valid_label(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len())
        && label.as_bytes()[0].is_ascii_alphanumeric()
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

impl<'de> Deserialize<'de> for Labels {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct LabelMap;

        impl<'de> Visitor<'de> for LabelMap {
            type Value = Labels;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of public capability labels")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Labels, A::Error> {
                let mut labels = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if labels.len() == MAX_KEYS {
                        return Err(de::Error::custom(format_args!(
                            "at most {MAX_KEYS} capability keys are allowed"
                        )));
                    }
                    if !valid_label(&key) {
                        return Err(de::Error::custom(
                            "capability key is not a valid public label",
                        ));
                    }
                    if labels.contains_key(&key) {
                        return Err(de::Error::custom("duplicate capability key"));
                    }
                    let values: Values = map.next_value()?;
                    let alternatives = values.as_slice();
                    if !(1..=MAX_ALTERNATIVES).contains(&alternatives.len()) {
                        return Err(de::Error::custom(format_args!(
                            "expected 1 to {MAX_ALTERNATIVES} values for a capability key"
                        )));
                    }
                    for (index, value) in alternatives.iter().enumerate() {
                        if !valid_label(value) {
                            return Err(de::Error::custom(
                                "capability value is not a valid public label",
                            ));
                        }
                        if alternatives[..index].contains(value) {
                            return Err(de::Error::custom("duplicate capability value"));
                        }
                    }
                    labels.insert(key, values);
                }
                Ok(Labels { entries: labels })
            }
        }
        deserializer.deserialize_map(LabelMap)
    }
}

/// Deserialize an optional field without accepting an explicit null.
pub fn deserialize_optional_requirements<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ExecutionRequirements>, D::Error> {
    ExecutionRequirements::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MismatchReason {
    Missing,
    NoMatchingValue,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Mismatch<'a> {
    pub key: &'a str,
    pub reason: MismatchReason,
}

impl ExecutionRequirements {
    pub fn is_empty(&self) -> bool {
        self.0.entries.is_empty()
    }

    /// All required keys must have at least one exact, case-sensitive value in common.
    pub fn matches(&self, capabilities: &WorkerCapabilities) -> bool {
        self.mismatches(capabilities).next().is_none()
    }

    /// Return mismatches in key order without copying worker values into diagnostics.
    pub fn mismatches(
        &self,
        capabilities: &WorkerCapabilities,
    ) -> impl Iterator<Item = Mismatch<'_>> {
        self.0.entries.iter().filter_map(|(key, allowed)| {
            let reason = match capabilities.0.entries.get(key) {
                Some(actual)
                    if allowed
                        .as_slice()
                        .iter()
                        .any(|value| actual.as_slice().contains(value)) =>
                {
                    return None;
                }
                Some(_) => MismatchReason::NoMatchingValue,
                None => MismatchReason::Missing,
            };
            Some(Mismatch { key, reason })
        })
    }
}

impl WorkerCapabilities {
    /// Add the running binary's platform defaults. Explicit worker configuration
    /// takes precedence, including when the worker runs in another environment.
    pub fn with_local_platform(mut self) -> Result<Self, &'static str> {
        for (key, value) in [
            ("host.os", std::env::consts::OS),
            ("host.arch", std::env::consts::ARCH),
        ] {
            self.0
                .entries
                .entry(key.to_owned())
                .or_insert_with(|| Values::Single(value.to_owned()));
        }
        if self.0.entries.len() > MAX_KEYS {
            return Err("too many worker capability keys after platform discovery");
        }
        Ok(self)
    }
}
