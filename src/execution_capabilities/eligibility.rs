//! Project vocabulary shared by task authoring, enrollment and eligibility checks.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{ExecutionRequirements, Labels, MAX_KEYS, WorkerCapabilities, valid_label};

pub const VERSION: u8 = 1;
pub const MAX_ALLOWED_VALUES: usize = 16;
pub const STANDARD_KEYS: &[&str] = &[
    "harness",
    "host.arch",
    "host.os",
    "llm",
    "network",
    "sandbox",
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Preference,
    Mandatory,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    Label,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Matching {
    Any,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    #[serde(rename = "type")]
    pub value_type: ValueType,
    pub matching: Matching,
    pub mode: Mode,
    pub allowed_values: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct Policy {
    pub version: u8,
    pub revision: u64,
    fields: BTreeMap<String, Field>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Eligible,
    PolicyUnavailable,
    PolicyRevisionChanged,
    InvalidProtectedRequirement,
    TrustedEvidenceRequired,
    ProtectedMismatch,
}

impl Policy {
    pub fn new(revision: u64, overrides: BTreeMap<String, Field>) -> Result<Self, &'static str> {
        let mut fields: BTreeMap<_, _> = STANDARD_KEYS
            .iter()
            .map(|key| {
                (
                    (*key).to_owned(),
                    Field {
                        value_type: ValueType::Label,
                        matching: Matching::Any,
                        mode: Mode::Preference,
                        allowed_values: None,
                    },
                )
            })
            .collect();
        fields.extend(overrides);
        if fields.len() > MAX_KEYS {
            return Err("too many eligibility fields");
        }
        for (key, definition) in &mut fields {
            if !valid_label(key) {
                return Err("invalid eligibility field key");
            }
            match &mut definition.allowed_values {
                Some(values) => {
                    if !(1..=MAX_ALLOWED_VALUES).contains(&values.len())
                        || !values.iter().all(|value| valid_label(value))
                        || values.iter().collect::<BTreeSet<_>>().len() != values.len()
                    {
                        return Err("invalid eligibility allowed values");
                    }
                    values.sort_unstable();
                }
                None if definition.mode == Mode::Mandatory
                    || !STANDARD_KEYS.contains(&key.as_str()) =>
                {
                    return Err("custom and mandatory eligibility fields require allowed values");
                }
                None => {}
            }
        }
        Ok(Self {
            version: VERSION,
            revision,
            fields,
        })
    }

    pub fn fields(&self) -> &BTreeMap<String, Field> {
        &self.fields
    }

    pub fn has_mandatory_fields(&self) -> bool {
        self.fields
            .values()
            .any(|definition| definition.mode == Mode::Mandatory)
    }

    pub fn protects(&self, requirements: &ExecutionRequirements) -> bool {
        requirements.0.entries.keys().any(|key| {
            self.fields
                .get(key)
                .is_some_and(|field| field.mode == Mode::Mandatory)
        })
    }

    pub fn preserves_mandatory(
        &self,
        before: &ExecutionRequirements,
        after: &ExecutionRequirements,
    ) -> bool {
        before.0.entries.iter().all(|(key, required)| {
            !self
                .fields
                .get(key)
                .is_some_and(|field| field.mode == Mode::Mandatory)
                || after.0.entries.get(key).is_some_and(|values| {
                    values
                        .as_slice()
                        .iter()
                        .all(|value| required.as_slice().contains(value))
                })
        })
    }

    pub fn validate_requirements(
        &self,
        requirements: &ExecutionRequirements,
    ) -> Result<(), &'static str> {
        self.validate_labels(&requirements.0)
    }

    pub fn validate_capabilities(
        &self,
        capabilities: &WorkerCapabilities,
    ) -> Result<(), &'static str> {
        self.validate_labels(&capabilities.0)
    }

    fn validate_labels(&self, labels: &Labels) -> Result<(), &'static str> {
        for (key, values) in &labels.entries {
            if let Some(definition) = self.fields.get(key) {
                if !definition.allows(values.as_slice()) {
                    return Err("value is outside the project eligibility vocabulary");
                }
            } else if self.revision > 0 {
                return Err("key is outside the project eligibility vocabulary");
            }
        }
        Ok(())
    }

    /// Report advisory mismatches. Unrelated advertised keys do not affect a task.
    pub fn preference_mismatches<'a>(
        &self,
        requirements: &'a ExecutionRequirements,
        capabilities: &WorkerCapabilities,
    ) -> Vec<super::Mismatch<'a>> {
        requirements
            .0
            .entries
            .iter()
            .filter_map(|(key, expected)| {
                if self
                    .fields
                    .get(key)
                    .is_some_and(|field| field.mode == Mode::Mandatory)
                {
                    return None;
                }
                let reported = capabilities.0.entries.get(key).filter(|reported| {
                    self.fields
                        .get(key)
                        .is_none_or(|field| field.allows(reported.as_slice()))
                });
                let reason = match reported {
                    None => super::MismatchReason::Missing,
                    Some(values)
                        if expected
                            .as_slice()
                            .iter()
                            .any(|label| values.as_slice().contains(label)) =>
                    {
                        return None;
                    }
                    Some(_) => super::MismatchReason::NoMatchingValue,
                };
                Some(super::Mismatch { key, reason })
            })
            .collect()
    }

    /// Check protected requirements using authenticated session evidence supplied by the caller.
    /// A worker's selection preferences or self-reported labels must never be passed as evidence.
    pub fn evaluate(
        policy: Option<&Self>,
        expected_revision: u64,
        requirements: &ExecutionRequirements,
        trusted_capabilities: Option<&WorkerCapabilities>,
    ) -> Verdict {
        let Some(policy) = policy else {
            return Verdict::PolicyUnavailable;
        };
        if expected_revision != policy.revision {
            return Verdict::PolicyRevisionChanged;
        }
        for (key, values) in &requirements.0.entries {
            let Some(field) = policy
                .fields
                .get(key)
                .filter(|field| field.mode == Mode::Mandatory)
            else {
                continue;
            };
            if !field.allows(values.as_slice()) {
                return Verdict::InvalidProtectedRequirement;
            }
            let Some(trusted) = trusted_capabilities else {
                return Verdict::TrustedEvidenceRequired;
            };
            if !trusted.0.entries.get(key).is_some_and(|actual| {
                field.allows(actual.as_slice())
                    && actual
                        .as_slice()
                        .iter()
                        .any(|value| values.as_slice().contains(value))
            }) {
                return Verdict::ProtectedMismatch;
            }
        }
        Verdict::Eligible
    }
}

impl Field {
    fn allows(&self, values: &[String]) -> bool {
        self.allowed_values.as_ref().is_none_or(|allowed| {
            values
                .iter()
                .all(|value| allowed.binary_search(value).is_ok())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_capabilities::Values;

    fn labels(entries: &[(&str, &[&str])]) -> Labels {
        Labels {
            entries: entries
                .iter()
                .map(|(key, values)| {
                    (
                        (*key).to_owned(),
                        Values::List(values.iter().map(|value| (*value).to_owned()).collect()),
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn protected_fields_require_matching_trusted_evidence_from_the_expected_policy() {
        let field = |mode| Field {
            value_type: ValueType::Label,
            matching: Matching::Any,
            mode,
            allowed_values: Some(vec!["metal".into(), "cpu".into()]),
        };
        let policy = Policy::new(
            4,
            BTreeMap::from([
                ("renderer".into(), field(Mode::Mandatory)),
                ("accelerator".into(), field(Mode::Preference)),
            ]),
        )
        .unwrap();
        let requirements = ExecutionRequirements(labels(&[
            ("renderer", &["metal"]),
            ("accelerator", &["metal"]),
        ]));
        let mismatch = WorkerCapabilities(labels(&[
            ("renderer", &["cpu"]),
            ("accelerator", &["metal"]),
        ]));
        let trusted = WorkerCapabilities(labels(&[
            ("renderer", &["metal"]),
            ("accelerator", &["cpu"]),
        ]));
        let invalid = ExecutionRequirements(labels(&[("renderer", &["metal", "invalid"])]));
        assert_eq!(
            Policy::evaluate(None, 4, &requirements, Some(&trusted)),
            Verdict::PolicyUnavailable
        );
        assert_eq!(
            Policy::evaluate(Some(&policy), 3, &requirements, Some(&trusted)),
            Verdict::PolicyRevisionChanged
        );
        assert_eq!(
            Policy::evaluate(Some(&policy), 4, &requirements, None),
            Verdict::TrustedEvidenceRequired
        );
        assert_eq!(
            Policy::evaluate(Some(&policy), 4, &requirements, Some(&mismatch)),
            Verdict::ProtectedMismatch
        );
        assert_eq!(
            Policy::evaluate(Some(&policy), 4, &invalid, Some(&trusted)),
            Verdict::InvalidProtectedRequirement
        );
        assert_eq!(
            Policy::evaluate(Some(&policy), 4, &requirements, Some(&trusted)),
            Verdict::Eligible
        );
    }
}
