//! Resolve logical references at authoring time without changing delivery authority.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{READ, SECRETS_MANAGE, WRITE, is_nostr_principal},
    forest::not_found,
    validate_id,
};

pub(super) const FIELD: &str = "secret_references";
const TASK_ROOT: &str = "/task/";
const MAX_REFERENCES: usize = 64;
const MAX_DEFAULT_PATHS: usize = 128;
const MAX_REVISION: i64 = 9_007_199_254_740_991;

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    enabled: bool,
    references: BTreeMap<String, String>,
    defaults: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    expected_revision: i64,
    enabled: bool,
    references: BTreeMap<String, String>,
    defaults: BTreeMap<String, Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct References {
    explicit: Vec<String>,
    #[serde(default)]
    effective: Vec<Reference>,
}

pub(super) fn validate_patch(value: &Value) -> Result<(), Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Patch {
        explicit: Vec<String>,
    }
    let patch = Patch::deserialize(value)
        .map_err(|_| Failure::bad_request("invalid explicit task secret references"))?;
    if patch.explicit.len() > MAX_REFERENCES {
        return Err(Failure::bad_request("too many task secret references"));
    }
    for reference in patch.explicit {
        validate_id(&reference)?;
    }
    Ok(())
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    reference: String,
    purpose: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    path: Option<String>,
    ticket: Option<String>,
    #[serde(default)]
    document: Value,
}

fn task_path(path: &str) -> Result<(), Failure> {
    if !path.starts_with(TASK_ROOT) || tixology::validate_path(path).is_err() {
        return Err(Failure::bad_request(
            "secret references require a canonical task path",
        ));
    }
    Ok(())
}

impl Policy {
    fn validate(&mut self) -> Result<(), Failure> {
        if self.references.len() > MAX_REFERENCES || self.defaults.len() > MAX_DEFAULT_PATHS {
            return Err(Failure::bad_request(
                "secret authoring policy exceeds its limits",
            ));
        }
        for (reference, purpose) in &self.references {
            validate_id(reference)?;
            if purpose.trim().is_empty()
                || purpose.len() > 256
                || purpose.chars().any(char::is_control)
            {
                return Err(Failure::bad_request(
                    "purpose must contain 1 to 256 bytes of text",
                ));
            }
        }
        for (path, references) in &mut self.defaults {
            task_path(path)?;
            if references.is_empty()
                || references.len() > MAX_REFERENCES
                || references
                    .iter()
                    .any(|reference| !self.references.contains_key(reference))
            {
                return Err(Failure::bad_request("invalid default secret references"));
            }
            references.sort_unstable();
            references.dedup();
        }
        Ok(())
    }

    fn resolve(
        &self,
        path: &str,
        submitted: Option<&Value>,
        previous: Option<&Value>,
    ) -> Result<Option<Value>, Failure> {
        let parse = |value: &Value| {
            serde_json::from_value::<References>(value.clone())
                .map_err(|_| Failure::bad_request("invalid task secret references"))
        };
        let previous = previous.map(parse).transpose()?.unwrap_or_default();
        let References {
            mut explicit,
            effective,
        } = match submitted {
            Some(value) => parse(value)?,
            None => References {
                explicit: previous.explicit.clone(),
                effective: Vec::new(),
            },
        };
        if explicit.len() > MAX_REFERENCES || effective.len() > MAX_REFERENCES {
            return Err(Failure::bad_request("too many task secret references"));
        }
        explicit.sort_unstable();
        explicit.dedup();
        for reference in &explicit {
            if previous.explicit.contains(reference) {
                continue;
            }
            if !self.enabled {
                return Err(Failure::bad_request("project secret authoring is disabled"));
            }
            if !self.references.contains_key(reference) {
                return Err(Failure::bad_request("unknown task secret reference"));
            }
        }
        explicit.retain(|reference| self.enabled && self.references.contains_key(reference));
        let mut names: BTreeSet<&String> = explicit.iter().collect();
        if self.enabled {
            for (branch, references) in &self.defaults {
                if path.starts_with(branch) {
                    names.extend(references);
                }
            }
        }
        let resolved: Vec<_> = names
            .into_iter()
            .map(|name| Reference {
                reference: name.clone(),
                purpose: self.references[name].clone(),
            })
            .collect();
        if !effective.is_empty() && effective != resolved && effective != previous.effective {
            return Err(Failure::bad_request(
                "effective secret references do not match the server result",
            ));
        }
        Ok((!resolved.is_empty()).then(|| json!({"explicit":explicit, "effective":resolved})))
    }
}

impl Operation<'_> {
    fn authoring_policy(&self) -> Result<(i64, Policy), Failure> {
        let row = self
            .query(
                "SELECT revision, policy FROM task_secret_authoring_policy",
                &[],
            )?
            .pop();
        let Some(row) = row else {
            return Ok((0, Policy::default()));
        };
        let revision = row["revision"].as_i64().ok_or_else(Failure::internal)?;
        let policy = serde_json::from_str(row["policy"].as_str().ok_or_else(Failure::internal)?)
            .map_err(|_| Failure::internal())?;
        Ok((revision, policy))
    }

    fn require_authoring_policy_admin(&self) -> Result<(), Failure> {
        if !is_nostr_principal(&self.req.principal)
            || self.delegable_parent(TASK_ROOT, SECRETS_MANAGE)?.is_none()
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn get_secret_authoring_policy(&self) -> Result<Value, Failure> {
        self.require_authoring_policy_admin()?;
        let (revision, policy) = self.authoring_policy()?;
        Ok(Self::authoring_policy_response(revision, policy))
    }

    fn authoring_policy_response(revision: i64, policy: Policy) -> Value {
        json!({"revision":revision, "enabled":policy.enabled,
            "references":policy.references, "defaults":policy.defaults})
    }

    pub(super) fn put_secret_authoring_policy(&self) -> Result<Value, Failure> {
        self.require_authoring_policy_admin()?;
        let Update {
            expected_revision,
            enabled,
            references,
            defaults,
        } = self
            .parse()
            .map_err(|_| Failure::bad_request("invalid secret authoring request"))?;
        let mut policy = Policy {
            enabled,
            references,
            defaults,
        };
        policy.validate()?;
        let (revision, _) = self.authoring_policy()?;
        if revision != expected_revision || revision >= MAX_REVISION {
            return Err(Failure::new(
                409,
                "secret authoring policy revision conflict",
            ));
        }
        let revision = revision + 1;
        self.query(
            "INSERT INTO task_secret_authoring_policy VALUES (1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET revision = excluded.revision, policy = excluded.policy",
            &[json!(revision), json!(json!(policy).to_string())],
        )?;
        Ok(Self::authoring_policy_response(revision, policy))
    }

    pub(super) fn preview_secret_authoring(&self) -> Result<Value, Failure> {
        let Preview {
            path,
            ticket,
            mut document,
        } = self
            .parse()
            .map_err(|_| Failure::bad_request("invalid secret authoring request"))?;
        let (path, previous) = match (path, ticket) {
            (Some(path), None) => {
                task_path(&path)?;
                self.require_mutation(&path)?;
                (path, None)
            }
            (None, Some(ticket)) => {
                let node = self.load_node(&ticket)?;
                if !node.path.starts_with(TASK_ROOT) || !self.permitted("task", &node.path, READ)? {
                    return Err(not_found());
                }
                if !self.permitted("task", &node.path, WRITE)? {
                    return Err(Failure::forbidden());
                }
                let previous = self.secret_authoring_revision_document(&node)?;
                (node.path, Some(previous))
            }
            _ => return Err(Failure::bad_request("select a task path or a ticket")),
        };
        let field = tixology::execution_capabilities::REQUIREMENTS_FIELD;
        if document.get(field) != previous.as_ref().and_then(|prior| prior.get(field)) {
            self.validate_task_eligibility(&document)?;
        }
        let (revision, policy) = self.authoring_policy()?;
        Self::apply_authoring_policy(&policy, &path, &mut document, previous.as_ref())?;
        Ok(json!({"policy_revision":revision, FIELD:document[FIELD]}))
    }

    pub(super) fn author_secret_references(
        &self,
        path: &str,
        document: &mut Value,
        previous: Option<&Value>,
    ) -> Result<(), Failure> {
        if !path.starts_with(TASK_ROOT) {
            return Ok(());
        }
        let (_, policy) = self.authoring_policy()?;
        Self::apply_authoring_policy(&policy, path, document, previous)
    }

    fn apply_authoring_policy(
        policy: &Policy,
        path: &str,
        document: &mut Value,
        previous: Option<&Value>,
    ) -> Result<(), Failure> {
        let references = policy.resolve(
            path,
            document.get(FIELD),
            previous.and_then(|doc| doc.get(FIELD)),
        )?;
        if let Some(references) = references {
            if document.is_null() {
                *document = json!({});
            }
            document
                .as_object_mut()
                .ok_or_else(|| {
                    Failure::bad_request("secret references require an object task document")
                })?
                .insert(FIELD.to_owned(), references);
        } else if let Some(object) = document.as_object_mut() {
            object.remove(FIELD);
        }
        Ok(())
    }
}
