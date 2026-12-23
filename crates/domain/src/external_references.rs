use oxrdf::NamedNodeRef;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::WRITE,
    forest::{UpdateNode, tree},
};

const FIELD: &str = "externalReferences";
const MAX_REFERENCE_BYTES: usize = 32 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum Relation {
    References,
    Cites,
    TrackedAs,
    RelatedTo,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum DigestCoverage {
    SourceBytes,
    SelectedPassage,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Selector {
    #[serde(rename = "type")]
    kind: String,
    range_convention: String,
    source_version: String,
    value: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Digest {
    algorithm: String,
    covers: DigestCoverage,
    value: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Reference {
    relation: Relation,
    target: String,
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selector: Option<Selector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest: Option<Digest>,
}

impl Reference {
    fn validate(&self) -> Result<(), Failure> {
        absolute(&self.target, "target")?;
        if self.target.starts_with("urn:tixology:artifact:") {
            return Err(Failure::bad_request(
                "attach catalog artifacts through the artifact links API",
            ));
        }
        nonempty(&self.label, "label")?;
        if let Some(version_uri) = &self.version_uri {
            absolute(version_uri, "versionUri")?;
        }
        if let Some(selector) = &self.selector {
            nonempty(&selector.kind, "selector type")?;
            nonempty(&selector.range_convention, "selector rangeConvention")?;
            absolute(&selector.source_version, "selector sourceVersion")?;
            nonempty(&selector.value, "selector value")?;
        }
        if let Some(digest) = &self.digest {
            nonempty(&digest.algorithm, "digest algorithm")?;
            nonempty(&digest.value, "digest value")?;
            if matches!(digest.covers, DigestCoverage::SelectedPassage) && self.selector.is_none() {
                return Err(Failure::bad_request(
                    "selected passage digest requires a selector",
                ));
            }
        }
        Ok(())
    }
}

fn nonempty(value: &str, field: &str) -> Result<(), Failure> {
    if value.trim().is_empty() {
        return Err(Failure::bad_request(format!("{field} must contain text")));
    }
    Ok(())
}

fn absolute(value: &str, field: &str) -> Result<(), Failure> {
    NamedNodeRef::new(value)
        .map(|_| ())
        .map_err(|_| Failure::bad_request(format!("{field} must be an absolute IRI")))
}

pub(super) fn validate_document(document: &Value) -> Result<(), Failure> {
    let Some(references) = document.get(FIELD) else {
        return Ok(());
    };
    validate_references(references)
}

pub(super) fn validate_references(references: &Value) -> Result<(), Failure> {
    let items = references
        .as_array()
        .ok_or_else(|| Failure::bad_request("externalReferences must be an array"))?;
    if references.to_string().len() > MAX_REFERENCE_BYTES {
        return Err(Failure::bad_request("externalReferences exceeds 32 KiB"));
    }
    for value in items {
        let reference: Reference = Reference::deserialize(value)
            .map_err(|_| Failure::bad_request("invalid external reference"))?;
        reference.validate()?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttachReference {
    expected_version: Option<i64>,
    revision: Option<i64>,
    lease_token: Option<String>,
    reference: Reference,
}

fn append(document: &mut Value, reference: Value) -> Result<(), Failure> {
    if document.is_null() {
        *document = json!({});
    }
    let fields = document
        .as_object_mut()
        .ok_or_else(|| Failure::new(409, "references require an object document"))?;
    fields
        .entry(FIELD)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| Failure::bad_request("externalReferences must be an array"))?
        .push(reference);
    Ok(())
}

fn response(node: &Value) -> Value {
    if node.get("document").is_none() {
        return node.clone();
    }
    let references = node["document"][FIELD]
        .as_array()
        .map_or_else(|| json!([]), |values| json!(values));
    let mut reply = json!({"version": node["version"], FIELD: references});
    for key in ["revision", "pending_revision"] {
        if let Some(value) = node.get(key) {
            reply[key] = value.clone();
        }
    }
    reply
}

impl Operation<'_> {
    pub(super) fn list_external_references(&self, id: &str) -> Result<Value, Failure> {
        Ok(response(&self.get_node(id)?))
    }

    pub(super) fn attach_external_reference(&self, id: &str) -> Result<Value, Failure> {
        let input: AttachReference = self.parse()?;
        match (input.expected_version, input.revision, &input.lease_token) {
            (Some(version), None, None) | (None, Some(version), _) if version > 0 => {}
            _ => {
                return Err(Failure::bad_request(
                    "supply a positive expectedVersion or revision",
                ));
            }
        }
        let current = self.load_node(id)?;
        if tree(&current.path) == "history"
            || !self.permitted(tree(&current.path), &current.path, WRITE)?
        {
            return Err(self.denied_node_mutation(&current.path)?);
        }
        let reference = serde_json::to_value(input.reference).map_err(|_| Failure::internal())?;
        let node = if let Some(revision) = input.revision {
            if tree(&current.path) != "task" {
                return Err(Failure::bad_request("revision is only supported for tasks"));
            }
            self.revise_claimed_content(
                &current,
                Some(revision),
                input.lease_token.as_deref(),
                |content| {
                    let previous = content["document"].clone();
                    append(&mut content["document"], reference)?;
                    validate_document(&content["document"])?;
                    self.author_secret_references(
                        &current.path,
                        &mut content["document"],
                        Some(&previous),
                    )
                },
            )?
        } else {
            let mut document =
                serde_json::from_str(&current.document).map_err(|_| Failure::internal())?;
            append(&mut document, reference)?;
            self.write_validated_node(
                id,
                UpdateNode {
                    expected_version: input.expected_version.ok_or_else(Failure::internal)?,
                    revision: None,
                    title: None,
                    document: Some(document),
                    priority: None,
                    lease_token: None,
                    task_id: None,
                },
                current,
            )?
        };
        Ok(response(&node))
    }
}
