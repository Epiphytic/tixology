use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use tixology::Node;

use crate::{
    Failure, Operation,
    authority::{APPEND, READ, WRITE},
    validate_id,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateNode {
    id: String,
    path: String,
    title: String,
    #[serde(default)]
    document: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateNode {
    expected_version: i64,
    title: Option<String>,
    #[serde(default, deserialize_with = "present")]
    document: Option<Value>,
}

fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum EdgeKind {
    DependsOn,
    References,
    Records,
}

impl EdgeKind {
    fn name(&self) -> &'static str {
        match self {
            Self::DependsOn => "depends_on",
            Self::References => "references",
            Self::Records => "records",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateEdge {
    from_id: String,
    to_id: String,
    kind: EdgeKind,
}

#[derive(Deserialize)]
struct StoredNode {
    id: String,
    path: String,
    title: String,
    document: String,
    version: i64,
}

impl StoredNode {
    fn response(&self) -> Result<Value, Failure> {
        let document: Value =
            serde_json::from_str(&self.document).map_err(|_| Failure::internal())?;
        Ok(json!({
            "id": self.id, "path": self.path, "title": self.title,
            "tree": tree(&self.path), "document": document, "version": self.version,
        }))
    }
}

pub(super) fn tree(path: &str) -> &str {
    path.split('/').nth(1).unwrap_or_default()
}

fn validated(node: &Node) -> Result<(), Failure> {
    node.validate()
        .map_err(|error| Failure::bad_request(error.to_string()))
}

fn not_found() -> Failure {
    Failure::new(404, "node not found")
}

impl Operation<'_> {
    fn load_node(&self, id: &str) -> Result<StoredNode, Failure> {
        validate_id(id)?;
        let row = self
            .query(
                "SELECT id, path, title, document, version FROM nodes WHERE id = ?1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    pub(super) fn get_node(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if !self.permitted(tree(&node.path), &node.path, READ)? {
            return Err(not_found());
        }
        node.response()
    }

    pub(super) fn create_node(&self) -> Result<Value, Failure> {
        let input: CreateNode = self.parse()?;
        let node = Node {
            id: input.id,
            path: input.path,
            title: input.title,
        };
        validated(&node)?;
        self.require_mutation(&node.path)?;

        let rows = self.query(
            "INSERT INTO nodes (id, path, title, document) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT DO NOTHING RETURNING id, path, title, document, version",
            &[
                json!(node.id),
                json!(node.path),
                json!(node.title),
                json!(input.document.to_string()),
            ],
        )?;
        let row = rows
            .into_iter()
            .next()
            .ok_or_else(|| Failure::new(409, "node ID or path already exists"))?;
        let stored: StoredNode = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        stored.response()
    }

    pub(super) fn update_node(&self, id: &str) -> Result<Value, Failure> {
        let input: UpdateNode = self.parse()?;
        if input.expected_version < 1 || (input.title.is_none() && input.document.is_none()) {
            return Err(Failure::bad_request(
                "update requires a positive expected version and content",
            ));
        }
        let current = self.load_node(id)?;
        if tree(&current.path) == "history"
            || !self.permitted(tree(&current.path), &current.path, WRITE)?
        {
            return Err(Failure::forbidden());
        }
        let node = Node {
            id: current.id,
            path: current.path,
            title: input.title.unwrap_or(current.title),
        };
        validated(&node)?;

        let document = input
            .document
            .map_or(current.document, |document| document.to_string());
        let rows = self.query(
            "UPDATE nodes SET title = ?2, document = ?3, version = version + 1
             WHERE id = ?1 AND version = ?4 AND version < 9007199254740991
             RETURNING id, path, title, document, version",
            &[
                json!(id),
                json!(node.title),
                json!(document),
                json!(input.expected_version),
            ],
        )?;
        let row = rows
            .into_iter()
            .next()
            .ok_or_else(|| Failure::new(409, "node version conflict"))?;
        let stored: StoredNode = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        if self.permitted(tree(&stored.path), &stored.path, READ)? {
            stored.response()
        } else {
            Ok(json!({"id": stored.id, "version": stored.version}))
        }
    }

    pub(super) fn create_edge(&self) -> Result<Value, Failure> {
        let input: CreateEdge = self.parse()?;
        let from = self.load_node(&input.from_id)?;
        self.require_mutation(&from.path)?;
        let to = self.load_node(&input.to_id)?;
        self.require_mutation(&to.path)?;

        let kind = input.kind.name();
        let inserted = self.query(
            "INSERT INTO edges (from_id, to_id, kind) VALUES (?1, ?2, ?3)
             ON CONFLICT DO NOTHING RETURNING from_id, to_id, kind",
            &[json!(from.id), json!(to.id), json!(kind)],
        )?;
        inserted
            .into_iter()
            .next()
            .ok_or_else(|| Failure::new(409, "edge already exists"))
    }

    fn require_mutation(&self, path: &str) -> Result<(), Failure> {
        let tree = tree(path);
        let action = if tree == "history" { APPEND } else { WRITE };
        if self.permitted(tree, path, action)? {
            return Ok(());
        }
        Err(Failure::forbidden())
    }
}
