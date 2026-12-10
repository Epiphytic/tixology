use serde_json::{Value, json};

const HEAD_QUERY: &str =
    "query MirrorHead($owner: String!, $name: String!, $qualifiedName: String!) {
  repository(owner: $owner, name: $name) {
    ref(qualifiedName: $qualifiedName) {
      target { ... on Commit {
        oid message parents(first: 2) { nodes { oid } }
        mirrorNamespace: file(path: \"tixology\") { name }
      } }
    }
  }
}";

const COMMIT_MUTATION: &str = "mutation MirrorCommit($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid } }
}";

#[derive(Debug, PartialEq, Eq)]
pub struct Head {
    pub sha: String,
    pub parent: Option<String>,
    pub message: String,
    pub namespace_present: bool,
}

pub struct FileChange {
    pub path: String,
    pub content: Option<String>,
}

pub fn head_request(repository: &str, branch: &str) -> Value {
    let (owner, name) = repository.split_once('/').unwrap_or(("", repository));
    json!({
        "query": HEAD_QUERY,
        "variables": {"owner": owner, "name": name, "qualifiedName": format!("refs/heads/{branch}")}
    })
}

pub fn parse_head(response: &Value) -> Option<Head> {
    let target = response_data(response)?.pointer("/repository/ref/target")?;
    let parents = target.pointer("/parents/nodes")?.as_array()?;
    let parent = match parents.as_slice() {
        [] | [_, _] => None,
        [parent] => Some(oid(parent.get("oid")?)?),
        _ => return None,
    };
    Some(Head {
        sha: oid(target.get("oid")?)?,
        parent,
        message: target
            .get("message")?
            .as_str()?
            .trim_end_matches('\n')
            .to_owned(),
        namespace_present: !target.get("mirrorNamespace")?.is_null(),
    })
}

pub fn commit_request(
    repository: &str,
    branch: &str,
    parent: &str,
    message: &str,
    files: &[FileChange],
) -> Value {
    let message = match message.split_once('\n') {
        Some((headline, body)) => {
            json!({"headline": headline, "body": body.strip_prefix('\n').unwrap_or(body)})
        }
        None => json!({"headline": message}),
    };
    let mut additions = Vec::new();
    let mut deletions = Vec::new();
    for file in files {
        match &file.content {
            Some(content) => {
                additions.push(
                    json!({"path": file.path, "contents": encode_contents(content.as_bytes())}),
                );
            }
            None => deletions.push(json!({"path": file.path})),
        }
    }
    json!({
        "query": COMMIT_MUTATION,
        "variables": {"input": {
            "branch": {"repositoryNameWithOwner": repository, "branchName": format!("refs/heads/{branch}")},
            "expectedHeadOid": parent,
            "message": message,
            "fileChanges": {"additions": additions, "deletions": deletions}
        }}
    })
}

pub fn parse_commit(response: &Value) -> Option<String> {
    oid(response_data(response)?.pointer("/createCommitOnBranch/commit/oid")?)
}

fn response_data(response: &Value) -> Option<&Value> {
    if response.get("errors").is_some() {
        return None;
    }
    response.get("data")
}

fn oid(value: &Value) -> Option<String> {
    let value = value.as_str()?;
    (value.len() == 40
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| value.to_owned())
}

fn encode_contents(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let digit = |index| char::from(ALPHABET[usize::from(index)]);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        encoded.push(digit(first >> 2));
        encoded.push(digit(((first & 3) << 4) | (second >> 4)));
        encoded.push(if chunk.len() >= 2 {
            digit(((second & 15) << 2) | (third >> 6))
        } else {
            '='
        });
        encoded.push(if chunk.len() == 3 {
            digit(third & 63)
        } else {
            '='
        });
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
    const PARENT: &str = "fedcba9876543210fedcba9876543210fedcba98";

    #[test]
    fn head_read_requires_a_commit_and_complete_response() {
        let request = head_request("Epiphytic/mirror", "snapshots/dev");
        assert_eq!(
            request["variables"],
            json!({
                "owner": "Epiphytic", "name": "mirror", "qualifiedName": "refs/heads/snapshots/dev"
            })
        );
        let mut response = json!({"data": {"repository": {"ref": {"target": {
            "oid": HEAD, "message": "Mirror receipt\n\nDetails\n", "parents": {"nodes": [{"oid": PARENT}]},
            "mirrorNamespace": null
        }}}}});
        let head = parse_head(&response).unwrap();
        assert_eq!(head.sha, HEAD);
        assert_eq!(head.parent.as_deref(), Some(PARENT));
        assert_eq!(head.message, "Mirror receipt\n\nDetails");
        let target = "/data/repository/ref/target";
        response.pointer_mut(target).unwrap()["parents"]["nodes"] = json!([]);
        assert_eq!(parse_head(&response).unwrap().parent, None);
        response.pointer_mut(target).unwrap()["parents"]["nodes"] = json!([{"oid": "bad"}]);
        assert!(parse_head(&response).is_none());
        response.pointer_mut(target).unwrap()["parents"]["nodes"] = json!([]);
        response["errors"] = json!([{"message": "Partial response"}]);
        assert!(parse_head(&response).is_none());
        assert!(parse_head(&json!({"data": {"repository": {"ref": null}}})).is_none());
    }

    #[test]
    fn commit_request_adds_and_deletes_files_with_expected_head() {
        let request = commit_request(
            "Epiphytic/mirror",
            "snapshots/dev",
            HEAD,
            "Receipt\n\nDetails",
            &[
                FileChange {
                    path: "a.ttl".into(),
                    content: Some("é\n".into()),
                },
                FileChange {
                    path: "b.ttl".into(),
                    content: Some("a".into()),
                },
                FileChange {
                    path: "c.ttl".into(),
                    content: Some("ab".into()),
                },
                FileChange {
                    path: "empty.ttl".into(),
                    content: Some(String::new()),
                },
                FileChange {
                    path: "retired.ttl".into(),
                    content: None,
                },
            ],
        );
        assert_eq!(
            request["variables"]["input"],
            json!({
                "branch": {"repositoryNameWithOwner": "Epiphytic/mirror", "branchName": "refs/heads/snapshots/dev"},
                "expectedHeadOid": HEAD,
                "message": {"headline": "Receipt", "body": "Details"},
                "fileChanges": {
                    "additions": [
                        {"path": "a.ttl", "contents": "w6kK"},
                        {"path": "b.ttl", "contents": "YQ=="},
                        {"path": "c.ttl", "contents": "YWI="},
                        {"path": "empty.ttl", "contents": ""}
                    ],
                    "deletions": [{"path": "retired.ttl"}]
                }
            })
        );
    }

    #[test]
    fn commit_read_rejects_partial_data_and_invalid_oids() {
        let mut response = json!({"data": {"createCommitOnBranch": {"commit": {"oid": HEAD}}}});
        assert_eq!(parse_commit(&response).as_deref(), Some(HEAD));
        response["errors"] = json!([{"message": "Ref changed"}]);
        assert!(parse_commit(&response).is_none());
        response.as_object_mut().unwrap().remove("errors");
        response["data"]["createCommitOnBranch"]["commit"]["oid"] = json!("invalid");
        assert!(parse_commit(&response).is_none());
    }
}
