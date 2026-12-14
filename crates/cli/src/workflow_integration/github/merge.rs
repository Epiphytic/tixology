use super::*;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
pub(in crate::workflow_integration) struct ObservedCommit {
    pub(in crate::workflow_integration) sha: String,
    pub(in crate::workflow_integration) tree: ObjectId,
    pub(in crate::workflow_integration) parents: Vec<ObjectId>,
}

#[derive(Deserialize)]
pub(in crate::workflow_integration) struct ObjectId {
    pub(in crate::workflow_integration) sha: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(in crate::workflow_integration) enum DefiniteRejection {
    CannotMerge,
    Conflict,
}

impl DefiniteRejection {
    pub(in crate::workflow_integration) fn status(self) -> u16 {
        match self {
            Self::CannotMerge => 405,
            Self::Conflict => 409,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(in crate::workflow_integration) enum MergeReply {
    Acknowledged(String),
    Rejected(DefiniteRejection),
    Unknown,
}

fn merge_reply(success: bool, bytes: &[u8]) -> MergeReply {
    fn parse(success: bool, bytes: &[u8]) -> Option<MergeReply> {
        let text = std::str::from_utf8(bytes).ok()?;
        let (headers, body) = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))?;
        let status = headers.lines().next()?;
        let mut parts = status.split_ascii_whitespace();
        if !matches!(
            parts.next()?,
            "HTTP/1.1" | "HTTP/2.0" | "HTTP/2" | "HTTP/3.0" | "HTTP/3"
        ) {
            return None;
        }
        let body: Value = serde_json::from_str(body).ok()?;
        match (success, parts.next()?) {
            (true, "200") if body["merged"] == true => {
                let sha = body["sha"].as_str()?;
                checked_oid(sha).ok()?;
                Some(MergeReply::Acknowledged(sha.to_owned()))
            }
            (false, code)
                if body["message"]
                    .as_str()
                    .is_some_and(|message| !message.is_empty()) =>
            {
                let rejection = match code {
                    "405" => DefiniteRejection::CannotMerge,
                    "409" => DefiniteRejection::Conflict,
                    _ => return None,
                };
                Some(MergeReply::Rejected(rejection))
            }
            _ => None,
        }
    }

    parse(success, bytes).unwrap_or(MergeReply::Unknown)
}

impl GitHub {
    pub(in crate::workflow_integration) fn branch_protection(
        &self,
        target: &Target,
    ) -> Result<String> {
        let deadline = Instant::now() + PROVIDER_TIMEOUT;
        let mut protection: Value = self.get(
            &[
                "repos",
                &target.owner,
                &target.repository,
                "branches",
                target.branch(),
                "protection",
            ],
            deadline,
        )?;
        let checks = &protection["required_status_checks"];
        let configured = checks["contexts"].as_array().is_some_and(|contexts| {
            !contexts.is_empty()
                && contexts
                    .iter()
                    .all(|context| context.as_str().is_some_and(|name| !name.trim().is_empty()))
        });
        let reviews = &protection["required_pull_request_reviews"];
        let no_bypass = match reviews.get("bypass_pull_request_allowances") {
            None | Some(Value::Null) => true,
            Some(Value::Object(allowances)) => allowances.iter().all(|(kind, entries)| {
                matches!(kind.as_str(), "users" | "teams" | "apps")
                    && entries.as_array().is_some_and(Vec::is_empty)
            }),
            _ => false,
        };
        if !configured
            || !no_bypass
            || checks["strict"] != true
            || protection["enforce_admins"]["enabled"] != true
            || protection["allow_force_pushes"]["enabled"] != false
            || protection["required_pull_request_reviews"]["required_approving_review_count"]
                .as_u64()
                .is_none_or(|count| count == 0)
        {
            return Err("conditional merge requires readable strict branch checks, required PR review without bypass, admin enforcement and disabled force pushes".into());
        }
        let rules: Vec<Value> = self.get(
            &[
                "repos",
                &target.owner,
                &target.repository,
                "rules",
                "branches",
                target.branch(),
            ],
            deadline,
        )?;
        if !rules.is_empty() {
            return Err(
                "conditional merge cannot establish protection with active GitHub rulesets".into(),
            );
        }
        protection.sort_all_objects();
        let mut hash = Sha256::new();
        hash.update(b"tixology-github-protection-v1\0");
        hash.update(serde_json::to_vec(&(protection, rules))?);
        Ok(hex::encode(hash.finalize()))
    }

    pub(in crate::workflow_integration) fn conditional_merge(
        &self,
        target: &Target,
        number: &Decimal,
        head: &str,
        method: &str,
    ) -> MergeReply {
        if checked_oid(head).is_err() {
            return MergeReply::Unknown;
        }
        let path = format!(
            "repos/{}/{}/pulls/{}/merge",
            target.owner,
            target.repository,
            number.as_str()
        );
        let mut command = self.api_command("PUT");
        command.args([
            "--include",
            "--raw-field",
            &format!("sha={head}"),
            "--raw-field",
            &format!("merge_method={method}"),
            "--",
            &path,
        ]);
        match process_output(
            &mut command,
            MAX_RESPONSE,
            Instant::now() + PROVIDER_TIMEOUT,
        ) {
            Ok((status, bytes)) if status.code().is_some() => merge_reply(status.success(), &bytes),
            _ => MergeReply::Unknown,
        }
    }

    pub(in crate::workflow_integration) fn commit(
        &self,
        target: &Target,
        sha: &str,
    ) -> Result<ObservedCommit> {
        checked_oid(sha)?;
        let commit: ObservedCommit = self.get(
            &[
                "repos",
                &target.owner,
                &target.repository,
                "git",
                "commits",
                sha,
            ],
            Instant::now() + PROVIDER_TIMEOUT,
        )?;
        if commit.sha != sha {
            return Err(
                "GitHub returned a different commit from the requested merge result".into(),
            );
        }
        checked_oid(&commit.tree.sha)?;
        for parent in &commit.parents {
            checked_oid(&parent.sha)?;
        }
        Ok(commit)
    }

    pub(in crate::workflow_integration) fn require_ancestor(
        &self,
        target: &Target,
        merge: &str,
        tip: &str,
    ) -> Result<()> {
        checked_oid(merge)?;
        checked_oid(tip)?;
        if merge == tip {
            return Ok(());
        }
        #[derive(Deserialize)]
        struct Comparison {
            status: String,
            ahead_by: u64,
            behind_by: u64,
            base_commit: ObjectId,
            merge_base_commit: ObjectId,
        }
        let comparison: Comparison = self.get(
            &[
                "repos",
                &target.owner,
                &target.repository,
                "compare",
                &format!("{merge}...{tip}"),
            ],
            Instant::now() + PROVIDER_TIMEOUT,
        )?;
        if comparison.status != "ahead"
            || comparison.ahead_by == 0
            || comparison.behind_by != 0
            || comparison.base_commit.sha != merge
            || comparison.merge_base_commit.sha != merge
        {
            return Err(
                "observed GitHub target tip does not contain the exact merge result".into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod conditional_merge_reply_tests {
    use super::*;

    #[test]
    fn only_complete_documented_http_rejections_clear_the_unknown_outcome() {
        let rejection = b"HTTP/2.0 409 Conflict\r\nContent-Type: application/json\r\n\r\n{\"message\":\"head changed\"}";
        assert_eq!(
            merge_reply(false, rejection),
            MergeReply::Rejected(DefiniteRejection::Conflict)
        );
        let rejected = b"HTTP/2.0 405 Method Not Allowed\n\n{\"message\":\"merge blocked\"}";
        assert_eq!(
            merge_reply(false, rejected),
            MergeReply::Rejected(DefiniteRejection::CannotMerge)
        );
        for ambiguous in [
            b"HTTP/2.0 409 Conflict".as_slice(),
            b"HTTP/2.0 409 Conflict\n\nwrong",
            b"HTTP/2.0 502 Bad Gateway\n\n{\"message\":\"bad gateway\"}",
            b"gh: head changed (HTTP 409)",
        ] {
            assert_eq!(merge_reply(false, ambiguous), MergeReply::Unknown);
        }
        assert_eq!(merge_reply(true, rejection), MergeReply::Unknown);
    }
}
