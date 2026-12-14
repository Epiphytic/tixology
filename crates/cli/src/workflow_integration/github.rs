use super::{Target, checked_oid, process_output};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    env,
    ffi::OsString,
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;

const HOST: &str = "github.com";
const API_HOST: &str = "api.github.com";
const API_VERSION: &str = "2022-11-28";
const MAX_RESPONSE: usize = 1024 * 1024;
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(20);

type Result<T> = crate::Result<T>;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(super) struct Decimal(String);

impl Decimal {
    pub(super) fn parse(value: &str) -> std::result::Result<Self, String> {
        match value.parse::<u64>() {
            Ok(number) if number > 0 && number.to_string() == value => Ok(Self(value.into())),
            _ => Err("expected a canonical positive decimal GitHub ID or number".into()),
        }
    }

    fn from_number(value: u64) -> Result<Self> {
        Self::parse(&value.to_string()).map_err(Into::into)
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn validate(&self) -> Result<()> {
        Self::parse(&self.0).map(|_| ()).map_err(Into::into)
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct Repo {
    id: u64,
    full_name: String,
}

#[derive(Deserialize)]
struct Branch {
    #[serde(rename = "ref")]
    name: String,
    sha: String,
    repo: Repo,
}

#[derive(Deserialize)]
pub(super) struct Pull {
    id: u64,
    number: u64,
    state: String,
    merged: bool,
    draft: Option<bool>,
    mergeable: Option<bool>,
    mergeable_state: Option<String>,
    merged_at: Option<String>,
    merge_commit_sha: Option<String>,
    base: Branch,
    head: Branch,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct AuthorizedPull {
    pub(super) id: Decimal,
    pub(super) number: Decimal,
    pub(super) base_repository_id: Decimal,
    pub(super) head_repository_id: Decimal,
    pub(super) target_ref: String,
    pub(super) base: String,
    pub(super) head: String,
    pub(super) state: String,
}

pub(super) struct MergedPull {
    pub(super) id: Decimal,
    pub(super) merge_commit: String,
    pub(super) reported_merged_at: i64,
}

pub(super) enum PullObservation {
    Open(AuthorizedPull),
    Merged(MergedPull),
}

impl Pull {
    fn check(&self, target: &Target, number: &Decimal, repo: &Repo) -> Result<()> {
        if self.base.repo != *repo
            || self.head.repo != *repo
            || Decimal::from_number(self.number)? != *number
            || format!("refs/heads/{}", self.base.name) != target.target_ref
        {
            return Err(
                "GitHub pull request does not match the pinned repository, ref or number".into(),
            );
        }
        checked_oid(&self.base.sha)?;
        checked_oid(&self.head.sha)?;
        Decimal::from_number(self.id)?;
        Ok(())
    }

    pub(super) fn open(self, target: &Target, base: &str, head: &str) -> Result<AuthorizedPull> {
        if self.state != "open"
            || self.merged
            || self.merged_at.is_some()
            || self.base.sha != base
            || self.head.sha != head
        {
            return Err("authorization requires the open GitHub pull request with the reviewed base and head".into());
        }
        self.open_details(target)
    }

    pub(super) fn inspect(
        self,
        target: &Target,
        authorized: &AuthorizedPull,
        recorded_at: i64,
    ) -> Result<PullObservation> {
        if self.draft != Some(false) {
            return Err(
                "changed-head observation requires an explicitly non-draft pull request".into(),
            );
        }
        if self.state != "open" {
            let merged = self.merged(authorized, recorded_at)?;
            if merged.merge_commit == authorized.base || merged.merge_commit == authorized.head {
                return Err(
                    "reported merge result must differ from the reviewed base and head".into(),
                );
            }
            return Ok(PullObservation::Merged(merged));
        }
        if self.merged
            || self.merged_at.is_some()
            || self.base.sha != authorized.base
            || Decimal::from_number(self.id)? != authorized.id
        {
            return Err("observation does not match the exact authorized open pull request".into());
        }
        self.open_details(target).map(PullObservation::Open)
    }

    pub(super) fn mergeable_open(self, target: &Target, authorized: &AuthorizedPull) -> Result<()> {
        if self.draft != Some(false)
            || self.mergeable != Some(true)
            || self.mergeable_state.as_deref() != Some("clean")
            || Decimal::from_number(self.id)? != authorized.id
        {
            return Err("conditional merge requires the exact clean non-draft pull request".into());
        }
        self.open(target, &authorized.base, &authorized.head)
            .map(|_| ())
    }

    fn open_details(self, target: &Target) -> Result<AuthorizedPull> {
        Ok(AuthorizedPull {
            id: Decimal::from_number(self.id)?,
            number: Decimal::from_number(self.number)?,
            base_repository_id: Decimal::from_number(self.base.repo.id)?,
            head_repository_id: Decimal::from_number(self.head.repo.id)?,
            target_ref: target.target_ref.clone(),
            base: self.base.sha,
            head: self.head.sha,
            state: self.state,
        })
    }

    pub(super) fn merged(
        self,
        authorized: &AuthorizedPull,
        recorded_at: i64,
    ) -> Result<MergedPull> {
        let id = Decimal::from_number(self.id)?;
        if self.state != "closed"
            || !self.merged
            || id != authorized.id
            || self.head.sha != authorized.head
        {
            return Err(
                "GitHub did not report the authorized pull request merged with the reviewed head"
                    .into(),
            );
        }
        let timestamp = self
            .merged_at
            .as_deref()
            .ok_or("missing GitHub merge time")?;
        let reported_merged_at = utc_second(timestamp)?;
        if reported_merged_at
            .checked_mul(1_000_000)
            .is_none_or(|time| time <= recorded_at)
        {
            return Err("GitHub merge second must be strictly after the authorization".into());
        }
        let merge_commit = self.merge_commit_sha.ok_or("missing GitHub merge commit")?;
        checked_oid(&merge_commit)?;
        Ok(MergedPull {
            id,
            merge_commit,
            reported_merged_at,
        })
    }
}

fn utc_second(value: &str) -> Result<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || &bytes[10..11] != b"T"
        || !bytes.ends_with(b"Z")
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
        || &bytes[17..19] > b"59".as_slice()
    {
        return Err("expected GitHub merge time as an exact UTC second".into());
    }
    let second = OffsetDateTime::parse(value, &Rfc3339)?.unix_timestamp();
    if second <= 0 {
        return Err("GitHub merge time must be after the Unix epoch".into());
    }
    Ok(second)
}

#[derive(Deserialize)]
struct Reference {
    #[serde(rename = "ref")]
    name: String,
    url: String,
    object: ReferenceObject,
}

#[derive(Deserialize)]
struct ReferenceObject {
    #[serde(rename = "type")]
    kind: String,
    sha: String,
}

impl Reference {
    fn tip(self, target: &Target, repo: &Repo) -> Result<String> {
        let url = Url::parse(&self.url)?;
        let (owner, name) = repo
            .full_name
            .split_once('/')
            .ok_or("invalid GitHub repository name")?;
        let expected: Vec<_> = ["repos", owner, name, "git", "refs", "heads"]
            .into_iter()
            .chain(target.branch().split('/'))
            .collect();
        let actual = url
            .path_segments()
            .ok_or("invalid GitHub reference URL")?
            .map(|segment| percent_encoding::percent_decode_str(segment).decode_utf8())
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if self.name != target.target_ref
            || self.object.kind != "commit"
            || url.scheme() != "https"
            || url.host_str() != Some(API_HOST)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || actual != expected
        {
            return Err("GitHub reference does not match the pinned branch or repository".into());
        }
        checked_oid(&self.object.sha)?;
        Ok(self.object.sha)
    }
}

pub(super) struct GitHub {
    executable: PathBuf,
    environment: Vec<(&'static str, OsString)>,
}

impl GitHub {
    pub(super) fn from_environment() -> Result<Self> {
        let path = env::var_os("PATH").ok_or("GitHub CLI requires PATH")?;
        let executable = env::split_paths(&path)
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join("gh"))
            .find(|candidate| candidate.is_file())
            .ok_or("gh was not found on PATH")?;
        let environment = [
            "PATH",
            "HOME",
            "XDG_CONFIG_HOME",
            "GH_CONFIG_DIR",
            "GH_TOKEN",
            "GITHUB_TOKEN",
        ]
        .into_iter()
        .filter_map(|key| env::var_os(key).map(|value| (key, value)))
        .collect();
        Ok(Self {
            executable,
            environment,
        })
    }

    fn api_command(&self, method: &str) -> Command {
        let mut command = Command::new(&self.executable);
        command
            .env_clear()
            .envs(self.environment.iter().map(|(key, value)| (*key, value)));
        command
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env("GH_NO_EXTENSION_UPDATE_NOTIFIER", "1")
            .env("GH_TELEMETRY", "false")
            .args([
                "api",
                "--hostname",
                HOST,
                "--method",
                method,
                "--header",
                "Accept: application/vnd.github+json",
                "--header",
                &format!("X-GitHub-Api-Version: {API_VERSION}"),
            ]);
        command
    }

    fn get<T: DeserializeOwned>(&self, segments: &[&str], deadline: Instant) -> Result<T> {
        let mut url = Url::parse("https://api.github.com/")?;
        url.path_segments_mut()
            .map_err(|()| "invalid GitHub API base")?
            .clear()
            .extend(segments);
        let path = url
            .path()
            .strip_prefix('/')
            .ok_or("invalid GitHub API path")?;
        let (status, bytes) = process_output(
            self.api_command("GET").args(["--", path]),
            MAX_RESPONSE,
            deadline,
        )?;
        if !status.success() {
            return Err("GitHub CLI GET failed; check the configured github.com credentials and repository access".into());
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| "invalid GitHub response for integration proof".into())
    }

    pub(super) fn observe(
        &self,
        target: &Target,
        number: &Decimal,
        need_tip: bool,
    ) -> Result<(Pull, Option<String>)> {
        let deadline = Instant::now() + PROVIDER_TIMEOUT;
        let root = ["repos", &target.owner, &target.repository];
        let before: Repo = self.get(&root, deadline)?;
        let full_name = format!("{}/{}", target.owner, target.repository);
        if Decimal::from_number(before.id)? != target.repository_id
            || !before.full_name.eq_ignore_ascii_case(&full_name)
        {
            return Err("GitHub repository does not match the immutable integration target".into());
        }
        let pull: Pull = self.get(&[&root[..], &["pulls", number.as_str()]].concat(), deadline)?;
        pull.check(target, number, &before)?;
        let tip = if need_tip {
            let mut segments = [&root[..], &["git", "ref", "heads"]].concat();
            segments.extend(target.branch().split('/'));
            let reference: Reference = self.get(&segments, deadline)?;
            Some(reference.tip(target, &before)?)
        } else {
            None
        };
        let after: Repo = self.get(&root, deadline)?;
        if after != before {
            return Err(
                "GitHub repository identity changed while reading integration evidence".into(),
            );
        }
        Ok((pull, tip))
    }
}

mod merge;
pub(super) use merge::{DefiniteRejection, MergeReply};
