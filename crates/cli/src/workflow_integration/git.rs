use super::{IntegrationMethod, checked_oid, process_output};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

type Result<T> = crate::Result<T>;

const LOCAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OBJECT: usize = 256 * 1024;
const MAX_METADATA: usize = 16 * 1024;

pub(super) struct LocalGit<'a> {
    repo: &'a Path,
    deadline: Instant,
}

struct Commit {
    tree: String,
    parents: Vec<String>,
}

pub(super) struct MergeProof {
    pub(super) first_parent: String,
    pub(super) second_parent: Option<String>,
    pub(super) merge_tree: String,
    pub(super) reviewed_head_tree: String,
}

impl<'a> LocalGit<'a> {
    pub(super) fn open(repo: &'a Path) -> Result<Self> {
        let local = Self {
            repo,
            deadline: Instant::now() + LOCAL_TIMEOUT,
        };
        let format = local.line(&["rev-parse", "--show-object-format"])?;
        let shallow = local.line(&["rev-parse", "--is-shallow-repository"])?;
        if format != "sha1" || shallow != "false" {
            return Err("integration requires a complete local SHA-1 Git repository".into());
        }
        for marker in [
            "info/grafts",
            "objects/info/alternates",
            "objects/info/http-alternates",
        ] {
            let marker_path = local.git_path(marker)?;
            match fs::symlink_metadata(&marker_path) {
                Ok(_) => {
                    return Err(format!(
                        "integration refuses configured Git repository metadata {marker}"
                    )
                    .into());
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut config = local.command();
        config.args([
            "config",
            "--get-regexp",
            r"^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$",
        ]);
        let (status, _) = process_output(&mut config, MAX_METADATA, local.deadline)?;
        match status.code() {
            Some(1) => {}
            Some(0) => {
                return Err("integration refuses a partial or promisor Git repository".into());
            }
            _ => return Err("could not inspect local Git repository configuration".into()),
        }
        match fs::read_dir(local.git_path("objects/pack")?) {
            Ok(entries) => {
                for entry in entries {
                    if Instant::now() >= local.deadline {
                        return Err("local Git verification deadline exceeded".into());
                    }
                    if Path::new(&entry?.file_name())
                        .extension()
                        .is_some_and(|ext| ext == "promisor")
                    {
                        return Err("integration refuses a Git promisor pack".into());
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(local)
    }

    fn command(&self) -> Command {
        let mut command = crate::workflow_review::git(self.repo);
        command.args(["-c", "core.commitGraph=false"]);
        command
    }

    fn line(&self, args: &[&str]) -> Result<String> {
        let (status, bytes) =
            process_output(self.command().args(args), MAX_METADATA, self.deadline)?;
        if !status.success() {
            return Err("could not read required local Git metadata".into());
        }
        let line = String::from_utf8(bytes)?;
        line.strip_suffix('\n')
            .filter(|line| !line.contains(['\n', '\r', '\0']))
            .map(str::to_owned)
            .ok_or_else(|| "invalid local Git metadata".into())
    }

    fn git_path(&self, name: &str) -> Result<PathBuf> {
        let path = PathBuf::from(self.line(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            name,
        ])?);
        if !path.is_absolute() {
            return Err("Git did not return an absolute metadata path".into());
        }
        Ok(path)
    }

    fn commit(&self, id: &str) -> Result<Commit> {
        checked_oid(id)?;
        if self.line(&["cat-file", "-t", id])? != "commit" {
            return Err("integration proof requires exact local Git commit objects".into());
        }
        let (status, raw) = process_output(
            self.command().args(["cat-file", "commit", id]),
            MAX_OBJECT,
            self.deadline,
        )?;
        if !status.success() {
            return Err("could not read an exact local Git commit object".into());
        }
        let headers = raw
            .split(|byte| *byte == b'\n')
            .take_while(|line| !line.is_empty());
        let mut tree = None;
        let mut parents = Vec::new();
        for line in headers {
            if let Some(value) = line.strip_prefix(b"tree ") {
                let value = std::str::from_utf8(value)?;
                checked_oid(value)?;
                if tree.replace(value.to_owned()).is_some() {
                    return Err("local Git commit has more than one tree header".into());
                }
            } else if let Some(value) = line.strip_prefix(b"parent ") {
                let value = std::str::from_utf8(value)?;
                checked_oid(value)?;
                parents.push(value.to_owned());
            }
        }
        Ok(Commit {
            tree: tree.ok_or("missing local Git commit tree header")?,
            parents,
        })
    }

    fn ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool> {
        let (status, _) = process_output(
            self.command()
                .args(["merge-base", "--is-ancestor", ancestor, descendant]),
            MAX_METADATA,
            self.deadline,
        )?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err("unable to establish ancestry from complete local Git objects".into()),
        }
    }

    pub(super) fn verify_review_base(&self, base: &str, head: &str) -> Result<()> {
        let _base = self.commit(base)?;
        let _head = self.commit(head)?;
        self.require_review_base(base, head)
    }

    fn require_review_base(&self, base: &str, head: &str) -> Result<()> {
        if base == head || !self.ancestor(base, head)? {
            return Err("reviewed Git base must be an ancestor of the reviewed head".into());
        }
        Ok(())
    }

    pub(super) fn verify_merge(
        &self,
        method: IntegrationMethod,
        base: &str,
        head: &str,
        merge: &str,
        tip: &str,
    ) -> Result<MergeProof> {
        let _base = self.commit(base)?;
        let head_commit = self.commit(head)?;
        let merge_commit = self.commit(merge)?;
        let _tip = self.commit(tip)?;
        self.require_review_base(base, head)?;
        let (first_parent, second_parent) = match (method, merge_commit.parents.as_slice()) {
            (IntegrationMethod::Classic, [first_parent, second_parent]) => {
                if first_parent != base || second_parent != head {
                    return Err(
                        "Git merge parents do not match the reviewed base and head in order".into(),
                    );
                }
                (first_parent, Some(second_parent.clone()))
            }
            (IntegrationMethod::Classic, _) => {
                return Err(
                    "integration requires a classic Git merge with exactly two parents".into(),
                );
            }
            (IntegrationMethod::SingleParent(_), [first_parent]) => {
                if merge == base || merge == head {
                    return Err("single-parent integration result must differ from the reviewed base and head".into());
                }
                if first_parent != base {
                    return Err(
                        "single-parent integration result parent does not match the reviewed base"
                            .into(),
                    );
                }
                (first_parent, None)
            }
            (IntegrationMethod::SingleParent(_), _) => {
                return Err("integration requires a Git result with exactly one parent".into());
            }
        };
        if merge_commit.tree != head_commit.tree
            || self.line(&["cat-file", "-t", &head_commit.tree])? != "tree"
        {
            return Err(
                "Git merge tree does not match the locally available reviewed head tree".into(),
            );
        }
        if !self.ancestor(merge, tip)? {
            return Err(
                "observed GitHub target tip does not contain the exact merge commit".into(),
            );
        }
        Ok(MergeProof {
            first_parent: first_parent.clone(),
            second_parent,
            merge_tree: merge_commit.tree,
            reviewed_head_tree: head_commit.tree,
        })
    }
}
