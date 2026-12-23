use super::{IntegrationMethod, checked_oid, process_output};
use std::{
    fs, io,
    os::unix::ffi::OsStrExt,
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

pub(super) struct RebaseProof {
    pub(super) merge: MergeProof,
    pub(super) reviewed_commits: Vec<String>,
    pub(super) rewritten_commits: Vec<String>,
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

    pub(super) fn reviewed_diff_sha256(&self, base: &str, head: &str) -> Result<String> {
        use sha2::{Digest, Sha256};

        checked_oid(base)?;
        checked_oid(head)?;
        let (status, bytes) = process_output(
            self.command().args([
                "diff",
                "--binary",
                "--full-index",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--diff-algorithm=myers",
                "--indent-heuristic",
                "--find-renames=50%",
                "--no-relative",
                "-U3",
                "--inter-hunk-context=0",
                "-O/dev/null",
                "--submodule=short",
                "--ignore-submodules=none",
                base,
                head,
                "--",
            ]),
            512 * 1024,
            self.deadline,
        )?;
        if !status.success() || bytes.is_empty() {
            return Err("could not recompute the exact reviewed Git diff".into());
        }
        Ok(format!("{:x}", Sha256::digest(&bytes)))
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

    /// Recreate a reviewed two-parent merge in a disposable object database.
    /// The trusted checkout supplies objects, but its config and hooks are not run.
    fn merge_repository(&self) -> Result<tempfile::TempDir> {
        let source = fs::canonicalize(self.git_path("objects")?)?;
        let mut alternate = source.as_os_str().as_bytes().to_vec();
        if alternate.contains(&b'\n') || alternate.contains(&b'\r') {
            return Err("Git object directory must be representable as an alternate".into());
        }
        alternate.push(b'\n');
        let scratch = tempfile::tempdir()?;
        let mut init = crate::workflow_review::git(scratch.path());
        let (status, _) = process_output(
            init.args([
                "init",
                "--bare",
                "--quiet",
                "--template=",
                "--object-format=sha1",
            ]),
            MAX_METADATA,
            self.deadline,
        )?;
        if !status.success() {
            return Err("could not initialize the disposable Git object database".into());
        }
        fs::write(scratch.path().join("objects/info/alternates"), alternate)?;
        Ok(scratch)
    }

    fn recreate_merge_tree(
        &self,
        scratch: &Path,
        first_parent: &str,
        head: &str,
        base: Option<&str>,
    ) -> Result<String> {
        let mut git = crate::workflow_review::git(scratch);
        git.args(["merge-tree", "--write-tree"]);
        if let Some(base) = base {
            git.args(["--merge-base", base]);
        }
        let (status, bytes) =
            process_output(git.args([first_parent, head]), MAX_METADATA, self.deadline)?;
        if !status.success() {
            return Err("local Git could not recreate a clean merge of the reviewed change and the target parent".into());
        }
        let output = String::from_utf8(bytes)?;
        let tree = output
            .strip_suffix('\n')
            .ok_or("invalid recreated merge tree")?;
        checked_oid(tree)?;
        Ok(tree.to_owned())
    }

    pub(super) fn verify_reconciliation(
        &self,
        base: &str,
        head: &str,
        merge: &str,
        tip: &str,
    ) -> Result<MergeProof> {
        let merge_commit = self.commit(merge)?;
        let [first, second] = merge_commit.parents.as_slice() else {
            return self.verify_merge(
                IntegrationMethod::SingleParent(super::SINGLE_PARENT_PREVIEW_DIGEST),
                base,
                head,
                merge,
                tip,
            );
        };
        let base_commit = self.commit(base)?;
        let head_commit = self.commit(head)?;
        let _ = self.commit(first)?;
        let _ = self.commit(tip)?;
        self.require_review_base(base, head)?;
        if second != head
            || first == head
            || self.line(&["merge-base", "--all", first, head])? != base
            || !self.ancestor(merge, tip)?
        {
            return Err(
                "merge does not match the exact reviewed base, head and observed target".into(),
            );
        }
        let expected = if first == base {
            head_commit.tree.clone()
        } else {
            self.recreate_merge_tree(self.merge_repository()?.path(), first, head, None)?
        };
        if merge_commit.tree != expected
            || self.line(&["cat-file", "-t", &head_commit.tree])? != "tree"
            || self.line(&["cat-file", "-t", &base_commit.tree])? != "tree"
        {
            return Err("observed merge tree does not match the reapplied reviewed change".into());
        }
        Ok(MergeProof {
            first_parent: first.clone(),
            second_parent: Some(second.clone()),
            merge_tree: expected,
            reviewed_head_tree: head_commit.tree,
        })
    }

    pub(super) fn verify_rebase(
        &self,
        base: &str,
        head: &str,
        result: &str,
        tip: &str,
    ) -> Result<RebaseProof> {
        const MAX_COMMITS: usize = 64;
        let base_commit = self.commit(base)?;
        let head_commit = self.commit(head)?;
        let result_commit = self.commit(result)?;
        let _ = self.commit(tip)?;
        self.require_review_base(base, head)?;
        if head == result || !self.ancestor(result, tip)? {
            return Err("rebased result is not a distinct commit on the observed target".into());
        }
        let mut original = Vec::new();
        let mut inspected = head.to_owned();
        while inspected != base {
            if original.len() == MAX_COMMITS {
                return Err("reviewed rebase exceeds the 64-commit limit".into());
            }
            let entry = self.commit(&inspected)?;
            let [parent] = entry.parents.as_slice() else {
                return Err(
                    "reviewed rebase requires a linear chain from the approved base".into(),
                );
            };
            original.push((inspected, entry.tree, parent.clone()));
            inspected = parent.clone();
        }
        original.reverse();
        let mut rewritten = Vec::with_capacity(original.len());
        inspected = result.to_owned();
        for _ in &original {
            let entry = self.commit(&inspected)?;
            let [parent] = entry.parents.as_slice() else {
                return Err("provider rebase result does not have a matching linear chain".into());
            };
            rewritten.push((inspected, entry.tree, parent.clone()));
            inspected = parent.clone();
        }
        let onto = inspected;
        if !self.ancestor(base, &onto)? || self.ancestor(head, &onto)? {
            return Err("rebase target parent must descend from the approved base without the reviewed head".into());
        }
        rewritten.reverse();

        let scratch = self.merge_repository()?;
        let mut original_parent_tree = base_commit.tree;
        let mut rewritten_parent_tree = self.commit(&onto)?.tree;
        for ((id, tree, parent), (rewritten_id, rewritten_tree, rewritten_parent)) in
            original.iter().zip(&rewritten)
        {
            let expected =
                self.recreate_merge_tree(scratch.path(), rewritten_parent, id, Some(parent))?;
            if tree == &original_parent_tree
                || rewritten_tree == &rewritten_parent_tree
                || rewritten_tree != &expected
                || original
                    .iter()
                    .any(|(candidate, _, _)| candidate == rewritten_id)
            {
                return Err("rebased commit does not reproduce the exact reviewed change".into());
            }
            original_parent_tree.clone_from(tree);
            rewritten_parent_tree.clone_from(rewritten_tree);
        }
        Ok(RebaseProof {
            merge: MergeProof {
                first_parent: onto,
                second_parent: None,
                merge_tree: result_commit.tree,
                reviewed_head_tree: head_commit.tree,
            },
            reviewed_commits: original.into_iter().map(|(id, _, _)| id).collect(),
            rewritten_commits: rewritten.into_iter().map(|(id, _, _)| id).collect(),
        })
    }

    pub(super) fn reviewed_head_tree(&self, base: &str, head: &str) -> Result<String> {
        self.verify_review_base(base, head)?;
        let tree = self.commit(head)?.tree;
        if self.line(&["cat-file", "-t", &tree])? != "tree" {
            return Err("reviewed Git head does not have an available tree".into());
        }
        Ok(tree)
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

#[cfg(test)]
mod reconciliation_tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
        let output = crate::workflow_review::git(dir)
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "fixture Git command failed: {args:?}"
        );
        String::from_utf8(output.stdout).unwrap().trim().into()
    }

    #[test]
    fn recomputes_only_the_exact_reviewed_change_on_an_advanced_target() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        git(
            path,
            &[
                "init",
                "--quiet",
                "--initial-branch=main",
                "--object-format=sha1",
            ],
        );
        fs::write(path.join("source"), "base\n").unwrap();
        git(path, &["add", "source"]);
        git(path, &["commit", "--quiet", "-m", "base"]);
        let base = git(path, &["rev-parse", "HEAD"]);
        git(path, &["switch", "--quiet", "-c", "reviewed"]);
        fs::write(path.join("source"), "reviewed\n").unwrap();
        git(path, &["commit", "--quiet", "-am", "reviewed"]);
        let head = git(path, &["rev-parse", "HEAD"]);
        let head_tree = git(path, &["rev-parse", "HEAD^{tree}"]);
        git(path, &["switch", "--quiet", "main"]);
        fs::write(path.join("unrelated"), "unrelated target change\n").unwrap();
        git(path, &["add", "unrelated"]);
        git(path, &["commit", "--quiet", "-m", "advance target"]);
        let first = git(path, &["rev-parse", "HEAD"]);
        git(
            path,
            &["merge", "--quiet", "--no-ff", "--no-edit", "reviewed"],
        );
        let merge = git(path, &["rev-parse", "HEAD"]);
        let tree = git(path, &["rev-parse", "HEAD^{tree}"]);

        let local = LocalGit::open(path).unwrap();
        let proof = local
            .verify_reconciliation(&base, &head, &merge, &merge)
            .unwrap();
        assert_eq!(proof.first_parent, first);
        assert_eq!(proof.merge_tree, tree);
        assert_ne!(proof.merge_tree, head_tree);
        assert!(
            local
                .verify_reconciliation(&base, &head, &merge, &first)
                .is_err()
        );
        assert!(
            local
                .verify_reconciliation(&base, &first, &merge, &merge)
                .is_err()
        );

        let tampered = git(
            path,
            &[
                "commit-tree",
                &head_tree,
                "-p",
                &first,
                "-p",
                &head,
                "-m",
                "lost target tree",
            ],
        );
        assert!(
            local
                .verify_reconciliation(&base, &head, &tampered, &tampered)
                .is_err()
        );
        let no_change = git(
            path,
            &[
                "commit-tree",
                &tree,
                "-p",
                &merge,
                "-p",
                &head,
                "-m",
                "no reviewed change",
            ],
        );
        assert!(
            local
                .verify_reconciliation(&head, &head, &no_change, &no_change)
                .is_err()
        );

        git(path, &["switch", "--quiet", "--detach", &base]);
        fs::write(path.join("source"), "conflicting target change\n").unwrap();
        git(path, &["commit", "--quiet", "-am", "conflict"]);
        let conflicting = git(path, &["rev-parse", "HEAD"]);
        let resolved = git(
            path,
            &[
                "commit-tree",
                &head_tree,
                "-p",
                &conflicting,
                "-p",
                &head,
                "-m",
                "manual resolution",
            ],
        );
        assert!(
            local
                .verify_reconciliation(&base, &head, &resolved, &resolved)
                .is_err()
        );
    }

    #[test]
    fn verifies_a_two_commit_rebase_with_an_advanced_target() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        git(
            path,
            &[
                "init",
                "--quiet",
                "--initial-branch=main",
                "--object-format=sha1",
            ],
        );
        git(path, &["commit", "--quiet", "--allow-empty", "-m", "base"]);
        let base = git(path, &["rev-parse", "HEAD"]);
        git(path, &["switch", "--quiet", "-c", "reviewed"]);
        for name in ["first", "second"] {
            fs::write(path.join(name), name).unwrap();
            git(path, &["add", name]);
            git(path, &["commit", "--quiet", "-m", name]);
        }
        let reviewed = git(path, &["rev-parse", "HEAD"]);
        git(path, &["switch", "--quiet", "main"]);
        fs::write(path.join("target"), "target content").unwrap();
        git(path, &["add", "target"]);
        git(path, &["commit", "--quiet", "-m", "advance target"]);
        let onto = git(path, &["rev-parse", "HEAD"]);
        git(path, &["switch", "--quiet", "reviewed"]);
        git(path, &["rebase", "--quiet", "--onto", &onto, &base]);
        let result = git(path, &["rev-parse", "HEAD"]);
        let proof = LocalGit::open(path)
            .unwrap()
            .verify_rebase(&base, &reviewed, &result, &result)
            .unwrap();
        assert_eq!(proof.merge.first_parent, onto);
        assert_eq!(proof.reviewed_commits.len(), 2);
        assert_eq!(proof.rewritten_commits.last(), Some(&result));
        assert_eq!(
            proof.merge.merge_tree,
            git(path, &["rev-parse", "HEAD^{tree}"])
        );
    }

    #[test]
    #[ignore = "requires complete historical Git objects for pull requests 34, 35 and 40"]
    fn verifies_historical_shifted_and_stacked_reviewed_merges() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let cases = [
            (
                "345c141bb8945f35504bfd7faffca33a8fbab0dc",
                "d1d71d60999df0b7f265e379b054b26c2bbb3e23",
                "c82e604d497a379e36d9d49d2b2709cb5f161cea",
                "af2adca13c1c1488c0d458a404017c1ae3b6ff2d",
                "ed70c2384c2a683c1a909dcc15112f828d8895cd",
            ),
            (
                "c82e604d497a379e36d9d49d2b2709cb5f161cea",
                "f65fff088930352ced4b3e6a2d2ac43cf5ccdae5",
                "88c3c35f8ebb7683d8de187892e5a3e19726de42",
                "c82e604d497a379e36d9d49d2b2709cb5f161cea",
                "d95053c87c6a208f97800b5230080e00743e2a1b",
            ),
            (
                "7228f69642e09366bb828d96d509abffc9f4c6f3",
                "6326ea19eb38834167efa2dc50aef70dbdd37e30",
                "9fb40f77b8d6fd3547ee559a1c186f4e17fbdeac",
                "d9f44c976e299540f6bda68ce30ceb4de5ef3d5c",
                "0b52c2ff310a8010e5912eac2595d9108b2a6da0",
            ),
        ];
        let tip = cases[1].2;
        for (base, head, merge, first_parent, tree) in cases {
            let local = LocalGit::open(&root).unwrap();
            let proof = local.verify_reconciliation(base, head, merge, tip).unwrap();
            assert_eq!(proof.first_parent, first_parent);
            assert_eq!(proof.second_parent.as_deref(), Some(head));
            assert_eq!(proof.merge_tree, tree);
        }
        let (base, head, merge, first_parent, _) = cases[1];
        assert!(
            LocalGit::open(&root)
                .unwrap()
                .verify_reconciliation(base, head, merge, first_parent)
                .is_err()
        );
        assert!(
            LocalGit::open(&root)
                .unwrap()
                .verify_reconciliation(cases[2].0, head, merge, tip)
                .is_err()
        );
    }
}
