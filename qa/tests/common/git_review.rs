pub fn git(repo: &std::path::Path, args: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

pub fn git_review_fixture(repo: &std::path::Path) -> (String, String, String, String) {
    let git = |args: &[&str]| git(repo, args);
    git(&["init", "-q", "--object-format=sha256"]);
    git(&["config", "user.name", "QA"]);
    git(&["config", "user.email", "qa@example.test"]);
    std::fs::write(repo.join("README.md"), "Heading\n\nBefore review.\n").unwrap();
    git(&["add", "README.md"]);
    git(&["commit", "-qm", "base"]);
    let base = git(&["rev-parse", "HEAD"]).trim().to_owned();
    std::fs::write(
        repo.join("README.md"),
        "Heading\n\nReviewed Git object bytes.\n",
    )
    .unwrap();
    git(&["add", "README.md"]);
    git(&["commit", "-qm", "head"]);
    let head = git(&["rev-parse", "HEAD"]).trim().to_owned();
    let diff = |index| {
        git(&[
            "diff",
            "--binary",
            index,
            "--no-ext-diff",
            "--no-textconv",
            &base,
            &head,
            "--",
        ])
    };
    let patch = diff("--full-index");
    git(&["config", "core.abbrev", "12"]);
    let legacy = diff("--no-full-index");
    git(&["config", "diff.suppressBlankEmpty", "true"]);
    (base, head, patch, legacy)
}

pub struct ReviewRepo(pub std::path::PathBuf);

impl ReviewRepo {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!("tix-review-{}", crate::common::nonce()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for ReviewRepo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
