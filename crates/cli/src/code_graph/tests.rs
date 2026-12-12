use super::*;
use std::{fs, process::Command};

fn git(root: &Path, args: &[&str]) {
    let result = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn fixture(files: &[(&str, &str)]) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    git(temp.path(), &["init", "-q", "--template="]);
    for (path, content) in files {
        let file = temp.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, content).unwrap();
    }
    git(temp.path(), &["add", "--all"]);
    temp
}

fn read_tree(root: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    for dir in ["", "python", "markdown"] {
        for entry in fs::read_dir(root.join(dir)).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                let path = entry.path();
                let key = path.strip_prefix(root).unwrap().display().to_string();
                files.push((key, fs::read_to_string(path).unwrap()));
            }
        }
    }
    files.sort();
    files
}

fn check(root: &Path, mode: Mode) -> Result<()> {
    run(root, mode).map_err(|error| error.to_string())
}

#[test]
fn tracked_sources_are_linked_and_unchanged_checks_are_read_only() {
    let temp = fixture(&[
        ("pkg/__init__.py", ""),
        ("pkg/mod.py", "class Example:\n    def method(self): pass\n"),
        (
            "guide.md",
            "# Guide\n\n## child\n\nLink [there](./other.md).",
        ),
    ]);
    let root = temp.path();
    fs::write(root.join("untracked.md"), "# Unauthorized").unwrap();
    assert!(check(root, Mode::Check).is_err());
    assert!(!root.join(OUTPUT).exists());
    check(root, Mode::Refresh).unwrap();
    let output = root.join(OUTPUT);
    let first = read_tree(&output);
    let all = first
        .iter()
        .map(|(_, text)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(first.iter().all(|(_, text)| text.starts_with(STAMP)));
    for text in [
        "owl:imports",
        "PythonPackage",
        "PythonModule",
        "MarkdownDocument",
        "Heading",
        "physicalPath",
        "Example",
        "child",
    ] {
        assert!(all.contains(text), "missing {text}");
    }
    assert!(!all.contains("Unauthorized"));
    for (_, text) in &first {
        assert!(
            oxttl::TurtleParser::new()
                .for_slice(text)
                .all(|quad| quad.is_ok())
        );
    }
    check(root, Mode::Check).unwrap();
    assert_eq!(read_tree(&output), first);
    fs::write(
        root.join("guide.md"),
        "\r\n# Guide\n\n## child\n\nLink [there](./other.md).",
    )
    .unwrap();
    assert!(check(root, Mode::Check).is_err());
    assert_eq!(read_tree(&output), first);
    check(root, Mode::Refresh).unwrap();
    let shifted = read_tree(&output);
    let ids = |files: &[(String, String)]| {
        files
            .iter()
            .flat_map(|(_, text)| text.lines())
            .filter(|line| line.contains("a code:Symbol"))
            .map(|line| line.split_whitespace().next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert!(!ids(&first).is_empty());
    assert_eq!(ids(&first), ids(&shifted));
    check(root, Mode::Refresh).unwrap();
    assert_eq!(read_tree(&output), shifted);
    git(root, &["rm", "-f", "--", "guide.md"]);
    assert!(check(root, Mode::Check).is_err());
    check(root, Mode::Refresh).unwrap();
    assert_eq!(read_tree(&output).len() + 1, shifted.len());
}

#[test]
fn mismatched_membership_and_foreign_files_are_not_silently_accepted() {
    let temp = fixture(&[("a.md", "# A")]);
    let root = temp.path();
    check(root, Mode::Refresh).unwrap();
    let output = root.join(OUTPUT);
    let file = output.join("index.ttl");
    fs::remove_file(file).unwrap();
    assert!(check(root, Mode::Check).is_err());
    check(root, Mode::Refresh).unwrap();
    let foreign = output.join("keep.ttl");
    fs::write(&foreign, "user-owned").unwrap();
    assert!(check(root, Mode::Check).is_err());
    assert!(check(root, Mode::Refresh).is_err());
    assert_eq!(fs::read_to_string(foreign).unwrap(), "user-owned");
}

#[test]
fn invalid_paths_and_symlinked_output_fail_before_writes() {
    let temp = fixture(&[("bad:name.md", "# Unsafe")]);
    let root = temp.path();
    assert!(
        check(root, Mode::Refresh)
            .unwrap_err()
            .contains("bad:name.md")
    );
    assert!(!root.join(OUTPUT).exists());
    let temp = fixture(&[("a.py", "def f(): pass")]);
    let root = temp.path();
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("docs")).unwrap();
        assert!(check(root, Mode::Refresh).is_err());
        assert!(fs::read_dir(outside.path()).unwrap().next().is_none());
    }
}

#[test]
fn tracked_rust_rejects_check_and_refresh_before_writes() {
    for mixed in [false, true] {
        let mut files = vec![("src/lib.rs", "pub fn f() {}")];
        if mixed {
            files.extend([("example.py", "def p(): pass"), ("guide.md", "# Guide")]);
        }
        let temp = fixture(&files);
        for mode in [Mode::Check, Mode::Refresh] {
            assert_eq!(run(temp.path(), mode), Err(Error::UnsupportedRust));
            assert!(!temp.path().join(OUTPUT).exists());
        }
    }
}
