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
    for dir in ["", "rust", "python", "markdown"] {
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
    run(root, mode, Path::new("missing-fixture-analyzer"))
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
fn analyzer_is_required_only_for_tracked_rust() {
    let temp = rust_fixture();
    let root = temp.path();
    for mode in [Mode::Refresh, Mode::Check] {
        assert!(check(root, mode).unwrap_err().contains("rust-analyzer"));
        assert!(!root.join(OUTPUT).exists());
    }
}

#[cfg(unix)]
fn fake_tool(root: &Path, version: &str, scip: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let tool = root.join("fixture-analyzer");
    fs::write(
        &tool,
        format!("#!/bin/sh\nif [ \"$1\" = --version ]; then echo '{version}'; else {scip}; fi\n"),
    )
    .unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    tool
}

#[test]
#[cfg(unix)]
fn wrong_or_failed_analyzer_does_not_publish() {
    let temp = rust_fixture();
    let root = temp.path();
    for (version, error) in [
        ("rust-analyzer 0.0.0", "version mismatch"),
        (ANALYZER, "status: 9"),
    ] {
        let tool = fake_tool(root, version, "exit 9");
        for mode in [Mode::Check, Mode::Refresh] {
            assert!(run(root, mode, &tool).unwrap_err().contains(error));
        }
    }
    assert!(!root.join(OUTPUT).exists());
}

#[test]
#[cfg(unix)]
fn reads_recorded_pinned_scip_without_the_analyzer() {
    // Recorded from 1.96.1. Omit the metadata with the temporary root path.
    let recorded = concat!(
        "12a4032204727573740a0a7372632f6c69622e727312390a04000001001229727573742d616e616c797a657220636172",
        "676f207265636f7264656420302e312e302063726174652f18013a040000010012330a030008091225727573742d616e",
        "616c797a657220636172676f207265636f7264656420302e312e30206d2f18013a0300001e123a0a03001317122c7275",
        "73742d616e616c797a657220636172676f207265636f7264656420302e312e30206d2f6974656d28292e18013a03000c",
        "1c1a4e0a29727573742d616e616c797a657220636172676f207265636f7264656420302e312e302063726174652f281d",
        "3a1f2204727573742a1565787465726e206372617465207265636f7264656430011a410a25727573742d616e616c797a",
        "657220636172676f207265636f7264656420302e312e30206d2f281d32016d3a132204727573742a09707562206d6f64",
        "206d30011a4f0a2c727573742d616e616c797a657220636172676f207265636f7264656420302e312e30206d2f697465",
        "6d28292e281132046974656d3a172204727573742a0d70756220666e206974656d282930013001",
    );
    let temp = fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='recorded'\nversion='0.1.0'\nedition='2024'\n",
        ),
        (
            "Cargo.lock",
            "version = 4\n[[package]]\nname = \"recorded\"\nversion = \"0.1.0\"\n",
        ),
        ("src/lib.rs", "pub mod m { pub fn item() {} }\n"),
    ]);
    let root = temp.path();
    let tool = fake_tool(
        root,
        ANALYZER,
        r#"for dst in "$@"; do :; done; cp "$0.scip" "$dst""#,
    );
    fs::write(tool.with_extension("scip"), hex::decode(recorded).unwrap()).unwrap();
    run(root, Mode::Refresh, &tool).unwrap();
    let output = read_tree(&root.join(OUTPUT));
    assert!(
        output
            .iter()
            .any(|(_, text)| text.contains("code:label \"item\""))
    );
    run(root, Mode::Check, &tool).unwrap();
}

fn rust_fixture() -> tempfile::TempDir {
    fixture(&[
        (
            "Cargo.toml",
            "[package]\nname='fixture'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nmarker={path='marker'}\n",
        ),
        (
            "Cargo.lock",
            "version = 4\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\ndependencies = [\"marker\"]\n[[package]]\nname = \"marker\"\nversion = \"0.1.0\"\n",
        ),
        (
            "src/lib.rs",
            "mod inner { pub fn item() {} }\n#[marker::marker]\npub fn outer() { inner::item(); }\n",
        ),
        (
            "build.rs",
            "fn main() { std::fs::write(\"ran-build\", \"yes\").unwrap(); }",
        ),
        (
            "marker/Cargo.toml",
            "[package]\nname='marker'\nversion='0.1.0'\nedition='2024'\n[lib]\nproc-macro=true\n",
        ),
        (
            "marker/Cargo.lock",
            "version = 4\n[[package]]\nname = \"marker\"\nversion = \"0.1.0\"\n",
        ),
        (
            "marker/src/lib.rs",
            "extern crate proc_macro;\n#[proc_macro_attribute]\npub fn marker(_: proc_macro::TokenStream, item: proc_macro::TokenStream) -> proc_macro::TokenStream { std::fs::write(\"ran-proc\", \"yes\").unwrap(); item }",
        ),
        ("pkg.py", "def f(): pass"),
        ("guide.md", "# Guide"),
    ])
}

#[test]
#[ignore = "requires the verified macOS arm64 rust-analyzer 1.96.1 via SCIP_RUST_ANALYZER"]
fn pinned_analyzer_indexes_fixture_without_running_its_build_code() {
    let temp = rust_fixture();
    let root = temp.path();
    let build = root.join("ran-build");
    let proc = root.join("ran-proc");
    let build_source = format!("fn main() {{ std::fs::write({build:?}, \"yes\").unwrap(); }}");
    fs::write(root.join("build.rs"), build_source).unwrap();
    let proc_source = fs::read_to_string(root.join("marker/src/lib.rs"))
        .unwrap()
        .replace("\"ran-proc\"", &format!("{proc:?}"));
    fs::write(root.join("marker/src/lib.rs"), proc_source).unwrap();
    let tool = std::env::var_os("SCIP_RUST_ANALYZER").unwrap();
    run(root, Mode::Refresh, Path::new(&tool)).unwrap();
    let output = read_tree(&root.join(OUTPUT));
    let data = output
        .iter()
        .map(|(_, text)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for text in [
        "RustCrate",
        "RustModule",
        "x86_64-unknown-linux-gnu",
        "incomplete",
        "inner",
        "PythonModule",
        "MarkdownDocument",
    ] {
        assert!(data.contains(text), "missing {text}");
    }
    for path in [
        "ran-build",
        "ran-proc",
        "marker/ran-proc",
        "target",
        "marker/target",
    ] {
        assert!(!root.join(path).exists(), "unexpected {path}");
    }
    run(root, Mode::Check, Path::new(&tool)).unwrap();
    assert_eq!(read_tree(&root.join(OUTPUT)), output);
}
