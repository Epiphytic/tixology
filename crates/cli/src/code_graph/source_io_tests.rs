use super::super::*;
use super::{check, fixture};

#[test]
fn exact_cargo_names_dirty_bytes_and_output_exclusion() {
    let temp = fixture(&[
        ("src/a.py", "def f(): pass\n"),
        ("Cargo.toml", "[package]\n"),
        ("crate/Cargo.lock", "version = 4\n"),
        ("foo-Cargo.toml", "ignored"),
        ("fake-Cargo.lock", "ignored"),
        ("crate/Cargo.LOCK", "ignored"),
        ("docs/ontology/code/old.py", "generated"),
        ("docs/ontology/code-links.json", "[]\n"),
    ]);
    fs::write(temp.path().join("src/a.py"), b"def f(): pass\r\n").unwrap();
    let files = tracked(temp.path()).unwrap();
    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "Cargo.toml",
            "crate/Cargo.lock",
            "docs/ontology/code-links.json",
            "src/a.py"
        ]
    );
    assert_eq!(files["src/a.py"], b"def f(): pass\r\n");

    git(
        temp.path(),
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,0123456789012345678901234567890123456789,vendor.rs",
        ],
    )
    .unwrap();
    assert!(!tracked(temp.path()).unwrap().contains_key("vendor.rs"));
}

#[test]
fn bounded_read_keeps_exact_bytes_and_no_more_than_one_excess_byte() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for (value, expected) in [
        (b"1234".as_slice(), b"1234".as_slice()),
        (b"12345", b"12345"),
        (b"12345678", b"12345"),
    ] {
        fs::write(root.join("sample"), value).unwrap();
        assert_eq!(read_capped(root, "sample", 4).unwrap(), expected);
    }
    fs::create_dir(root.join("directory")).unwrap();
    assert!(read_capped(root, "directory", 4).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("sample"), root.join("link")).unwrap();
        assert!(read_capped(root, "link", 4).is_err());
    }
}

#[test]
fn bounded_reader_rejects_file_modified_during_read() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sample");
    fs::write(&path, b"old").unwrap();
    let read = read_stable(temp.path(), "sample", |file| {
        let mut bytes = Vec::new();
        io::Read::read_to_end(&mut io::Read::take(file, 4), &mut bytes)?;
        fs::write(&path, b"replacement")?;
        Ok(bytes)
    });
    assert!(read.unwrap_err().contains("changed during read"));
}

#[test]
fn renderer_repairs_large_stamped_output_and_preserves_foreign_output() {
    let temp = fixture(&[("guide.md", "# Guide")]);
    let root = temp.path();
    check(root, Mode::Refresh).unwrap();
    let output = root.join(OUTPUT).join("index.ttl");
    let expected = fs::read_to_string(&output).unwrap();
    let huge = "é".repeat(bounds::Limits::CODE.bytes);
    fs::write(&output, format!("{expected}{huge}")).unwrap();
    assert!(check(root, Mode::Check).is_err());
    check(root, Mode::Refresh).unwrap();
    assert_eq!(fs::read_to_string(&output).unwrap(), expected);
    fs::write(&output, &huge).unwrap();
    assert!(
        check(root, Mode::Refresh)
            .unwrap_err()
            .contains("foreign code output")
    );
    assert_eq!(fs::read_to_string(output).unwrap(), huge);
}

#[test]
fn subdirectory_resolves_root_without_a_remote() {
    let temp = fixture(&[("docs/chapter/guide.md", "# Guide")]);
    let subdir = temp.path().join("docs/chapter");
    assert_eq!(
        checkout_root(&subdir).unwrap(),
        temp.path().canonicalize().unwrap()
    );
    check(&subdir, Mode::Refresh).unwrap();
    check(&subdir, Mode::Check).unwrap();
    assert!(temp.path().join(OUTPUT).join("index.ttl").is_file());
    assert!(!subdir.join(OUTPUT).exists());
}
