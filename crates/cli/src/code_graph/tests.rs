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

use super::bounds::{Limits, partition};
use oxrdf::{Term, Triple};

fn triples(text: &str) -> Vec<Triple> {
    oxttl::TurtleParser::new()
        .for_slice(text.as_bytes())
        .map(std::result::Result::unwrap)
        .collect()
}

fn module_id(path: &str) -> String {
    match path {
        "index.ttl" => format!("{NS}index"),
        _ => format!(
            "{NS}{}",
            path.strip_suffix("/index.ttl")
                .or_else(|| path.strip_suffix(".ttl"))
                .unwrap()
        ),
    }
}

fn closure(output: &Modules) -> (Vec<Triple>, BTreeSet<String>, usize) {
    let by_id: BTreeMap<_, _> = output
        .iter()
        .map(|(path, text)| (module_id(path), text))
        .collect();
    let mut visited = BTreeSet::new();
    let mut pending = vec![(format!("{NS}index"), 0)];
    let mut union = Vec::new();
    let mut depth = 0;
    while let Some((iri, level)) = pending.pop() {
        if !visited.insert(iri.clone()) {
            continue;
        }
        depth = depth.max(level);
        for triple in triples(by_id[&iri]) {
            if triple.predicate.as_str() == "http://www.w3.org/2002/07/owl#imports" {
                assert_eq!(triple.subject.to_string(), format!("<{iri}>"));
                let Term::NamedNode(target) = &triple.object else {
                    panic!("invalid import")
                };
                pending.push((target.as_str().into(), level + 1));
            }
            union.push(triple);
        }
    }
    (union, visited, depth)
}

fn assert_bounded(output: &Modules, limits: Limits) {
    for (path, text) in output {
        assert!(text.len() <= limits.bytes, "{path}: {} bytes", text.len());
        let distinct: std::collections::HashSet<_> = triples(text).into_iter().collect();
        assert!(
            distinct.len() <= limits.triples,
            "{path}: {} triples",
            distinct.len()
        );
        assert!(text.starts_with(STAMP));
    }
}

#[test]
fn inclusive_distinct_triple_limit_preserves_duplicate_lines() {
    let iri = module_id("index.ttl");
    let mut graph = ontology(&iri);
    for i in 0..2047 {
        writeln!(graph, "<urn:s> <urn:p> {i} .").unwrap();
    }
    graph.push_str("<urn:s> <urn:p> 1 .\n");
    let original = Modules::from([("index.ttl".into(), graph.clone())]);
    assert_eq!(partition(original.clone(), Limits::CODE).unwrap(), original);
    graph.push_str("<urn:s> <urn:p> 4096 .\n");
    let shards = partition(Modules::from([("index.ttl".into(), graph)]), Limits::CODE).unwrap();
    assert_bounded(&shards, Limits::CODE);
    assert!(shards.len() > 1);
}

#[test]
fn inclusive_serialized_bytes_are_preserved() {
    let mut graph = ontology(&module_id("index.ttl"));
    let syntax = "<urn:s> code:documentation \"\" .\n";
    let count = Limits::CODE.bytes - graph.len() - syntax.len();
    writeln!(
        graph,
        "<urn:s> code:documentation \"{}\" .",
        "x".repeat(count)
    )
    .unwrap();
    let original = Modules::from([("index.ttl".into(), graph.clone())]);
    assert_eq!(graph.len(), Limits::CODE.bytes);
    assert_eq!(partition(original.clone(), Limits::CODE).unwrap(), original);
    graph.push('\n');
    let shards = partition(Modules::from([("index.ttl".into(), graph)]), Limits::CODE).unwrap();
    assert_bounded(&shards, Limits::CODE);
}

#[test]
fn import_manifests_shrink_across_multiple_levels_and_reject_collisions() {
    let iri = module_id("index.ttl");
    let mut graph = ontology(&iri);
    let mut original = Modules::new();
    let mut targets = BTreeSet::from([iri.clone()]);
    for i in 0..24 {
        let path = format!("markdown/{}.ttl", hash(&i.to_string()));
        let target = module_id(&path);
        writeln!(graph, "<{iri}> owl:imports <{target}> .").unwrap();
        original.insert(path, ontology(&target));
        targets.insert(target);
    }
    original.insert("index.ttl".into(), graph);
    let limits = Limits {
        bytes: 1024,
        triples: 3,
    };
    let first = partition(original.clone(), limits).unwrap();
    assert_bounded(&first, limits);
    let (_, visited, depth) = closure(&first);
    assert!(depth >= 4);
    assert_eq!(visited.len(), first.len());
    assert!(targets.is_subset(&visited));
    assert_eq!(first, partition(original.clone(), limits).unwrap());
    let extra = first
        .keys()
        .find(|key| !original.contains_key(*key))
        .unwrap();
    original.insert(extra.clone(), first[extra].clone());
    assert!(
        partition(original.clone(), limits)
            .unwrap_err()
            .contains("collision")
    );
    assert!(
        partition(
            original,
            Limits {
                bytes: 1024,
                triples: 2
            }
        )
        .is_err()
    );
}

#[test]
fn oversized_escaped_documentation_reconstructs_ordered_distinct_literals() {
    let mut graph = ontology(&module_id("index.ttl"));
    let values = [
        "quote \" slash \\ 😀\n\t".repeat(144),
        "second é summary".repeat(127),
    ];
    for value in &values {
        writeln!(graph, "<urn:s> code:documentation {} .", literal(value)).unwrap();
    }
    graph.push_str("<urn:s> code:label \"keep\" .\n");
    writeln!(graph, "<{NS}index> code:physicalPath \"guide.md\" .").unwrap();
    let expected: BTreeSet<_> = triples(&graph).iter().map(ToString::to_string).collect();
    let limits = Limits {
        bytes: 800,
        triples: 5,
    };
    let shards = partition(Modules::from([("index.ttl".into(), graph)]), limits).unwrap();
    assert_bounded(&shards, limits);
    let (all, visited, _) = closure(&shards);
    assert_eq!(visited.len(), shards.len());

    let rows = |subject: &str, predicate: &str| {
        let subject = subject.to_owned();
        let predicate = format!("{NS}{predicate}");
        all.iter()
            .filter(move |t| t.subject.to_string() == subject && t.predicate.as_str() == predicate)
    };
    assert_eq!(rows("<urn:s>", "label").count(), 1);
    assert_eq!(rows("<urn:s>", "documentation").count(), 0);
    let mut reconstructed = BTreeSet::new();
    for series in rows("<urn:s>", "documentationChunks") {
        let mut ordered = BTreeMap::new();
        for chunk in rows(&series.object.to_string(), "chunk") {
            let id = chunk.object.to_string();
            let Term::Literal(index) = &rows(&id, "chunkIndex").next().unwrap().object else {
                panic!("non-literal index");
            };
            let Term::Literal(text) = &rows(&id, "chunkText").next().unwrap().object else {
                panic!("non-literal chunk");
            };
            assert!(
                ordered
                    .insert(index.value().parse::<usize>().unwrap(), text.value())
                    .is_none()
            );
        }
        assert!(ordered.keys().copied().eq(0..ordered.len()));
        reconstructed.insert(ordered.into_values().collect::<String>());
    }
    let mut restored: BTreeSet<_> = all
        .iter()
        .filter(|triple| {
            let p = triple.predicate.as_str();
            !matches!(
                p.strip_prefix(NS),
                Some("documentationChunks" | "chunk" | "chunkIndex" | "chunkText")
            ) && p != "http://www.w3.org/2002/07/owl#imports"
                && (p != "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
                    || triple.subject.to_string() == format!("<{NS}index>"))
        })
        .map(ToString::to_string)
        .collect();
    restored.extend(
        reconstructed
            .iter()
            .map(|value| format!("<urn:s> <{NS}documentation> {}", literal(value))),
    );
    assert_eq!(restored, expected);
    assert_eq!(reconstructed, BTreeSet::from(values));
}

#[test]
fn indivisible_records_leave_preexisting_output_unchanged() {
    let temp = fixture(&[("guide.md", "# Small")]);
    let root = temp.path();
    check(root, Mode::Refresh).unwrap();
    let before = read_tree(&root.join(OUTPUT));
    fs::write(root.join("guide.md"), format!("# {}", "é".repeat(900))).unwrap();
    let err = run_with_limits(
        root,
        Mode::Refresh,
        Path::new("missing-fixture-analyzer"),
        Limits {
            bytes: 900,
            triples: 10,
        },
    )
    .unwrap_err();
    assert!(err.contains("indivisible"), "{err}");
    for detail in ["guide.md", "ontology/code/symbol/", "ontology/code/label"] {
        assert!(err.contains(detail), "missing {detail}: {err}");
    }
    assert_eq!(read_tree(&root.join(OUTPUT)), before);
}

#[test]
fn refresh_and_check_remove_stale_owned_partitions() {
    let names: Vec<_> = (0..25).map(|i| format!("guide-{i}.md")).collect();
    let files: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), "# Guide"))
        .collect();
    let temp = fixture(&files);
    let root = temp.path();
    let limits = Limits {
        bytes: 1500,
        triples: 10,
    };
    let run = |mode| run_with_limits(root, mode, Path::new("missing-fixture-analyzer"), limits);
    run(Mode::Refresh).unwrap();
    run(Mode::Check).unwrap();
    let read = || {
        read_tree(&root.join(OUTPUT))
            .into_iter()
            .collect::<Modules>()
    };
    let first = read();
    assert_bounded(&first, limits);
    let (_, visited, _) = closure(&first);
    assert_eq!(visited.len(), first.len());
    let mut args = vec!["rm", "--cached", "-f", "--"];
    args.extend(names[1..].iter().map(String::as_str));
    git(root, &args);
    run(Mode::Refresh).unwrap();
    run(Mode::Check).unwrap();
    let second = read();
    assert!(first.len() > names.len() + second.len());
    assert_bounded(&second, limits);
    assert_eq!(closure(&second).1.len(), second.len());
}

#[path = "source_io_tests.rs"]
mod source_io;

fn manifest_settings() -> manifest::Settings {
    manifest::Settings {
        generator: "code-1".into(),
        extractors: vec!["python-1".into()],
        analyzer: "analyzer-1".into(),
        profiles: vec!["profile-1".into()],
    }
}

fn manifest_json(output: &Modules, path: &str) -> serde_json::Value {
    serde_json::from_str(&output[path]).unwrap()
}

#[test]
fn input_settings_change_the_root_without_changing_turtle_or_generated_digest() {
    let graph = ontology(&format!("{NS}index"));
    let turtle = Modules::from([("index.ttl".into(), graph.clone())]);
    let files = Files::from([("a.md".into(), b"# original".to_vec())]);
    let settings = manifest_settings();
    let mut first = turtle.clone();
    let head = manifest::build(&mut first, &files, &settings).unwrap();
    let root = manifest_json(&first, manifest::ROOT);
    for update in 0..5 {
        let mut output = turtle.clone();
        let mut files = files.clone();
        let mut settings = settings.clone();
        match update {
            0 => settings.generator.push('2'),
            1 => settings.extractors.push("other-1".into()),
            2 => settings.analyzer.push('2'),
            3 => settings.profiles.push("preview".into()),
            _ => files.get_mut("a.md").unwrap().extend(b"\r\n"),
        }
        assert_ne!(
            head,
            manifest::build(&mut output, &files, &settings).unwrap()
        );
        assert_eq!(output["index.ttl"], graph);
        let result = manifest_json(&output, manifest::ROOT);
        assert_ne!(root["input_digest"], result["input_digest"]);
        assert_eq!(root["generated"], result["generated"]);
    }
    let mut repeat = turtle;
    assert_eq!(
        head,
        manifest::build(&mut repeat, &files, &settings).unwrap()
    );
    assert_eq!(repeat, first);
}

struct ProofFixture {
    dir: tempfile::TempDir,
    trusted: String,
    target: String,
    parent: String,
    leaf: String,
    sibling: String,
}

fn proof_path(i: usize) -> String {
    format!("markdown/{i:064x}.ttl")
}

fn selective_fixture() -> ProofFixture {
    let dir = tempfile::tempdir().unwrap();
    let mut output = (0..72)
        .map(proof_path)
        .map(|path| {
            let text = ontology(&module_id(&path));
            (path, text)
        })
        .collect();
    let trusted = manifest::build(&mut output, &Files::new(), &manifest_settings()).unwrap();
    let node_path =
        |digest: &serde_json::Value| format!("manifest/{}.json", digest.as_str().unwrap());
    let parent = node_path(&manifest_json(&output, manifest::ROOT)["generated"]["digest"]);
    let branch = manifest_json(&output, &parent);
    let child = |i: usize| node_path(&branch["node"]["children"][i]["digest"]);
    for (path, text) in output {
        let file = dir.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }
    ProofFixture {
        dir,
        trusted,
        parent,
        target: proof_path(0),
        leaf: child(0),
        sibling: child(1),
    }
}

#[test]
fn selective_proof_does_not_read_sibling_nodes_or_outputs() {
    let f = selective_fixture();
    let root = f.dir.path();
    fs::remove_file(root.join(proof_path(71))).unwrap();
    let sibling = root.join(f.sibling);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sibling, fs::Permissions::from_mode(0o000)).unwrap();
        manifest::verify(root, &f.trusted, &f.target).unwrap();
    }
    fs::remove_file(sibling).unwrap();
    manifest::verify(root, &f.trusted, &f.target).unwrap();
    for (path, expected) in [
        ("../outside.ttl", "invalid"),
        (&proof_path(99), "membership"),
    ] {
        let error = manifest::verify(root, &f.trusted, path).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn selective_proof_detects_independent_root_parent_and_file_tampering() {
    let f = selective_fixture();
    let root = f.dir.path();
    let expect_error = |trusted: &str, expected: &str| {
        let error = manifest::verify(root, trusted, &f.target).unwrap_err();
        assert!(error.contains(expected), "{error}");
    };
    for (rel, expected) in [
        (f.target.as_str(), "file digest"),
        (&f.parent, "node digest"),
        (manifest::ROOT, "root digest"),
    ] {
        let path = root.join(rel);
        let original = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("{original}\n")).unwrap();
        expect_error(&f.trusted, expected);
        fs::write(&path, original).unwrap();
    }
    let leaf = root.join(&f.leaf);
    let mut node: serde_json::Value = serde_json::from_slice(&fs::read(&leaf).unwrap()).unwrap();
    node["node"]["entries"].as_array_mut().unwrap().remove(0);
    fs::write(leaf, serde_json::to_string(&node).unwrap() + "\n").unwrap();
    expect_error(&f.trusted, &format!("{}: manifest node digest", f.leaf));
    let root_file = root.join(manifest::ROOT);
    let raw = fs::read_to_string(&root_file).unwrap() + "\n";
    fs::write(&root_file, &raw).unwrap();
    expect_error(&manifest::root_digest(raw.as_bytes()), "canonical");
    fs::write(root_file, "x".repeat(manifest::NODE_BYTES + 1)).unwrap();
    expect_error(&f.trusted, "limit");
}

#[test]
#[cfg(unix)]
fn selective_proof_rejects_symlinked_output_root() {
    let checkout = fixture(&[("page.md", "# Page")]);
    let f = selective_fixture();
    let output = checkout.path().join(OUTPUT);
    fs::create_dir_all(output.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(f.dir.path(), output).unwrap();
    let error = verify_checkout(checkout.path(), &f.trusted, &f.target).unwrap_err();
    assert!(error.contains("unsafe path"), "{error}");
}

#[path = "links_tests.rs"]
mod links;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "atomic_tests.rs"]
mod atomic_refresh;

#[path = "search/tests.rs"]
mod search_query;
