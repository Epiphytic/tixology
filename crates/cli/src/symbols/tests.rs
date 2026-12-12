use super::*;

fn md(builder: &mut Builder, path: &str, source: &str) {
    let file = SourceFile::new(path, Some(source.as_bytes())).unwrap();
    builder
        .add_markdown(&file, &markdown::extract(source).unwrap())
        .unwrap();
}

fn py(builder: &mut Builder, path: &str, source: &str) {
    let file = SourceFile::new(path, Some(source.as_bytes())).unwrap();
    builder
        .add_python(&file, &python::extract(source.as_bytes()))
        .unwrap();
}

fn mapping(id: Id) -> ReviewedMapping {
    ReviewedMapping {
        scheme: SCHEME.into(),
        target: id,
        contract: "reviewed text".into(),
        reviewer_evidence: "PR #247".into(),
    }
}

#[test]
fn line_shifts_keep_ids_and_bytes_are_deterministic() {
    fn build(prefix: &str, reverse: bool) -> Inventory {
        let mut builder = Builder::default();
        let markdown = format!("{prefix}# *Heading*\n\nRésumé.");
        let python = format!("{prefix}def f():\n    'doc'\n");
        if reverse {
            py(&mut builder, "p.py", &python);
        }
        md(&mut builder, "d.md", &markdown);
        if !reverse {
            py(&mut builder, "p.py", &python);
        }
        builder.finish()
    }
    let first = build("", false);
    let shifted = build("\r\n", true);
    let ids = |i: &Inventory| i.symbols.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
    assert_eq!(first.symbols.len(), 2);
    assert_eq!(ids(&first), ids(&shifted));
    assert!(
        first
            .symbols
            .iter()
            .zip(&shifted.symbols)
            .all(|(a, b)| a.range != b.range)
    );
    assert_eq!(
        serde_json::to_vec(&shifted).unwrap(),
        serde_json::to_vec(&build("\r\n", false)).unwrap()
    );
}

#[test]
fn markdown_raw_identity_and_links_remain_literal() {
    let mut builder = Builder::default();
    md(
        &mut builder,
        "docs/guide.md",
        "# *Root*\n\nProse [guide](./next.md#a\\_b).\n\n## Kids\n## Kids\n",
    );
    let inventory = builder.finish();
    let heading = inventory
        .symbols
        .iter()
        .find(|s| s.label == "*Root*")
        .unwrap();
    assert!(
        heading.facets[0].documentation[0]
            .text
            .starts_with("Prose [guide]")
    );
    assert_eq!(inventory.symbols.iter().filter(|s| s.ambiguous).count(), 2);
    assert!(
        inventory
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::MarkdownLink
                && e.endpoint
                    == Endpoint::Unresolved {
                        reason: Unresolved::LiteralLink,
                        value: "./next.md#a\\_b".into()
                    })
    );
}

#[test]
fn review_requires_attention_after_ancestor_rename_move_or_incomplete_inventory() {
    fn build(path: &str, heading: &str) -> Inventory {
        let mut builder = Builder::default();
        md(&mut builder, path, heading);
        builder.finish()
    }
    let original = build("d.md", "# Old\n## Child");
    let child = original
        .symbols
        .iter()
        .find(|s| s.label == "Child")
        .unwrap();
    let mut link = mapping(child.id.clone());
    assert_eq!(original.review(&link), ReviewStatus::Current);
    for newer in [
        build("d.md", "# New\n## Child"),
        build("moved.md", "# Old\n## Child"),
        Inventory::default(),
    ] {
        assert_eq!(newer.review(&link), ReviewStatus::Unindexed);
    }
    let duplicate = build("d.md", "# Old\n## Child\n## Child");
    assert_eq!(duplicate.review(&link), ReviewStatus::Ambiguous);
    link.scheme = "old".into();
    assert_eq!(original.review(&link), ReviewStatus::OutdatedScheme);
}

#[test]
fn python_parents_bindings_and_uncertainty_keep_separate_edges() {
    let mut builder = Builder::default();
    py(
        &mut builder,
        "src/a.py",
        "from .pkg import item as alias\nclass C:\n    def m(self): self.x()\ndef f(): pass\nf(); alias(); unknown()",
    );
    let inventory = builder.finish();
    for kind in [
        EdgeKind::Parent,
        EdgeKind::Reference,
        EdgeKind::ImportBinding,
        EdgeKind::Unresolved,
    ] {
        assert!(
            inventory.edges.iter().any(|e| e.kind == kind),
            "missing {kind:?}"
        );
    }
    for reason in [Unresolved::Ambiguous, Unresolved::Dynamic] {
        assert!(
            inventory.edges.iter().any(
                |e| matches!(e.endpoint, Endpoint::Unresolved { reason: r, .. } if r == reason)
            )
        );
    }
    assert!(
        inventory
            .symbols
            .iter()
            .any(|s| s.kind == Kind::PythonMethod)
    );
}

#[test]
fn invalid_inputs_fail_without_partial_additions() {
    assert!(matches!(
        SourceFile::new("../bad", Some(b"")),
        Err(Error::InvalidPath)
    ));
    assert!(matches!(
        SourceFile::new("p.py", None),
        Err(Error::MissingSource)
    ));
    assert!(matches!(
        SourceFile::new("p.py", Some(b"\xff")),
        Err(Error::InvalidUtf8)
    ));
    let source = "# é\n";
    let input = SourceFile::new("x.md", Some(source.as_bytes())).unwrap();
    let mut parsed = markdown::extract(source).unwrap();
    let mut builder = Builder::default();
    parsed.headings[0].label.bytes.start += 1;
    assert!(matches!(
        builder.add_markdown(&input, &parsed),
        Err(Error::InvalidSpan(_))
    ));
    let mut parsed = markdown::extract(source).unwrap();
    parsed.headings[0].heading.coordinates.start.column += 1;
    assert_eq!(
        builder.add_markdown(&input, &parsed),
        Err(Error::CoordinateMismatch)
    );
    parsed.headings[0].heading.coordinates.start.column -= 1;
    parsed.headings[0].parent = Some(0);
    assert_eq!(
        builder.add_markdown(&input, &parsed),
        Err(Error::InvalidIndex)
    );
    assert!(builder.finish().symbols.is_empty());
}
