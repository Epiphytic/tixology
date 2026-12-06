use tixology::rdf::{Error, Limits, TurtleV1, raw_sha256};

const LIMITS: Limits = Limits {
    statements: 100,
    bytes: 4_096,
    blank_nodes: 256,
};

fn encode(input: &str, base: Option<&str>) -> String {
    TurtleV1::new(input, base, LIMITS)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn directives_and_blank_nodes_follow_parser_emission_order() {
    let source = r#"
        @prefix ex: <a/> .
        _:foo ex:p _:bar .
        @base <../new/> .
        @prefix ex: <b/> .
        _:bar ex:p ([ ex:p ex:o ] []) .
        _:foo ex:p _:bar .
    "#;
    let expected = concat!(
        "_:b0 <https://example.test/root/a/p> _:b1 .\n",
        "_:b1 <https://example.test/new/b/p> _:b2 .\n",
        "_:b3 <https://example.test/new/b/p> <https://example.test/new/b/o> .\n",
        "_:b2 <http://www.w3.org/1999/02/22-rdf-syntax-ns#first> _:b3 .\n",
        "_:b2 <http://www.w3.org/1999/02/22-rdf-syntax-ns#rest> _:b4 .\n",
        "_:b4 <http://www.w3.org/1999/02/22-rdf-syntax-ns#first> _:b5 .\n",
        "_:b4 <http://www.w3.org/1999/02/22-rdf-syntax-ns#rest> <http://www.w3.org/1999/02/22-rdf-syntax-ns#nil> .\n",
        "_:b0 <https://example.test/new/b/p> _:b1 .\n",
    );
    for _ in 0..3 {
        assert_eq!(encode(source, Some("https://example.test/root/")), expected);
    }
    assert_eq!(encode("_:b1 <urn:p> [] .", None), "_:b0 <urn:p> _:b1 .\n");
}

#[test]
fn ntriples_v1_spelling_is_frozen() {
    let source = r#"
        @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
        <urn:caf\u00E9> <urn:p> "\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000B\f\r\u000E\u000F\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001A\u001B\u001C\u001D\u001E\u001F\u007F\u0080\u0085\u009F\uFFFE\uFFFF\"\\\u00E9\U0001F642"@FR-ca .
        <urn:s> <urn:p> "same", "same"^^xsd:string, +0007, -0.00, 1.0E+02 .
    "#;
    let expected = concat!(
        r#"<urn:café> <urn:p> "\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000B\f\r\u000E\u000F\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001A\u001B\u001C\u001D\u001E\u001F\u007F\u0080\u0085\u009F\uFFFE\uFFFF\"\\é🙂"@fr-ca ."#,
        "\n",
        "<urn:s> <urn:p> \"same\" .\n",
        "<urn:s> <urn:p> \"same\" .\n",
        "<urn:s> <urn:p> \"+0007\"^^<http://www.w3.org/2001/XMLSchema#integer> .\n",
        "<urn:s> <urn:p> \"-0.00\"^^<http://www.w3.org/2001/XMLSchema#decimal> .\n",
        "<urn:s> <urn:p> \"1.0E+02\"^^<http://www.w3.org/2001/XMLSchema#double> .\n",
    );
    assert_eq!(encode(source, None), expected);
    assert_eq!(encode(expected, None), expected);
}

#[test]
fn duplicate_statements_count_against_both_processing_limits() {
    const STATEMENT: &str = "<urn:s> <urn:p> <urn:o> .\n";
    let source = STATEMENT.repeat(2);
    assert_eq!(encode(&source, None), source);
    for limits in [
        Limits {
            statements: 1,
            bytes: source.len(),
            ..LIMITS
        },
        Limits {
            statements: 2,
            bytes: source.len() - 1,
            ..LIMITS
        },
    ] {
        let mut codec = TurtleV1::new(&source, None, limits).unwrap();
        assert_eq!(codec.next().unwrap().unwrap(), STATEMENT);
        let error = codec.next().unwrap().unwrap_err();
        if limits.statements == 1 {
            assert!(matches!(error, Error::StatementLimit { limit: 1 }));
        } else {
            assert!(matches!(error, Error::ByteLimit { statement: 2, .. }));
        }
        assert!(codec.next().is_none());
    }
}

#[test]
fn raw_digest_retains_source_byte_differences() {
    let crlf = "<urn:s> <urn:p> <urn:o> .\r\n";
    let lf = "<urn:s> <urn:p> <urn:o> .\n";
    assert_eq!(encode(crlf, None), encode(lf, None));
    let digest = raw_sha256(crlf.as_bytes()).unwrap();
    assert_eq!(
        hex::encode(digest),
        "e72dab7a64370069127635842defed4a16e766c8934062b0a3f6fc9ee564e718"
    );
    assert_ne!(digest, raw_sha256(lf.as_bytes()).unwrap());
}

#[test]
fn relative_base_and_rdf_12_triple_terms_are_rejected() {
    assert!(matches!(
        TurtleV1::new("", Some("../relative"), LIMITS),
        Err(Error::InvalidBase)
    ));
    for source in [
        "<s> <urn:p> <urn:o> .",
        "<urn:s> <urn:p> <<( <urn:a> <urn:b> <urn:c> )>> .",
        "<urn:s> <urn:p> << <urn:a> <urn:b> <urn:c> >> .",
        r#"<urn:s> <urn:p> "text"@en--ltr ."#,
    ] {
        let mut codec = TurtleV1::new(source, None, LIMITS).unwrap();
        assert!(matches!(codec.next(), Some(Err(Error::Turtle(_)))));
        assert!(codec.next().is_none());
    }
}

#[test]
fn repeated_labels_share_one_slot_in_the_blank_node_budget() {
    let limits = Limits {
        blank_nodes: 1,
        ..LIMITS
    };
    let mut codec = TurtleV1::new(
        "_:a <urn:p> _:a .
_:a <urn:p> [] .
",
        None,
        limits,
    )
    .unwrap();
    assert_eq!(
        codec.next().unwrap().unwrap(),
        "_:b0 <urn:p> _:b0 .
"
    );
    assert!(matches!(
        codec.next(),
        Some(Err(Error::BlankNodeLimit { limit: 1 }))
    ));
    assert!(codec.next().is_none());
}

#[test]
fn syntax_error_stops_the_stream_before_a_later_valid_statement() {
    let mut codec = TurtleV1::new(
        "<urn:s> <urn:p> <urn:o> .
<bad> <urn:p> <urn:o> .
<urn:s> <urn:p> <urn:o> .
",
        None,
        LIMITS,
    )
    .unwrap();
    assert!(codec.next().unwrap().is_ok());
    let Some(Err(Error::Turtle(error))) = codec.next() else {
        panic!("the unresolved relative IRI should be a syntax error");
    };
    assert_eq!(error.location().start.line, 1);
    assert!(codec.next().is_none());
}
