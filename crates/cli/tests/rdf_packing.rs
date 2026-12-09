use tixology::rdf::packing::{
    MAX_BASE_BYTES, MAX_MANIFEST_BYTES, MAX_PART_BYTES, MAX_PART_STATEMENTS, MAX_PARTS,
    ManifestError, ManifestV1, PackError, pack_v1,
};

#[path = "../../../qa/support/repository_ontology.rs"]
mod repository_ontology;

#[test]
fn manifest_golden_bytes() {
    let manifest = pack_v1(r#"<urn:s> <urn:p> "café" ."#, Some("urn:base:"), |part| {
        assert_eq!(part, b"<urn:s> <urn:p> \"caf\xc3\xa9\" .\n");
        Ok(())
    })
    .unwrap();
    let bytes = manifest.encode();
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        hex,
        concat!(
            "54495852444631310000000975726e3a626173653a000000010000001a00000001",
            "81065a118093001e247d559b1bb09cf59fcf501b2711874abaf28825008a1727"
        )
    );
    assert_eq!(ManifestV1::decode(&bytes).unwrap(), manifest);
    let mut malformed = bytes.clone();
    malformed[7] += 1;
    assert_eq!(
        ManifestV1::decode(&malformed),
        Err(ManifestError::UnsupportedProfile)
    );
    malformed[7] -= 1;
    malformed.push(0);
    assert!(ManifestV1::decode(&malformed).is_err());
    assert!(ManifestV1::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn greedy_count_boundary_preserves_duplicates_and_blank_labels() {
    let line = "_:input <urn:p> _:other .\n";
    let input = line.repeat(MAX_PART_STATEMENTS + 1);
    let mut parts = Vec::new();
    let manifest = pack_v1(&input, None, |part| {
        parts.push(part.to_vec());
        Ok(())
    })
    .unwrap();
    let line = b"_:b0 <urn:p> _:b1 .\n";
    assert_eq!(parts, [line.repeat(MAX_PART_STATEMENTS), line.to_vec()]);
    assert_eq!(manifest.parts()[0].statements, MAX_PART_STATEMENTS as u32);
    assert_eq!(manifest.parts()[1].statements, 1);
    assert_eq!(manifest.parts()[1].byte_length, line.len() as u32);
    assert_eq!(
        manifest.parts()[0].digest,
        [
            0x9a, 0x40, 0xdf, 0x9c, 0x74, 0x25, 0xa2, 0x9f, 0x5e, 0x84, 0xb8, 0x4d, 0xf4, 0x14,
            0x7c, 0xe8, 0x3b, 0x11, 0xae, 0x65, 0x78, 0xfc, 0xa2, 0x33, 0x6a, 0x42, 0x06, 0x30,
            0x6f, 0x4e, 0xb8, 0x6b
        ]
    );
    assert_eq!(
        manifest.parts()[1].digest,
        [
            0xd1, 0x9c, 0xb2, 0xe5, 0x27, 0x24, 0x51, 0x65, 0xc8, 0xd5, 0xf2, 0x60, 0xee, 0x67,
            0xf8, 0x3b, 0x53, 0x6f, 0x08, 0x2c, 0x4e, 0x24, 0x52, 0xbf, 0x58, 0x50, 0x20, 0x1c,
            0xd4, 0xf8, 0xaf, 0x7d
        ]
    );
}

#[test]
fn exact_byte_boundary_never_splits_a_statement() {
    let statement = |size| format!("<urn:s> <urn:p> \"{}\" .\n", "x".repeat(size - 21));
    let mut sizes = Vec::new();
    let input = statement(MAX_PART_BYTES / 2).repeat(2) + &statement(MAX_PART_BYTES);
    pack_v1(&input, None, |part| {
        sizes.push(part.len());
        Ok(())
    })
    .unwrap();
    assert_eq!(sizes, [MAX_PART_BYTES; 2]);

    let error = pack_v1(&statement(MAX_PART_BYTES + 1), None, |_| {
        panic!("oversized statement must not reach sink");
    })
    .unwrap_err();
    assert!(matches!(
        error,
        PackError::OversizedStatement { statement: 1 }
    ));
}

#[test]
fn bounds_manifest_and_checks_external_base() {
    let base = format!("urn:{}", "x".repeat(MAX_BASE_BYTES - 4));
    let mut bytes = pack_v1("", Some(&base), |_| panic!("empty document has no parts"))
        .unwrap()
        .encode();
    assert_eq!(
        ManifestV1::decode(&bytes).unwrap().base(),
        Some(base.as_str())
    );
    bytes[12 + MAX_BASE_BYTES..].copy_from_slice(&(MAX_PARTS as u32).to_be_bytes());
    for _ in 0..MAX_PARTS {
        bytes.extend_from_slice(&(MAX_PART_BYTES as u32).to_be_bytes());
        bytes.extend_from_slice(&(MAX_PART_STATEMENTS as u32).to_be_bytes());
        bytes.extend_from_slice(&[0xff; 32]);
    }
    let manifest = ManifestV1::decode(&bytes).unwrap();
    assert_eq!(manifest.encode(), bytes);
    assert_eq!(bytes.len(), MAX_MANIFEST_BYTES);
    assert_eq!(manifest.parts().len(), MAX_PARTS);
    assert!(ManifestV1::decode(&[bytes, vec![0]].concat()).is_err());
    assert!(pack_v1("", Some(&(base + "x")), |_| Ok(())).is_err());
    assert!(pack_v1("", Some("relative"), |_| Ok(())).is_err());
    assert!(pack_v1("", Some(""), |_| Ok(())).is_err());
}

#[test]
#[ignore = "release-mode profile for representative workloads and wire limits"]
fn packing_profile() {
    use std::time::Instant;
    use tixology::rdf::packing::{MAX_UPLOAD_BYTES, MAX_UPLOAD_STATEMENTS};

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for name in ["specification", "history"] {
        let documents = repository_ontology::documents(&root, name, |raw| {
            oxttl::TurtleParser::new()
                .for_slice(raw)
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap();
        let input = if documents.len() == 1 {
            String::from_utf8(documents.into_iter().next().unwrap().0).unwrap()
        } else {
            documents
                .into_iter()
                .flat_map(|(_, triples)| triples)
                .map(|triple| format!("{triple} .\n"))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<String>()
        };
        let start = Instant::now();
        let manifest = pack_v1(&input, None, |_| Ok(())).unwrap();
        let bytes: u32 = manifest.parts().iter().map(|part| part.byte_length).sum();
        let statements: u32 = manifest.parts().iter().map(|part| part.statements).sum();
        println!(
            "{name}: {statements} statements, {bytes} bytes, {} parts, {:?}",
            manifest.parts().len(),
            start.elapsed()
        );
    }
    for count in [1_000, 10_000, 100_000, MAX_UPLOAD_STATEMENTS] {
        let input = "<urn:s> <urn:p> <urn:o> .\n".repeat(count);
        let start = Instant::now();
        let manifest = pack_v1(&input, None, |_| Ok(())).unwrap();
        assert_eq!(manifest.parts().len(), count.div_ceil(MAX_PART_STATEMENTS));
        println!(
            "{count} statements, {} bytes, {} parts, {:?}",
            input.len(),
            manifest.parts().len(),
            start.elapsed()
        );
    }
    let extra = "<urn:s> <urn:p> <urn:o> .\n".repeat(MAX_UPLOAD_STATEMENTS + 1);
    assert!(matches!(
        pack_v1(&extra, None, |_| Ok(())),
        Err(PackError::TooManyParts)
    ));
    drop(extra);

    let statement = format!(
        "<urn:s> <urn:p> \"{}\" .\n",
        "x".repeat(MAX_PART_BYTES - 21)
    );
    let input = statement.repeat(MAX_PARTS + 1);
    let start = Instant::now();
    let manifest = pack_v1(&input[..MAX_UPLOAD_BYTES], None, |_| Ok(())).unwrap();
    assert_eq!(manifest.parts().len(), MAX_PARTS);
    println!(
        "{MAX_PARTS} exact-size statements, {MAX_UPLOAD_BYTES} bytes, {:?}",
        start.elapsed()
    );
    assert!(matches!(
        pack_v1(&input, None, |_| Ok(())),
        Err(PackError::TooManyParts)
    ));
}
