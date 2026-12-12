use super::{NS as TX, TYPE, parse};
use oxrdf::{Literal, NamedNode, NamedOrBlankNode, Term, Triple};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    fs,
    io::Read,
    path::Path,
    process::Command,
};

const CODE: &str = "https://tixology.dev/ontology/code/";
const IMPORTS: &str = "http://www.w3.org/2002/07/owl#imports";
const ONTOLOGY: &str = "http://www.w3.org/2002/07/owl#Ontology";
const BYTES: usize = 262_144;
const TRIPLES: usize = 2_048;
type Result<T> = std::result::Result<T, String>;

const LANGUAGES: [&str; 4] = ["markdown", "python", "rust", "links"];

fn hex(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn file_for(iri: &str) -> Option<String> {
    let name = iri.strip_prefix(CODE)?;
    if LANGUAGES.contains(&name) {
        return Some(format!("{name}/index.ttl"));
    }
    (name == "index"
        || name
            .split_once('/')
            .is_some_and(|(dir, id)| LANGUAGES.contains(&dir) && hex(id)))
    .then(|| format!("{name}.ttl"))
}

fn iri_for(path: &str) -> String {
    format!(
        "{CODE}{}",
        path.strip_suffix("/index.ttl")
            .or_else(|| path.strip_suffix(".ttl"))
            .unwrap()
    )
}

fn directory(path: &Path) -> Result<()> {
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        return Err(format!("unsafe directory {}", path.display()));
    }
    Ok(())
}

fn regular_entries(dir: &Path) -> Result<Vec<(String, bool)>> {
    directory(dir)?;
    let mut entries = Vec::new();
    for item in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let item = item.map_err(|e| e.to_string())?;
        let kind = item.file_type().map_err(|e| e.to_string())?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF-8 output path")?;
        if !kind.is_dir() && !kind.is_file() {
            return Err(format!("unsafe output entry {name}"));
        }
        entries.push((name, kind.is_dir()));
    }
    Ok(entries)
}

fn file_set(output: &Path) -> Result<BTreeSet<String>> {
    let mut files = BTreeSet::new();
    for (name, dir) in regular_entries(output)? {
        if !dir && name == "index.ttl" {
            files.insert(name);
        } else if dir && LANGUAGES.contains(&name.as_str()) {
            for (file, nested) in regular_entries(&output.join(&name))? {
                let path = format!("{name}/{file}");
                if nested
                    || !file.ends_with(".ttl")
                    || file_for(&iri_for(&path)).as_ref() != Some(&path)
                {
                    return Err(format!("foreign output {path}"));
                }
                files.insert(path);
            }
        } else if !dir || name != "manifest" {
            return Err(format!("foreign output {name}"));
        }
    }
    Ok(files)
}

fn read_capped(root: &Path, path: &str, cap: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(root.join(path))
        .and_then(|file| file.take((cap + 1) as u64).read_to_end(&mut bytes))
        .map_err(|e| format!("{path}: {e}"))?;
    if bytes.len() > cap {
        return Err(format!("{path}: byte limit"));
    }
    Ok(bytes)
}

fn object(row: &Triple) -> Option<&str> {
    term_iri(&row.object)
}

fn subject(row: &Triple) -> Option<&str> {
    match &row.subject {
        NamedOrBlankNode::NamedNode(node) => Some(node.as_str()),
        _ => None,
    }
}

fn read_graph(output: &Path) -> Result<Vec<Triple>> {
    let files = file_set(output)?;
    if !files.contains("index.ttl") {
        return Err("missing index entry point".into());
    }
    let mut pending = BTreeSet::from(["index.ttl".to_owned()]);
    let mut seen = BTreeSet::new();
    let mut definitions = BTreeSet::new();
    let mut result = Vec::new();
    while let Some(path) = pending.pop_first() {
        seen.insert(path.clone());
        let iri = iri_for(&path);
        let raw = read_capped(output, &path, BYTES)?;
        let rows: HashSet<_> = parse(&raw)
            .map_err(|e| format!("{path}: {e}"))?
            .into_iter()
            .collect();
        if rows.len() > TRIPLES {
            return Err(format!("{path}: distinct triple limit"));
        }
        let mut header = false;
        for row in rows {
            let owner = subject(&row).ok_or_else(|| format!("{path}: blank node"))?;
            if matches!(row.object, Term::BlankNode(_)) {
                return Err(format!("{path}: blank node"));
            }
            match (row.predicate.as_str(), object(&row)) {
                (TYPE, Some(ONTOLOGY)) => {
                    if owner != iri {
                        return Err(format!("{path}: invalid module header"));
                    }
                    header = true;
                }
                (TYPE, Some("https://tixology.dev/ontology/code/Symbol")) => {
                    if !definitions.insert(owner.to_owned()) {
                        return Err(format!("duplicate symbol definition {owner}"));
                    }
                }
                (IMPORTS, target) => {
                    if owner != iri {
                        return Err(format!("{path}: invalid import owner"));
                    }
                    let child = target
                        .and_then(file_for)
                        .ok_or_else(|| format!("{path}: invalid import {row}"))?;
                    if !files.contains(&child) {
                        return Err(format!("missing imported module {child}"));
                    }
                    if !seen.contains(&child) {
                        pending.insert(child);
                    }
                }
                _ => {}
            }
            result.push(row);
        }
        if !header {
            return Err(format!("{path}: missing module header"));
        }
    }
    if let Some(path) = files.difference(&seen).next() {
        return Err(format!("orphan module {path}"));
    }
    for language in &LANGUAGES[..3] {
        if !seen.contains(&format!("{language}/index.ttl")) {
            return Err(format!("missing {language} entry point"));
        }
    }
    Ok(result)
}

type Fields<'a> = BTreeMap<&'a str, Vec<&'a Term>>;

fn fields(rows: &[Triple]) -> Result<BTreeMap<&str, Fields<'_>>> {
    let mut index = BTreeMap::<_, Fields<'_>>::new();
    for row in rows {
        if matches!(row.object, Term::BlankNode(_)) {
            return Err("blank node".into());
        }
        index
            .entry(subject(row).ok_or("blank node")?)
            .or_default()
            .entry(
                row.predicate
                    .as_str()
                    .strip_prefix(CODE)
                    .unwrap_or(row.predicate.as_str()),
            )
            .or_default()
            .push(&row.object);
    }
    Ok(index)
}

fn values<'a, 'r>(record: &'r Fields<'a>, name: &str) -> &'r [&'a Term] {
    record.get(name).map_or(&[], Vec::as_slice)
}

fn term_iri(term: &Term) -> Option<&str> {
    match term {
        Term::NamedNode(node) => Some(node.as_str()),
        _ => None,
    }
}

fn literal<'a>(term: &'a Term, datatype: &str) -> Option<&'a str> {
    match term {
        Term::Literal(value) if value.datatype().as_str() == datatype => Some(value.value()),
        _ => None,
    }
}

fn text(term: &Term) -> Option<&str> {
    literal(term, "http://www.w3.org/2001/XMLSchema#string")
}

fn number(term: &Term) -> Option<usize> {
    literal(term, "http://www.w3.org/2001/XMLSchema#integer")?
        .parse()
        .ok()
}

fn normalize(rows: Vec<Triple>) -> Result<Vec<Triple>> {
    let rows: Vec<_> = rows
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let index = fields(&rows)?;
    let mut logical = BTreeMap::new();
    let mut used_series = BTreeSet::new();
    let mut used_chunks = BTreeSet::new();

    let [series, chunk, ordinal, content] =
        ["documentationChunks", "chunk", "chunkIndex", "chunkText"];
    for row in &rows {
        let owner = subject(row).unwrap();
        let predicate = row
            .predicate
            .as_str()
            .strip_prefix(CODE)
            .unwrap_or(row.predicate.as_str());
        if predicate == series {
            let id = object(row).ok_or("invalid documentation series")?;
            if !used_series.insert(id) {
                return Err("duplicate documentation series owner".into());
            }
            let chunks = index.get(id).map_or(&[][..], |r| values(r, chunk));
            if chunks.is_empty() {
                return Err("empty documentation series".into());
            }
            let mut parts = BTreeMap::new();
            for term in chunks {
                let id = term_iri(term).ok_or("invalid documentation chunk")?;
                if !used_chunks.insert(id) {
                    return Err("duplicate documentation chunk owner".into());
                }
                let record = index.get(id).ok_or("missing documentation chunk")?;
                let ([n], [s]) = (values(record, ordinal), values(record, content)) else {
                    return Err("invalid documentation chunk fields".into());
                };
                let n = number(n).ok_or("invalid documentation index")?;
                if parts
                    .insert(n, text(s).ok_or("invalid documentation text")?)
                    .is_some()
                {
                    return Err("duplicate documentation index".into());
                }
            }
            if parts.keys().copied().ne(0..parts.len()) {
                return Err("noncontiguous documentation indexes".into());
            }
            let literal = Literal::new_simple_literal(parts.into_values().collect::<String>());
            let restored = Triple::new(
                NamedNode::new_unchecked(owner),
                NamedNode::new_unchecked(format!("{CODE}documentation")),
                literal,
            );
            logical.insert(restored.to_string(), restored);
        } else if ![chunk, ordinal, content, IMPORTS].contains(&predicate)
            && !(predicate == TYPE && object(row) == Some(ONTOLOGY))
        {
            logical.insert(row.to_string(), row.clone());
        }
    }
    for (id, record) in index {
        if (record.contains_key(chunk) && !used_series.contains(id))
            || ((record.contains_key(ordinal) || record.contains_key(content))
                && !used_chunks.contains(id))
        {
            return Err(format!("orphan documentation structure {id}"));
        }
    }
    Ok(logical.into_values().collect())
}

fn single<'a>(record: &Fields<'a>, field: &str) -> Option<&'a Term> {
    match values(record, field) {
        [term] => Some(term),
        _ => None,
    }
}

fn validate(rows: &[Triple], mut source: impl FnMut(&str) -> Result<String>) -> Result<()> {
    let index = fields(rows)?;
    let has_type = |record: &Fields<'_>, name: &str| {
        values(record, TYPE)
            .iter()
            .any(|v| term_iri(v) == Some(name))
    };
    #[rustfmt::skip]
    let kinds = [
        ("MarkdownDocument", &["Heading"][..]),
        ("PythonModule", &["PythonClass", "PythonMethod", "PythonFunction"]),
        ("RustSource", &["RustModule", "RustSymbol"]),
    ];
    let symbol = "https://tixology.dev/ontology/code/Symbol";
    let reviewed: BTreeSet<_> = rows
        .iter()
        .filter(|r| capability_edge(r.predicate.as_str()))
        .filter_map(object)
        .collect();
    let capabilities: BTreeSet<_> = rows
        .iter()
        .filter(|r| capability_edge(r.predicate.as_str()))
        .filter_map(subject)
        .collect();
    let mut contents = BTreeMap::new();
    for (id, record) in &index {
        if !has_type(record, symbol) {
            if id.starts_with(&format!("{CODE}symbol/")) {
                return Err(format!("missing symbol type {id}"));
            }
            continue;
        }
        if !id.strip_prefix(&format!("{CODE}symbol/")).is_some_and(hex) {
            return Err(format!("invalid symbol ID {id}"));
        }
        let owner = single(record, "physicalMemberOf")
            .and_then(term_iri)
            .and_then(|iri| index.get(iri))
            .ok_or_else(|| format!("symbol owner {id}"))?;
        let path = single(owner, "physicalPath")
            .and_then(text)
            .ok_or_else(|| format!("symbol source path {id}"))?;
        let types = values(record, TYPE);
        if types.len() != 2
            || !kinds.iter().any(|(owner_kind, allowed)| {
                has_type(owner, &format!("{CODE}{owner_kind}"))
                    && allowed
                        .iter()
                        .any(|kind| has_type(record, &format!("{CODE}{kind}")))
            })
        {
            return Err(format!("symbol kind {id}"));
        }
        if single(record, "label").and_then(text).is_none() {
            return Err(format!("symbol label {id}"));
        }
        let offsets = |key| -> Result<Vec<usize>> {
            let mut cuts = values(record, key)
                .iter()
                .map(|v| number(v).ok_or_else(|| format!("invalid range offset {id}")))
                .collect::<Result<Vec<_>>>()?;
            cuts.sort_unstable();
            Ok(cuts)
        };
        let starts = offsets("startByte")?;
        let ends = offsets("endByte")?;
        if starts.is_empty()
            || starts.len() != ends.len()
            || (reviewed.contains(id) && starts.len() != 1)
        {
            return Err(format!("ambiguous or incomplete symbol range {id}"));
        }
        if !contents.contains_key(path) {
            contents.insert(path, source(path)?);
        }
        let raw = &contents[path];
        for (&start, &end) in starts.iter().zip(&ends) {
            if start >= end || end > raw.len() {
                return Err(format!("range bounds {id} in {path}"));
            }
            if !raw.is_char_boundary(start) || !raw.is_char_boundary(end) {
                return Err(format!("UTF-8 boundary {id} in {path}"));
            }
        }
    }
    for row in rows {
        let p = row.predicate.as_str().strip_prefix(CODE);
        if matches!(
            p,
            Some("signature" | "signatureTruncated" | "capabilityLabel")
        ) {
            let owner = subject(row).unwrap_or("");
            let symbol_owner = index
                .get(owner)
                .is_some_and(|record| has_type(record, symbol));
            let valid = match p {
                Some("signature") => {
                    symbol_owner
                        && values(&index[owner], "signature").len() <= 4
                        && text(&row.object).is_some_and(|text| text.len() <= 512)
                }
                Some("signatureTruncated") => {
                    symbol_owner
                        && literal(&row.object, "http://www.w3.org/2001/XMLSchema#boolean")
                            == Some("true")
                }
                _ => {
                    owner.starts_with(TX)
                        && capabilities.contains(owner)
                        && text(&row.object)
                            .is_some_and(|text| !text.is_empty() && text.len() <= 512)
                }
            };
            if !valid {
                return Err(match p {
                    Some("signature") => "invalid symbol signature",
                    Some("signatureTruncated") => "invalid signature truncation",
                    _ => "invalid capability label",
                }
                .into());
            }
        }
        if matches!(p, Some("parent" | "referencesSymbol"))
            || capability_edge(row.predicate.as_str())
        {
            if p == Some("parent")
                && object(row)
                    .and_then(|iri| iri.strip_prefix(CODE))
                    .is_some_and(|name| LANGUAGES.contains(&name))
            {
                continue;
            }
            let endpoint = object(row)
                .and_then(|iri| index.get(iri))
                .ok_or_else(|| format!("missing endpoint {row}"))?;
            if p != Some("parent") && !has_type(endpoint, symbol) {
                return Err(format!("wrong endpoint type {row}"));
            }
        }
    }
    Ok(())
}

fn capability_edge(p: &str) -> bool {
    matches!(
        p.strip_prefix(CODE),
        Some("implementedBySymbol" | "verifiedBySymbol" | "documentedBySymbol")
    )
}

fn neighbors(rows: &[Triple], start: &str, depth: usize) -> Result<Vec<String>> {
    if depth > 8 {
        return Err("logical depth limit".into());
    }
    let mut edges = BTreeMap::<_, BTreeSet<_>>::new();
    for row in rows {
        let (Some(from), Some(to)) = (subject(row), object(row)) else {
            continue;
        };
        let p = row.predicate.as_str();
        let code = p.strip_prefix(CODE);
        if capability_edge(p) || matches!(code, Some("parent" | "referencesSymbol")) {
            edges.entry(from).or_default().insert(to);
        }
        if code == Some("parent") || p.strip_prefix(TX) == Some("affects") {
            edges.entry(to).or_default().insert(from);
        }
    }
    let mut seen = BTreeSet::from([start]);
    let mut pending = VecDeque::from([(start, 0)]);
    let mut order = Vec::new();
    while let Some((node, distance)) = pending.pop_front() {
        order.push(node.to_owned());
        if distance < depth {
            for &next in edges.get(node).into_iter().flatten() {
                if seen.insert(next) {
                    if seen.len() > 1024 {
                        return Err("logical result limit".into());
                    }
                    pending.push_back((next, distance + 1));
                }
            }
        }
    }
    Ok(order)
}

fn symbol(digit: char) -> String {
    format!("{CODE}symbol/{}", digit.to_string().repeat(64))
}

fn shard() -> String {
    format!("python/{}", "a".repeat(64))
}

fn body() -> String {
    let a = symbol('a');
    let b = symbol('b');
    format!(
        r#"
<{CODE}python> a code:PythonModule ; code:physicalPath "example.py" .
<{a}> a code:Symbol, code:PythonFunction ; code:physicalMemberOf <{CODE}python> ;
    code:label "outer" ; code:startByte 0 ; code:endByte 5 ; code:referencesSymbol <{b}> .
<{b}> a code:Symbol, code:PythonFunction ; code:physicalMemberOf <{CODE}python> ;
    code:label "inner" ; code:startByte 5 ; code:endByte 7 ; code:parent <{a}> .
<{TX}cap> code:implementedBySymbol <{a}> .
<{TX}pr> <{TX}affects> <{TX}cap> .
"#
    )
}

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tix-code-qa-{}-{index}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn put(output: &Path, name: &str, text: &str) {
    let path = output.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn module(iri: &str, body: &str) -> String {
    format!(
        "@prefix code: <{CODE}> .\n@prefix owl: <http://www.w3.org/2002/07/owl#> .\n<{CODE}{iri}> a <{ONTOLOGY}> .\n{body}"
    )
}

fn project(output: &Path, split: bool) {
    put(
        output,
        "index.ttl",
        &module(
            "index",
            "code:index owl:imports code:python, code:rust, code:markdown .",
        ),
    );
    for lang in ["rust", "markdown"] {
        put(output, &format!("{lang}/index.ttl"), &module(lang, ""));
    }
    let a = symbol('a');
    let shard = shard();
    let doc = if split {
        let imports = format!("code:python owl:imports <{CODE}{shard}> .");
        put(output, "python/index.ttl", &module("python", &imports));
        format!(
            r#"
<{a}> code:documentationChunks <urn:s> .
<urn:s> code:chunk <urn:c0>, <urn:c1> .
<urn:c1> code:chunkIndex 1 ; code:chunkText "é" .
<urn:c0> code:chunkIndex 0 ; code:chunkText "a" .
"#
        )
    } else {
        format!(r#"<{a}> code:documentation "aé" ."#)
    };
    let owner = if split { shard.as_str() } else { "python" };
    let file = file_for(&format!("{CODE}{owner}")).unwrap();
    put(output, &file, &module(owner, &(body() + &doc)));
}

fn source(path: &str) -> Result<String> {
    assert_eq!(path, "example.py");
    Ok("startéend".into())
}

#[test]
fn layouts_preserve_semantics_and_exact_logical_depth() {
    let path = Scratch::new();
    let a = symbol('a');
    let b = symbol('b');
    let cap = format!("{TX}cap");
    let pr = format!("{TX}pr");
    let mut variants = Vec::new();
    let mut memberships = Vec::new();
    for split in [false, true] {
        project(&path.0, split);
        let member_hashes = file_set(&path.0)
            .unwrap()
            .into_iter()
            .map(|name| {
                format!(
                    "{name} {:x}",
                    Sha256::digest(fs::read(path.0.join(&name)).unwrap())
                )
            })
            .collect::<Vec<_>>();
        memberships.push(framed_hash(
            b"fixture-file-manifest",
            member_hashes.iter().map(|s| s.as_bytes()),
        ));
        let logical = normalize(read_graph(&path.0).unwrap()).unwrap();
        validate(&logical, source).unwrap();
        let expected = [cap.clone(), a.clone(), pr.clone(), b.clone()];
        for (depth, count) in [(0, 1), (1, 3), (2, 4), (8, 4)] {
            assert_eq!(neighbors(&logical, &cap, depth).unwrap(), expected[..count]);
        }
        let parents = logical
            .iter()
            .filter(|r| r.predicate.as_str().ends_with("/parent"))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(neighbors(&parents, &a, 1).unwrap(), [a.clone(), b.clone()]);
        variants.push(logical);
    }
    assert_ne!(memberships[0], memberships[1]);
    assert_eq!(variants[0], variants[1]);
    assert_eq!(logical_hash(&variants[0]), logical_hash(&variants[1]));
}

#[test]
fn imports_ownership_and_limits_fail_with_specific_errors() {
    let bounds = include_str!("../../crates/cli/src/code_graph/bounds.rs");
    assert!(bounds.contains("bytes: 262_144") && bounds.contains("triples: 2_048"));
    let overflow: String = (0..=TRIPLES)
        .map(|i| format!("<urn:s> <urn:p> {i} .\n"))
        .collect();
    #[rustfmt::skip]
    let cases = [
        ("code:index owl:imports <https://tixology.dev/ontology/code/python/../outside> .", "invalid import"),
        ("<urn:wrong> owl:imports code:python .", "invalid import owner"),
        ("code:index owl:imports code:links .", "missing imported module"),
        ("", "orphan module"),
        (&" ".repeat(BYTES), "byte limit"),
        (&overflow, "triple limit"),
        ("_:x <urn:p> <urn:o> .", "blank node"),
    ];
    for (body, expected) in cases {
        let path = Scratch::new();
        project(&path.0, false);
        let index = path.0.join("index.ttl");
        fs::write(&index, fs::read_to_string(&index).unwrap() + body).unwrap();
        if body.is_empty() {
            put(&path.0, "links/index.ttl", &module("links", ""));
        }
        let error = read_graph(&path.0).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn malformed_symbol_and_documentation_records_fail_specifically() {
    let path = Scratch::new();
    project(&path.0, false);
    let a = symbol('a');
    let valid = fs::read_to_string(path.0.join("python/index.ttl")).unwrap();
    let reference = format!("referencesSymbol <{}>", symbol('b'));
    #[rustfmt::skip]
    let cases = [
        ("endByte 7", "endByte 6", "UTF-8 boundary"),
        ("endByte 7", "endByte 77", "range bounds"),
        ("code:PythonFunction", "code:Heading", "symbol kind"),
        (r#"label "inner""#, r#"label "inner", "other""#, "symbol label"),
        ("endByte 7", "endByte 7 ; code:signature 1", "symbol signature"),
        ("endByte 7", "endByte 7 ; code:signatureTruncated false", "signature truncation"),
        ("endByte 7", "endByte 7 ; code:capabilityLabel \"wrong subject\"", "capability label"),
        (&reference, "referencesSymbol <urn:missing>", "missing endpoint"),
    ];
    for (old, new, expected) in cases {
        let changed = valid.replace(old, new);
        let error = validate(&parse(changed.as_bytes()).unwrap(), source).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
    let chunk =
        |name, index| format!(r#"<urn:{name}> code:chunkIndex {index} ; code:chunkText "x" ."#);
    let gap = "<urn:s> code:chunk <urn:c> . ".to_owned() + &chunk("c", 1);
    let duplicate =
        "<urn:s> code:chunk <urn:c>, <urn:d> . ".to_owned() + &chunk("c", 0) + &chunk("d", 0);
    for (chunks, expected) in [
        ("", "empty documentation series"),
        (&gap, "documentation indexes"),
        (&duplicate, "duplicate documentation index"),
    ] {
        let doc = module(
            "python",
            &format!("<{a}> code:documentationChunks <urn:s> . {chunks}"),
        );
        let error = normalize(parse(doc.as_bytes()).unwrap()).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

fn trusted_root(raw: &[u8], trusted: &str) -> Result<()> {
    if !hex(trusted) || framed_hash(b"tix-code-manifest/root/v1", [raw]) != trusted {
        return Err("trusted root digest mismatch".into());
    }
    Ok(())
}

#[test]
fn manifest_root_tampering_fails_against_external_digest() {
    let trusted = framed_hash(b"tix-code-manifest/root/v1", [&b"base"[..]]);
    trusted_root(b"base", &trusted).unwrap();
    assert!(
        trusted_root(b"edited", &trusted)
            .unwrap_err()
            .contains("trusted root digest")
    );
}

fn framed_hash<'a>(domain: &'a [u8], fields: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut hash = Sha256::new();
    for field in std::iter::once(domain).chain(fields) {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    format!("{:x}", hash.finalize())
}

fn logical_hash(rows: &[Triple]) -> String {
    let canonical: Vec<_> = rows.iter().map(ToString::to_string).collect();
    framed_hash(
        b"tix-code-logical-triples/v1",
        canonical.iter().map(|s| s.as_bytes()),
    )
}

const MANIFEST: &str = "manifest/root.json";

fn check_root(output: &Path, trusted: &str) -> Result<()> {
    if !fs::symlink_metadata(output.join(MANIFEST)).is_ok_and(|m| m.is_file()) {
        return Err("unsafe manifest root".into());
    }
    let raw = read_capped(output, MANIFEST, 65_536)?;
    trusted_root(&raw, trusted)?;
    let root: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if root["limits"][4] != BYTES {
        return Err("unexpected manifest byte limit".into());
    }

    Ok(())
}

fn git(root: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// After CLI check and per-file proof verification, run from checkout B with
/// TIX_CODE_VERIFY_ROOT_SHA256 set to the digest printed by checkout A.
/// cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
/// validates_regenerated_code_ontology -- --ignored --nocapture
#[test]
#[ignore = "requires independently verified regenerated code ontology"]
fn validates_regenerated_code_ontology() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let output = root.join("docs/ontology/code");
    for dir in ["docs", "docs/ontology"] {
        directory(&root.join(dir)).unwrap();
    }
    directory(&output).unwrap();
    directory(&output.join("manifest")).unwrap();
    let trusted =
        std::env::var("TIX_CODE_VERIFY_ROOT_SHA256").expect("independently generated root SHA-256");
    check_root(&output, &trusted).unwrap();
    let logical = normalize(read_graph(&output).unwrap()).unwrap();
    let tree = git(root, &["ls-tree", "-rz", "HEAD"]);
    let tracked: BTreeSet<_> = tree
        .split(|b| *b == 0)
        .filter(|entry| entry.starts_with(b"100644 ") || entry.starts_with(b"100755 "))
        .filter_map(|entry| Some(&entry[entry.iter().position(|b| *b == b'\t')? + 1..]))
        .collect();
    validate(&logical, |path| {
        if !tracked.contains(path.as_bytes()) {
            return Err(format!("not a tracked blob: {path}"));
        }
        String::from_utf8(git(root, &["show", &format!("HEAD:{path}")])).map_err(|e| e.to_string())
    })
    .unwrap();
    let capability = "urn:tixology:repo:repositoryOntologyChecksumPublication";
    let mut connected = logical.clone();
    connected.extend(
        super::reader::documents(root, "history", parse)
            .unwrap()
            .into_iter()
            .flat_map(|(_, rows)| rows),
    );
    let links = neighbors(&connected, capability, 1).unwrap();
    assert!(
        links.iter().any(|iri| iri.starts_with(CODE)),
        "missing reviewed symbol"
    );
    assert!(
        links
            .iter()
            .any(|iri| iri == "urn:tixology:repo:repositoryOntologyChecksumPublicationChange"),
        "missing reverse history link"
    );
    println!(
        "logical SHA-256 {} ({} triples)",
        logical_hash(&logical),
        logical.len()
    );
}
