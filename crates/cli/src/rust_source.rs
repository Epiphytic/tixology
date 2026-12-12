//! Read Rust source evidence from SCIP and Cargo metadata.
//!
//! Supply an index, profile, and source from the same analysis. References
//! preserve exporter symbols. An empty symbol is unresolved. Rust-analyzer can
//! omit unresolved tokens or macro expansions.

use std::{collections::BTreeSet, io, ops::Range, path::Path};

use prost::Message;
use serde::Deserialize;

use crate::source_range::{SourceRange, SourceRangeError, SourceText};

pub const REPOSITORY_MANIFESTS: &[&str] = &[
    "Cargo.toml",
    "crates/cli/Cargo.toml",
    "crates/domain/Cargo.toml",
    "crates/identity/Cargo.toml",
    "crates/native/Cargo.toml",
    "crates/ontology/Cargo.toml",
    "crates/worker/Cargo.toml",
    "crates/workflow-lean/Cargo.toml",
    "crates/workflow/Cargo.toml",
    "qa/Cargo.toml",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub manifest: String,
    pub target: Option<String>,
    pub features: Vec<String>,
    pub no_default_features: bool,
}

impl Profile {
    /// Arguments for locked Cargo metadata with workspace packages and targets.
    pub fn metadata_args(&self) -> Vec<String> {
        let mut args: Vec<String> = [
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--no-deps",
            "--manifest-path",
        ]
        .map(str::to_owned)
        .into();
        args.push(self.manifest.clone());
        if let Some(target) = &self.target {
            args.extend(["--filter-platform".into(), target.clone()]);
        }
        if !self.features.is_empty() {
            args.extend(["--features".into(), self.features.join(",")]);
        }
        if self.no_default_features {
            args.push("--no-default-features".into());
        }
        args
    }
}

/// Profiles for repository packages and the feature sets used by release and QA.
///
/// The worker uses the wasm target. The CLI release builds four native targets.
/// Default profiles are also available for the separate manifests.
pub fn repository_profiles() -> Vec<Profile> {
    const CLI: &str = "crates/cli/Cargo.toml";
    const WORKER: &str = "crates/worker/Cargo.toml";
    const WASM: &str = "wasm32-unknown-unknown";
    const PREVIEW: &[&str] = &["workflow-role-preview"];
    const MIRROR: &[&str] = &["mirror-fixture"];
    let make = |manifest: &str, target: Option<&str>, features: &[&str]| Profile {
        manifest: manifest.into(),
        target: target.map(str::to_owned),
        features: features.iter().map(|&feature| feature.to_owned()).collect(),
        no_default_features: false,
    };
    let target = |manifest| (manifest == WORKER).then_some(WASM);
    let mut profiles: Vec<_> = REPOSITORY_MANIFESTS
        .iter()
        .map(|&manifest| make(manifest, target(manifest), &[]))
        .collect();

    for target in [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-gnu",
    ] {
        profiles.push(make(CLI, Some(target), &[]));
    }
    for (manifest, features) in [
        ("Cargo.toml", &["rdf"][..]),
        (CLI, PREVIEW),
        ("crates/domain/Cargo.toml", PREVIEW),
        ("crates/domain/Cargo.toml", MIRROR),
        ("crates/native/Cargo.toml", PREVIEW),
        ("crates/native/Cargo.toml", MIRROR),
        (WORKER, PREVIEW),
        (WORKER, MIRROR),
        (WORKER, &["storage-probe"][..]),
        (
            WORKER,
            &["mirror-fixture", "storage-probe", "workflow-role-preview"][..],
        ),
        ("crates/workflow/Cargo.toml", PREVIEW),
        (
            "crates/workflow/Cargo.toml",
            &["lean-model", "workflow-role-preview"][..],
        ),
        ("qa/Cargo.toml", PREVIEW),
        ("qa/Cargo.toml", &["workflow-transition-inventory"][..]),
    ] {
        profiles.push(make(manifest, target(manifest), features));
    }
    profiles
}

#[derive(Debug, PartialEq, Eq)]
pub struct Span {
    pub bytes: Range<usize>,
    pub coordinates: SourceRange,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Role {
    Definition,
    Reference,
    Unresolved,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Occurrence {
    pub symbol: String,
    pub role: Role,
    pub roles: i32,
    pub span: Span,
    pub enclosing: Option<Span>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Symbol {
    pub id: String,
    pub display_name: String,
    pub kind: i32,
    pub signature: Option<String>,
    pub documentation: Vec<String>,
    pub enclosing_symbol: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Document {
    pub path: String,
    pub occurrences: Vec<Occurrence>,
    pub symbols: Vec<Symbol>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IssueKind {
    InvalidPath,
    DuplicateDocument,
    MissingSource,
    InvalidUtf8,
    UnsupportedEncoding(i32),
    BadRange,
    NonEnclosingRange,
    SourceRange(SourceRangeError),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Issue {
    pub path: String,
    pub occurrence: Option<usize>,
    pub kind: IssueKind,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RustIndex {
    pub profile: Profile,
    pub documents: Vec<Document>,
    pub external_symbols: Vec<Symbol>,
    pub issues: Vec<Issue>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct CargoTarget {
    pub name: String,
    pub kind: Vec<String>,
    pub src_path: String,
    #[serde(rename = "required-features", default)]
    pub required_features: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CargoPackage {
    pub name: String,
    pub manifest: String,
    pub features: Vec<String>,
    pub targets: Vec<CargoTarget>,
}

/// Decode SCIP without accessing the filesystem. Only pass relative paths to
/// the source reader. The caller must use source from the indexed revision.
pub fn decode(
    profile: Profile,
    index: &[u8],
    mut read_source: impl FnMut(&str) -> Option<Vec<u8>>,
) -> Result<RustIndex, prost::DecodeError> {
    let wire = IndexWire::decode(index)?;
    let mut index = RustIndex {
        profile,
        documents: Vec::new(),
        external_symbols: wire.external_symbols.into_iter().map(Into::into).collect(),
        issues: Vec::new(),
    };
    let mut paths = BTreeSet::new();
    for document in wire.documents {
        let path = &document.path;
        let mut report = |occurrence, kind| {
            index.issues.push(Issue {
                path: path.clone(),
                occurrence,
                kind,
            })
        };
        if !valid_path(path) {
            report(None, IssueKind::InvalidPath);
            continue;
        }
        if !paths.insert(path.clone()) {
            report(None, IssueKind::DuplicateDocument);
            continue;
        }
        let encoding = document.encoding;
        if !matches!(encoding, 1..=3) {
            report(None, IssueKind::UnsupportedEncoding(encoding));
            continue;
        }
        let Some(bytes) = read_source(path) else {
            report(None, IssueKind::MissingSource);
            continue;
        };
        let Ok(source) = std::str::from_utf8(&bytes) else {
            report(None, IssueKind::InvalidUtf8);
            continue;
        };
        let text = Lines::new(source, encoding);
        let mut occurrences = Vec::new();
        for (position, item) in document.occurrences.into_iter().enumerate() {
            let span = text
                .span(&item.range, item.single, item.multi)
                .and_then(|value| value.ok_or(IssueKind::BadRange));
            let span = match span {
                Ok(span) => span,
                Err(error) => {
                    report(Some(position), error);
                    continue;
                }
            };
            let enclosing = match text.span(
                &item.enclosing_range,
                item.enclosing_single,
                item.enclosing_multi,
            ) {
                Ok(Some(range))
                    if range.bytes.start <= span.bytes.start
                        && range.bytes.end >= span.bytes.end =>
                {
                    Some(range)
                }
                Ok(None) => None,
                Ok(Some(_)) => {
                    report(Some(position), IssueKind::NonEnclosingRange);
                    None
                }
                Err(error) => {
                    report(Some(position), error);
                    None
                }
            };
            let role = if item.symbol.is_empty() {
                Role::Unresolved
            } else if item.roles & 1 != 0 {
                Role::Definition
            } else {
                Role::Reference
            };
            occurrences.push(Occurrence {
                span,
                enclosing,
                role,
                roles: item.roles,
                symbol: item.symbol,
            });
        }
        index.documents.push(Document {
            path: document.path,
            occurrences,
            symbols: document.symbols.into_iter().map(Into::into).collect(),
        });
    }
    index.documents.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(index)
}

fn valid_path(path: &str) -> bool {
    !path.contains(['\\', ':', '\0'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

struct Lines<'a> {
    source: &'a str,
    text: SourceText<'a>,
    starts: Vec<usize>,
    encoding: i32,
}

impl<'a> Lines<'a> {
    fn new(source: &'a str, encoding: i32) -> Self {
        let starts = std::iter::once(0)
            .chain(source.match_indices('\n').map(|(start, _)| start + 1))
            .collect();
        Self {
            source,
            text: SourceText::new(source),
            starts,
            encoding,
        }
    }

    fn offset(&self, line: i32, column: i32) -> Result<usize, IssueKind> {
        let line = usize::try_from(line).map_err(|_| IssueKind::BadRange)?;
        let column = usize::try_from(column).map_err(|_| IssueKind::BadRange)?;
        let start = *self.starts.get(line).ok_or(IssueKind::BadRange)?;
        let end = self
            .starts
            .get(line + 1)
            .copied()
            .unwrap_or(self.source.len());
        let raw = &self.source[start..end];
        let content = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        if self.encoding == 1 {
            return start
                .checked_add(column)
                .filter(|_| column <= content.len())
                .ok_or(IssueKind::BadRange);
        }
        let mut remaining = column;
        for (byte, scalar) in content.char_indices() {
            if remaining == 0 {
                return Ok(start + byte);
            }
            let width = if self.encoding == 2 {
                scalar.len_utf16()
            } else {
                1
            };
            remaining = remaining.checked_sub(width).ok_or(IssueKind::BadRange)?;
        }
        (remaining == 0)
            .then_some(start + content.len())
            .ok_or(IssueKind::BadRange)
    }

    fn span(
        &self,
        legacy: &[i32],
        single: Option<SingleLineWire>,
        multi: Option<MultiLineWire>,
    ) -> Result<Option<Span>, IssueKind> {
        let [line, col, end_line, end_col] = match (single, multi, legacy) {
            (Some(_), Some(_), _) => return Err(IssueKind::BadRange),
            (Some(s), None, _) => [s.line, s.start, s.line, s.end],
            (None, Some(m), _) => [m.line, m.start, m.end_line, m.end],
            (None, None, []) => return Ok(None),
            (None, None, &[line, start, end]) => [line, start, line, end],
            (None, None, &[line, start, end_line, end]) => [line, start, end_line, end],
            _ => return Err(IssueKind::BadRange),
        };
        let start = self.offset(line, col)?;
        let end = self.offset(end_line, end_col)?;
        let coordinates = self
            .text
            .range(start, end)
            .map_err(IssueKind::SourceRange)?;
        Ok(Some(Span {
            bytes: start..end,
            coordinates,
        }))
    }
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<PackageMetadata>,
    workspace_members: Vec<String>,
}

#[derive(Deserialize)]
struct PackageMetadata {
    id: String,
    name: String,
    manifest_path: String,
    features: std::collections::BTreeMap<String, Vec<String>>,
    targets: Vec<CargoTarget>,
}

/// Read the workspace packages in one Cargo metadata result. Return manifest
/// and target paths relative to the repository root.
pub fn cargo_inventory(
    root: &Path,
    metadata: &[u8],
) -> Result<Vec<CargoPackage>, serde_json::Error> {
    let metadata: Metadata = serde_json::from_slice(metadata)?;
    let relative = |path: &str| {
        Path::new(path)
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .filter(|path| valid_path(path))
            .map(str::to_owned)
            .ok_or_else(|| {
                serde_json::Error::io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Cargo path outside repository or invalid",
                ))
            })
    };
    let mut inventory = Vec::new();
    for package in metadata.packages {
        if !metadata.workspace_members.contains(&package.id) {
            continue;
        }
        let mut targets = package.targets;
        for target in &mut targets {
            target.src_path = relative(&target.src_path)?;
        }
        targets.sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
        inventory.push(CargoPackage {
            manifest: relative(&package.manifest_path)?,
            name: package.name,
            targets,
            features: package.features.into_keys().collect(),
        });
    }
    inventory.sort_by(|a, b| a.manifest.cmp(&b.manifest));
    Ok(inventory)
}

// Only the fields used by this reader are declared. Field numbers and types
// follow https://github.com/sourcegraph/scip/blob/main/scip.proto.
#[derive(Message)]
struct IndexWire {
    #[prost(message, repeated, tag = "2")]
    documents: Vec<DocumentWire>,
    #[prost(message, repeated, tag = "3")]
    external_symbols: Vec<SymbolWire>,
}

#[derive(Message)]
struct DocumentWire {
    #[prost(string, tag = "1")]
    path: String,
    #[prost(message, repeated, tag = "2")]
    occurrences: Vec<OccurrenceWire>,
    #[prost(message, repeated, tag = "3")]
    symbols: Vec<SymbolWire>,
    #[prost(int32, tag = "6")]
    encoding: i32,
}

#[derive(Message)]
struct OccurrenceWire {
    #[prost(int32, repeated, tag = "1")]
    range: Vec<i32>,
    #[prost(string, tag = "2")]
    symbol: String,
    #[prost(int32, tag = "3")]
    roles: i32,
    #[prost(int32, repeated, tag = "7")]
    enclosing_range: Vec<i32>,
    #[prost(message, optional, tag = "8")]
    single: Option<SingleLineWire>,
    #[prost(message, optional, tag = "9")]
    multi: Option<MultiLineWire>,
    #[prost(message, optional, tag = "10")]
    enclosing_single: Option<SingleLineWire>,
    #[prost(message, optional, tag = "11")]
    enclosing_multi: Option<MultiLineWire>,
}

#[derive(Message)]
struct SingleLineWire {
    #[prost(int32, tag = "1")]
    line: i32,
    #[prost(int32, tag = "2")]
    start: i32,
    #[prost(int32, tag = "3")]
    end: i32,
}

#[derive(Message)]
struct MultiLineWire {
    #[prost(int32, tag = "1")]
    line: i32,
    #[prost(int32, tag = "2")]
    start: i32,
    #[prost(int32, tag = "3")]
    end_line: i32,
    #[prost(int32, tag = "4")]
    end: i32,
}

#[derive(Message)]
struct SymbolWire {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(string, repeated, tag = "3")]
    documentation: Vec<String>,
    #[prost(int32, tag = "5")]
    kind: i32,
    #[prost(string, tag = "6")]
    display_name: String,
    #[prost(message, optional, tag = "7")]
    signature: Option<SignatureWire>,
    #[prost(string, tag = "8")]
    enclosing_symbol: String,
}

#[derive(Message)]
struct SignatureWire {
    #[prost(string, tag = "5")]
    text: String,
}

impl From<SymbolWire> for Symbol {
    fn from(info: SymbolWire) -> Self {
        Self {
            id: info.id,
            display_name: info.display_name,
            kind: info.kind,
            signature: info.signature.map(|s| s.text),
            documentation: info.documentation,
            enclosing_symbol: info.enclosing_symbol,
        }
    }
}

#[cfg(test)]
mod tests;
