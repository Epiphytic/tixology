//! Greedy UTF-8 N-Triples packing for RDF publication format 1, profile 1.
//!
//! Consume the v1 Turtle codec's statements in emission order, including
//! duplicates. Append each complete line to the current part until the next
//! line would exceed 256 statements or 49,152 bytes (48 KiB), then start a new
//! part. A line over the byte limit is an error. Empty input emits zero parts.
//!
//! Manifest fields in wire order:
//!
//! - Six ASCII bytes `TIXRDF`, then the ASCII version and profile bytes `11`.
//! - External base length as u32, then the original UTF-8 base, up to 4,096
//!   bytes. A nonempty base must be an absolute IRI. Zero means absent.
//! - Part count as u32, from zero through 1,280.
//! - For each part, byte length (1–49,152) and statement count (1–256)
//!   as u32, then 32 raw SHA-256 digest bytes over the entire part.
//!
//! All u32 fields are big-endian. The manifest length must equal 16 plus
//! the base length plus 40 times the part count. Trailing bytes are invalid.
//! The largest manifest is 55,312 bytes and fits as a raw binary body under
//! the 65,536-byte request cap. Text encodings are outside this profile.
//! Credentials, timestamps and destination metadata are outside the manifest.
//! The 1,280-part limit implies ceilings of 60 MiB of expanded bytes and 327,680
//! statements. Depending on statement lengths, greedy packing may reach the
//! part limit sooner. The document also allows at most 256 distinct blank nodes.
//!
//! When used as a publication identity, consumers must verify the received
//! parts, including canonical statement spelling and document-wide blank labels.
//! A boundary is greedy if the previous part has 256 statements or the first
//! statement in the following part would exceed the previous part's byte budget.

use std::{fmt, io};

use oxrdf::NamedNodeRef;
use sha2::{Digest, Sha256};

use super::{Error, Limits, TurtleV1};

pub const MAX_PART_BYTES: usize = 48 * 1024;
pub const MAX_PART_STATEMENTS: usize = 256;
pub const MAX_BASE_BYTES: usize = 4 * 1024;
pub const MAX_PARTS: usize = 1_280;
pub const MAX_UPLOAD_BYTES: usize = MAX_PARTS * MAX_PART_BYTES;
pub const MAX_UPLOAD_STATEMENTS: usize = MAX_PARTS * MAX_PART_STATEMENTS;

const MAGIC: &[u8; 6] = b"TIXRDF";
const HEADER: &[u8; 8] = b"TIXRDF11";
const U32_BYTES: usize = 4;
pub const MANIFEST_PART_BYTES: usize = 2 * U32_BYTES + 32;
pub const MANIFEST_FIXED_BYTES: usize = HEADER.len() + 2 * U32_BYTES;
pub const MAX_MANIFEST_BYTES: usize =
    MANIFEST_FIXED_BYTES + MAX_BASE_BYTES + MAX_PARTS * MANIFEST_PART_BYTES;
const _: () = assert!(MAX_PART_BYTES <= 64 * 1024 && MAX_MANIFEST_BYTES <= 64 * 1024);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartV1 {
    pub byte_length: u32,
    pub statements: u32,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestV1 {
    base: String,
    parts: Vec<PartV1>,
}

impl ManifestV1 {
    pub fn base(&self) -> Option<&str> {
        (!self.base.is_empty()).then_some(self.base.as_str())
    }

    pub fn parts(&self) -> &[PartV1] {
        &self.parts
    }

    /// Encode the exact external base and ordered part descriptors.
    /// All integers are unsigned, big-endian, and 32 bits wide.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            MANIFEST_FIXED_BYTES + self.base.len() + self.parts.len() * MANIFEST_PART_BYTES,
        );
        bytes.extend_from_slice(HEADER);
        bytes.extend_from_slice(&(self.base.len() as u32).to_be_bytes());
        bytes.extend_from_slice(self.base.as_bytes());
        bytes.extend_from_slice(&(self.parts.len() as u32).to_be_bytes());
        for part in &self.parts {
            bytes.extend_from_slice(&part.byte_length.to_be_bytes());
            bytes.extend_from_slice(&part.statements.to_be_bytes());
            bytes.extend_from_slice(&part.digest);
        }
        bytes
    }

    /// Decode a bounded v1 manifest. Part bytes are validated separately.
    pub fn decode(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::Malformed);
        }
        if bytes.starts_with(MAGIC) && bytes.len() >= HEADER.len() && !bytes.starts_with(HEADER) {
            return Err(ManifestError::UnsupportedProfile);
        }
        let bytes = bytes.strip_prefix(HEADER).ok_or(ManifestError::Malformed)?;
        let (base_len, bytes) = read_u32(bytes)?;
        if base_len as usize > MAX_BASE_BYTES {
            return Err(ManifestError::Malformed);
        }
        let (base, bytes) = bytes
            .split_at_checked(base_len as usize)
            .ok_or(ManifestError::Malformed)?;
        let base = std::str::from_utf8(base).map_err(|_| ManifestError::Malformed)?;
        if !base.is_empty() {
            NamedNodeRef::new(base).map_err(|_| ManifestError::Malformed)?;
        }

        let (count, bytes) = read_u32(bytes)?;
        let count = count as usize;
        if count > MAX_PARTS || bytes.len() != count * MANIFEST_PART_BYTES {
            return Err(ManifestError::Malformed);
        }
        let mut parts = Vec::with_capacity(count);
        for entry in bytes.chunks_exact(MANIFEST_PART_BYTES) {
            let (byte_length, entry) = read_u32(entry)?;
            let (statements, digest) = read_u32(entry)?;
            if !(1..=MAX_PART_BYTES as u32).contains(&byte_length)
                || !(1..=MAX_PART_STATEMENTS as u32).contains(&statements)
            {
                return Err(ManifestError::Malformed);
            }
            parts.push(PartV1 {
                byte_length,
                statements,
                digest: digest.try_into().map_err(|_| ManifestError::Malformed)?,
            });
        }
        Ok(Self {
            base: base.to_owned(),
            parts,
        })
    }
}

fn read_u32(bytes: &[u8]) -> Result<(u32, &[u8]), ManifestError> {
    let (number, rest) = bytes.split_first_chunk().ok_or(ManifestError::Malformed)?;
    Ok((u32::from_be_bytes(*number), rest))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    Malformed,
    UnsupportedProfile,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "invalid RDF packing v1 manifest",
            Self::UnsupportedProfile => "unsupported RDF manifest version or packing profile",
        })
    }
}

impl std::error::Error for ManifestError {}

#[derive(Debug)]
pub enum PackError {
    Codec(Error),
    BaseTooLong,
    OversizedStatement { statement: usize },
    TooManyParts,
    Sink(io::Error),
}

impl fmt::Display for PackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => error.fmt(formatter),
            Self::BaseTooLong => write!(
                formatter,
                "RDF packing v1 base exceeds {MAX_BASE_BYTES} UTF-8 bytes"
            ),
            Self::OversizedStatement { statement } => write!(
                formatter,
                "RDF emitted statement {statement} exceeds {MAX_PART_BYTES} encoded bytes"
            ),
            Self::TooManyParts => write!(formatter, "RDF packing v1 exceeds {MAX_PARTS} parts"),
            Self::Sink(error) => write!(formatter, "could not write RDF part: {error}"),
        }
    }
}

impl std::error::Error for PackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Codec(error) => Some(error),
            Self::Sink(error) => Some(error),
            _ => None,
        }
    }
}

/// Pack one Turtle document with a single document-wide blank-node namespace.
///
/// The sink receives each complete part once in manifest order. Use local
/// storage for the sink because a later statement can fail preflight.
/// Only success yields the content manifest. The input is held in memory;
/// the caller must bound raw input and can spool output using the sink.
pub fn pack_v1(
    input: &str,
    base: Option<&str>,
    mut sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<ManifestV1, PackError> {
    let external_base = base.unwrap_or_default();
    if external_base.len() > MAX_BASE_BYTES {
        return Err(PackError::BaseTooLong);
    }
    let parser = TurtleV1::new(
        input,
        base,
        Limits {
            statements: usize::MAX,
            bytes: usize::MAX,
            blank_nodes: 256,
        },
    )
    .map_err(PackError::Codec)?;

    let mut parts = Vec::new();
    let mut part = Vec::with_capacity(MAX_PART_BYTES);
    let mut statements = 0;
    for (index, line) in parser.enumerate() {
        let line = line.map_err(PackError::Codec)?;
        if line.len() > MAX_PART_BYTES {
            return Err(PackError::OversizedStatement {
                statement: index + 1,
            });
        }
        if part.len() + line.len() > MAX_PART_BYTES || statements == MAX_PART_STATEMENTS {
            finish_part(&part, statements, &mut parts, &mut sink)?;
            if parts.len() == MAX_PARTS {
                return Err(PackError::TooManyParts);
            }
            part.clear();
            statements = 0;
        }
        part.extend_from_slice(line.as_bytes());
        statements += 1;
    }
    if statements != 0 {
        finish_part(&part, statements, &mut parts, &mut sink)?;
    }
    Ok(ManifestV1 {
        base: external_base.to_owned(),
        parts,
    })
}

fn finish_part(
    bytes: &[u8],
    statements: usize,
    parts: &mut Vec<PartV1>,
    sink: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<(), PackError> {
    sink(bytes).map_err(PackError::Sink)?;
    parts.push(PartV1 {
        byte_length: bytes.len() as u32,
        statements: statements as u32,
        digest: Sha256::digest(bytes).into(),
    });
    Ok(())
}
