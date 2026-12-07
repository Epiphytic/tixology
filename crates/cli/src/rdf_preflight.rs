use std::{
    fs::File,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
};

use sha2::{Digest, Sha256};
use tixology::rdf::{
    Limits, TurtleV1,
    packing::{ManifestV1, PackError, pack_v1},
};

use crate::{MAX_BODY, Result};

/// Bound raw Turtle separately from the v1 packed-stream limits. An in-memory
/// snapshot gives both parsers and the legacy request the exact same bytes.
const MAX_RAW_BYTES: usize = 64 * 1024 * 1024;
const LEGACY_STATEMENTS: u32 = 2_048;

pub(crate) struct PreparedTurtle<Spool> {
    pub(crate) manifest: ManifestV1,
    spool: Spool,
}

impl PreparedTurtle<File> {
    pub(crate) fn pack(raw: &str, base: Option<&str>) -> std::result::Result<Self, PackError> {
        // Anonymous file, removed automatically when closed or the process exits.
        let mut spool = tempfile::tempfile().map_err(PackError::Sink)?;
        let manifest = pack_v1(raw, base, |part| spool.write_all(part))?;
        Ok(Self { manifest, spool })
    }
}

impl<Spool: Read + Seek> PreparedTurtle<Spool> {
    pub(crate) fn verify_spool(&mut self) -> std::result::Result<(), PackError> {
        for index in 0..self.manifest.parts().len() {
            self.part(index).map_err(PackError::Sink)?;
        }
        Ok(())
    }

    /// Read and verify one part, including on an out-of-order retry.
    pub(crate) fn part(&mut self, index: usize) -> io::Result<Option<Vec<u8>>> {
        let Some(part) = self.manifest.parts().get(index) else {
            return Ok(None);
        };
        let offset = self.manifest.parts()[..index]
            .iter()
            .map(|part| u64::from(part.byte_length))
            .sum();
        self.spool.seek(SeekFrom::Start(offset))?;
        let mut bytes = vec![0; part.byte_length as usize];
        self.spool.read_exact(&mut bytes)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != part.digest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("RDF spool part {} does not match the manifest", index + 1),
            ));
        }
        Ok(Some(bytes))
    }
}

pub(crate) fn legacy_content(raw: String, base: Option<&str>) -> Result<String> {
    if raw.len() > MAX_BODY {
        // Validate the full input, including later syntax errors, before
        // reporting that it needs a staged upload.
        pack_v1(&raw, base, |_| Ok(()))?;
        return Err("Turtle input exceeds the legacy 64 KiB request limit; larger publications require staged upload support".into());
    }

    let mut expanded = Vec::new();
    let manifest = match pack_v1(&raw, base, |part| {
        // The old route needs the original Turtle unless an external base
        // was supplied. Even with a base, never retain more than an envelope.
        if base.is_some() && part.len() <= MAX_BODY - expanded.len() {
            expanded.extend_from_slice(part);
        }
        Ok(())
    }) {
        Ok(manifest) => manifest,
        Err(PackError::BaseTooLong | PackError::OversizedStatement { .. }) => {
            return legacy_unpacked(raw, base);
        }
        Err(error) => return Err(error.into()),
    };
    let parts = manifest.parts();
    if parts.iter().map(|part| part.statements).sum::<u32>() > LEGACY_STATEMENTS {
        return Err("legacy Turtle import allows up to 2048 emitted statements; larger publications require staged upload support".into());
    }
    if base.is_none() {
        return Ok(raw);
    }

    let bytes = parts
        .iter()
        .map(|part| part.byte_length as usize)
        .sum::<usize>();
    if bytes > MAX_BODY {
        return Err("Turtle import with resolved IRIs exceeds the legacy 64 KiB request limit; larger publications require staged upload support".into());
    }
    // N-Triples is valid Turtle and carries resolved IRIs to older servers.
    let mut prepared = PreparedTurtle {
        manifest,
        spool: Cursor::new(expanded),
    };
    let mut output = Vec::with_capacity(bytes);
    for index in 0..prepared.manifest.parts().len() {
        output.extend(prepared.part(index)?.expect("index is within the manifest"));
    }
    Ok(String::from_utf8(output)?)
}

pub(crate) fn read_source(mut input: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take(MAX_RAW_BYTES as u64)
        .read_to_end(&mut bytes)?;
    let mut extra = [0];
    match input.read_exact(&mut extra) {
        Ok(()) => return Err("Turtle input exceeds the 64 MiB raw source limit".into()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(error) => return Err(error.into()),
    }
    Ok(String::from_utf8(bytes)?)
}

/// Packing constraints are transport-specific. Previously supported small
/// requests can still use the legacy route when a base or statement is too
/// large for a v1 part.
fn legacy_unpacked(raw: String, base: Option<&str>) -> Result<String> {
    let parser = TurtleV1::new(
        &raw,
        base,
        Limits {
            statements: LEGACY_STATEMENTS as usize,
            blank_nodes: 256,
            bytes: if base.is_some() { MAX_BODY } else { usize::MAX },
        },
    )?;
    let mut expanded = String::new();
    for statement in parser {
        let statement = statement?;
        if base.is_some() {
            expanded.push_str(&statement);
        }
    }
    Ok(if base.is_some() { expanded } else { raw })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_retry_rejects_changed_spool_bytes() {
        let mut prepared = PreparedTurtle::pack("<urn:s> <urn:p> <urn:o> .", None).unwrap();
        assert!(prepared.part(0).unwrap().is_some());
        prepared.spool.seek(SeekFrom::Start(1)).unwrap();
        prepared.spool.write_all(b"x").unwrap();

        assert_eq!(
            prepared.part(0).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let error: Box<dyn std::error::Error> = prepared.verify_spool().unwrap_err().into();
        assert!(matches!(
            error.downcast_ref::<PackError>(),
            Some(PackError::Sink(error)) if error.kind() == io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn packed_parts_can_be_read_in_retry_order() {
        let first = "<urn:s> <urn:p> <urn:o> .\n".repeat(256);
        let last = "<urn:s> <urn:p> <urn:other> .\n";
        let mut prepared = PreparedTurtle::pack(&format!("{first}{last}"), None).unwrap();

        assert_eq!(prepared.part(1).unwrap().as_deref(), Some(last.as_bytes()));
        assert_eq!(prepared.part(0).unwrap().as_deref(), Some(first.as_bytes()));
        assert_eq!(prepared.part(1).unwrap().as_deref(), Some(last.as_bytes()));
        assert_eq!(prepared.part(2).unwrap(), None);
    }
}
