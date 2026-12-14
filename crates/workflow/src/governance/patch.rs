use std::fmt::Write;

use super::{Digest, Encoder, Error, Sha256, Source};
use crate::quality::Pin;

const MAX_FILE_BYTES: usize = 64 * 1024;

pub type RepositoryRevision = Source;

pub fn checksum(bytes: &[u8]) -> Pin {
    Sha256::digest(bytes).into()
}

/// A server edit exported for source review. This type performs no filesystem writes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepoPatch {
    path: String,
    before: Source,
    after: Source,
    old: String,
    new: String,
}

impl RepoPatch {
    pub fn new(
        path: &str,
        agreed: Source,
        repository: Source,
        tix_edit_base: Source,
        before: &[u8],
        proposed: Source,
        after: &[u8],
    ) -> Result<Self, Error> {
        check_base(agreed, repository, before)?;
        check_base(agreed, tix_edit_base, before)?;
        if before.len() > MAX_FILE_BYTES || after.len() > MAX_FILE_BYTES {
            return Err(Error::Limit);
        }
        if checksum(after) != proposed.checksum {
            return Err(Error::ChecksumConflict);
        }
        if before == after || proposed.revision == agreed.revision {
            return Err(Error::Unchanged);
        }
        if path.len() > 256
            || path.split('/').any(|component| {
                component.is_empty()
                    || matches!(component, "." | ".." | ".git")
                    || !component
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Err(Error::Patch);
        }
        let text = |bytes: &[u8]| {
            let text = std::str::from_utf8(bytes).map_err(|_| Error::Patch)?;
            if text
                .bytes()
                .any(|byte| byte.is_ascii_control() && !matches!(byte, b'\t' | b'\n'))
            {
                return Err(Error::Patch);
            }
            Ok(text.to_owned())
        };
        Ok(Self {
            path: path.to_owned(),
            before: agreed,
            after: proposed,
            old: text(before)?,
            new: text(after)?,
        })
    }

    pub fn sources(&self) -> (Source, Source) {
        (self.before, self.after)
    }

    pub fn digest(&self) -> Pin {
        let mut encoder = Encoder::new(b"tixology-policy-repository-patch-v1\0");
        encoder.bytes(self.path.as_bytes());
        encoder.source(self.before);
        encoder.source(self.after);
        encoder.bytes(self.old.as_bytes());
        encoder.bytes(self.new.as_bytes());
        encoder.finish()
    }

    pub fn unified_diff(&self) -> String {
        let mut patch = format!("--- a/{0}\n+++ b/{0}\n", self.path);
        let old = self.old.lines().count();
        let new = self.new.lines().count();
        writeln!(
            patch,
            "@@ -{},{old} +{},{new} @@",
            usize::from(old != 0),
            usize::from(new != 0)
        )
        .expect("writing to a String");
        for (prefix, text) in [('-', &self.old), ('+', &self.new)] {
            for line in text.split_inclusive('\n') {
                patch.push(prefix);
                patch.push_str(line);
                if !line.ends_with('\n') {
                    patch.push_str("\n\\ No newline at end of file\n");
                }
            }
        }
        patch
    }

    /// Recheck both the agreed revision and actual file bytes before a caller applies the edit.
    pub fn replacement(&self, repository: Source, bytes: &[u8]) -> Result<&[u8], Error> {
        check_base(self.before, repository, bytes)?;
        Ok(self.new.as_bytes())
    }

    pub fn reverse(&self) -> Self {
        Self {
            path: self.path.clone(),
            before: self.after,
            after: self.before,
            old: self.new.clone(),
            new: self.old.clone(),
        }
    }
}

fn check_base(expected: Source, actual: Source, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Error::Limit);
    }
    if expected.revision != actual.revision {
        return Err(Error::RevisionConflict);
    }
    if expected.checksum != actual.checksum || expected.checksum != checksum(bytes) {
        return Err(Error::ChecksumConflict);
    }
    Ok(())
}
