//! Run logs are stored as authenticated archive objects independently of tickets.
use std::collections::{BTreeMap, VecDeque};

use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ArchiveError, ArchiveKeyRing, ArchiveRecord, ObjectReference};

#[derive(Debug, Eq, PartialEq)]
pub enum LogError {
    Archive(ArchiveError),
    Denied,
}

impl From<ArchiveError> for LogError {
    fn from(error: ArchiveError) -> Self {
        Self::Archive(error)
    }
}

pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_CHUNKS: usize = 8192;
pub const DEFAULT_ERROR_LINES: usize = 10;
const MAX_SECRET_BYTES: usize = 4096;
const MAX_SECRETS: usize = 128;
const MAX_SECRET_SET_BYTES: usize = 16 * 1024;
const COMBINED_STREAM: usize = 4;
const MAX_LINE_BYTES: usize = 256;
const MAX_SUMMARY_LINES: usize = 20;
const MANIFEST_VERSION: u8 = 1;
// Includes completed chunks waiting behind a slower read, bounding plaintext buffering.
const CHUNK_READ_WINDOW: usize = 16;
const ENTRY_BYTES: usize = 1 + 4 + 32 + 4 + 32;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Stream {
    Stdout,
    Stderr,
    Tool,
    Diagnostic,
}

impl TryFrom<u8> for Stream {
    type Error = ArchiveError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Stdout),
            1 => Ok(Self::Stderr),
            2 => Ok(Self::Tool),
            3 => Ok(Self::Diagnostic),
            _ => Err(ArchiveError::Integrity),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunScope {
    pub project: String,
    pub ticket: String,
    pub revision: u64,
    pub run_id: String,
    pub attempt: u32,
    /// Versioned project policy selected by the trusted caller.
    pub policy: String,
    /// UTC Unix seconds. The reader checks the expiry before accessing storage.
    pub retain_until: u64,
}

impl RunScope {
    pub(crate) fn binding(&self) -> Result<Vec<u8>, ArchiveError> {
        if !(1..=i32::MAX as u64).contains(&self.revision)
            || !(1..=i32::MAX as u32).contains(&self.attempt)
            || self.retain_until == 0
        {
            return Err(ArchiveError::Invalid);
        }
        let mut fields = Vec::new();
        for field in [&self.project, &self.ticket, &self.run_id, &self.policy] {
            if field.is_empty()
                || field.len() > 128
                || !field
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._/-".contains(&byte))
            {
                return Err(ArchiveError::Invalid);
            }
            fields.extend_from_slice(&(field.len() as u16).to_be_bytes());
            fields.extend_from_slice(field.as_bytes());
        }
        fields.extend_from_slice(&self.revision.to_be_bytes());
        fields.extend_from_slice(&self.attempt.to_be_bytes());
        fields.extend_from_slice(&self.retain_until.to_be_bytes());
        Ok(fields)
    }

    /// The stable, opaque partition used by archive backends for this run.
    pub fn storage_partition(&self) -> Result<String, ArchiveError> {
        Ok(hex::encode(Sha256::digest(self.binding()?)))
    }

    fn record(&self, position: &str, digest: [u8; 32]) -> Result<ArchiveRecord, ArchiveError> {
        let scope_digest = self.storage_partition()?;
        let mut record = ArchiveRecord::from_digest(
            &self.project,
            &format!("{scope_digest}/{position}"),
            self.revision,
            digest,
        )?;
        record.ci_log = true;
        Ok(record)
    }
}

/// Storage must provide atomic insert-if-absent and durable reads. Values are
/// encrypted archive envelopes. Implementations must bound reads to the
/// supplied limit before collecting response bytes.
#[allow(async_fn_in_trait)]
pub trait LogStore {
    async fn put_if_absent(&self, key: &str, envelope: Vec<u8>) -> Result<(), ArchiveError>;
    async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError>;
    async fn delete(&self, key: &str) -> Result<(), ArchiveError>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ManifestReference {
    pub object: ObjectReference,
    pub sha256: [u8; 32],
    pub complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogSummary {
    pub lines: Vec<String>,
    pub truncated: bool,
}

#[derive(Default)]
struct Line {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    length: usize,
    match_start: Option<usize>,
}

impl Line {
    fn push(&mut self, byte: u8) {
        if self.prefix.len() < MAX_LINE_BYTES {
            self.prefix.push(byte);
        }
        self.length = self.length.saturating_add(1);
        if self.match_start.is_some() {
            return;
        }
        self.suffix.push(byte);
        for word in [b"error".as_slice(), b"failed", b"fatal", b"panic"] {
            if self.suffix.len() < word.len() {
                continue;
            }
            let suffix = &self.suffix[self.suffix.len() - word.len()..];
            if suffix.eq_ignore_ascii_case(word) {
                self.match_start = Some(self.length - word.len());
                if self.length > MAX_LINE_BYTES {
                    self.prefix.clear();
                    self.prefix.extend_from_slice(suffix);
                    self.match_start = Some(0);
                }
                break;
            }
        }
        if self.suffix.len() == 6 {
            self.suffix.remove(0);
        }
    }
}

impl LogSummary {
    /// Select the run-wide signed receipt tail in archive order. The budget
    /// is what remains for the canonical JSON array after sizing every
    /// other field of the signed payload, including the error_tail key.
    pub fn receipt_tail(&self, limit: usize, array_budget: usize) -> Result<Self, ArchiveError> {
        if limit > MAX_SUMMARY_LINES || array_budget < 2 {
            return Err(ArchiveError::Invalid);
        }

        let mut bytes = 2;
        let mut retained = 0;
        for line in self.lines.iter().rev().take(limit) {
            let string_bytes = 2 + line
                .bytes()
                .map(|byte| match byte {
                    b'"' | b'\\' | b'\x08' | b'\x0c' | b'\n' | b'\r' | b'\t' => 2,
                    0..=31 => 6,
                    _ => 1,
                })
                .sum::<usize>();
            bytes += string_bytes + usize::from(retained != 0);
            if bytes > array_budget {
                break;
            }
            retained += 1;
        }
        Ok(Self {
            lines: self.lines[self.lines.len() - retained..].to_vec(),
            truncated: self.truncated || retained < self.lines.len(),
        })
    }
}

/// Feed only already-redacted bytes. Matches ASCII case-insensitive error,
/// failed, fatal and panic substrings in LF-delimited lines. Lines are ordered
/// by LF (or the last bytes on termination), in archive order.
pub struct SummaryCollector {
    limit: usize,
    pending: [Line; 4],
    last_chunk: [u64; 4],
    clock: u64,
    kept: [VecDeque<(u64, String)>; 4],
    truncated: bool,
}

impl SummaryCollector {
    pub fn new(limit: usize) -> Result<Self, ArchiveError> {
        if limit > MAX_SUMMARY_LINES {
            return Err(ArchiveError::Invalid);
        }
        Ok(Self {
            limit,
            pending: Default::default(),
            last_chunk: Default::default(),
            clock: 0,
            kept: Default::default(),
            truncated: false,
        })
    }

    pub fn push(&mut self, stream: Stream, bytes: &[u8]) {
        let stream = stream as usize;
        for &byte in bytes {
            self.clock = self.clock.saturating_add(1);
            self.last_chunk[stream] = self.clock;
            if byte == b'\n' {
                self.end_line(stream);
            } else {
                self.pending[stream].push(byte);
            }
        }
    }

    fn end_line(&mut self, stream: usize) {
        let line = std::mem::take(&mut self.pending[stream]);
        let Some(match_start) = line.match_start else {
            return;
        };
        if self.limit == 0 {
            self.truncated = true;
            return;
        }
        let mut display = String::from_utf8_lossy(&line.prefix);
        if display.len() > MAX_LINE_BYTES {
            // Replacement characters can expand binary data before the match.
            self.truncated = true;
            display = String::from_utf8_lossy(&line.prefix[match_start..]);
        }
        let mut end = display.len().min(MAX_LINE_BYTES);
        while !display.is_char_boundary(end) {
            end -= 1;
        }
        self.truncated |= line.length > line.prefix.len() || end < display.len();
        let kept = &mut self.kept[stream];
        if kept.len() == self.limit {
            kept.pop_front();
            self.truncated = true;
        }
        kept.push_back((
            self.last_chunk[stream],
            display[..end]
                .trim_end_matches('\r')
                .chars()
                .map(|character| {
                    if character.is_control() {
                        ' '
                    } else {
                        character
                    }
                })
                .collect(),
        ));
    }

    pub fn finish(mut self) -> LogSummary {
        for stream in 0..self.pending.len() {
            self.end_line(stream);
        }
        let mut lines: Vec<_> = self.kept.into_iter().flatten().collect();
        lines.sort_unstable_by_key(|(order, _)| *order);
        LogSummary {
            lines: lines.into_iter().map(|(_, line)| line).collect(),
            truncated: self.truncated,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk {
    stream: Stream,
    length: u32,
    digest: [u8; 32],
    object: ObjectReference,
}

struct Pending {
    stream: Stream,
    redacted: Vec<u8>,
}

#[derive(Clone, Copy)]
struct ByteLocation {
    chunk: usize,
    offset: usize,
}

#[derive(Default)]
struct PatternNode {
    edges: BTreeMap<u8, usize>,
    failure: usize,
    depth: usize,
    matched: usize,
}

// A trie with failure links retains only the longest possible secret prefix,
// so ordinary output can be stored immediately even when streams interleave.
fn compile_patterns(secrets: &[Vec<u8>]) -> Vec<PatternNode> {
    let mut nodes = vec![PatternNode::default()];
    for secret in secrets {
        let mut state = 0;
        for &byte in secret {
            state = match nodes[state].edges.get(&byte) {
                Some(&next) => next,
                None => {
                    let next = nodes.len();
                    nodes.push(PatternNode {
                        depth: nodes[state].depth + 1,
                        ..Default::default()
                    });
                    nodes[state].edges.insert(byte, next);
                    next
                }
            };
        }
        nodes[state].matched = secret.len();
    }
    let mut queue: VecDeque<_> = nodes[0].edges.values().copied().collect();
    while let Some(state) = queue.pop_front() {
        for (byte, next) in nodes[state].edges.clone() {
            let failure = next_pattern(&nodes, nodes[state].failure, byte);
            nodes[next].failure = failure;
            nodes[next].matched = nodes[next].matched.max(nodes[failure].matched);
            queue.push_back(next);
        }
    }
    nodes
}

fn next_pattern(nodes: &[PatternNode], mut state: usize, byte: u8) -> usize {
    loop {
        if let Some(&next) = nodes[state].edges.get(&byte) {
            return next;
        }
        if state == 0 {
            return 0;
        }
        state = nodes[state].failure;
    }
}

/// The caller owns a single live lease for this scope and supplies all known
/// secret values before forwarding public output. Each push applies
/// backpressure while archive storage confirms its writes.
pub struct LogWriter<'a, S: LogStore> {
    store: &'a S,
    keys: &'a ArchiveKeyRing,
    scope: RunScope,
    patterns: Vec<PatternNode>,
    states: [usize; 5],
    tails: [VecDeque<ByteLocation>; 5],
    pending: BTreeMap<usize, Pending>,
    chunks: Vec<Option<Chunk>>,
    orphan_keys: Vec<String>,
    summary: Option<SummaryCollector>,
    failed: bool,
    published: bool,
}

impl<'a, S: LogStore> LogWriter<'a, S> {
    pub fn new(
        store: &'a S,
        keys: &'a ArchiveKeyRing,
        scope: RunScope,
        secrets: Vec<Vec<u8>>,
        error_lines: impl Into<Option<usize>>,
    ) -> Result<Self, ArchiveError> {
        scope.binding()?;
        if secrets.len() > MAX_SECRETS
            || secrets.iter().map(Vec::len).sum::<usize>() > MAX_SECRET_SET_BYTES
            || secrets
                .iter()
                .any(|secret| secret.is_empty() || secret.len() > MAX_SECRET_BYTES)
        {
            return Err(ArchiveError::Invalid);
        }
        Ok(Self {
            store,
            keys,
            scope,
            patterns: compile_patterns(&secrets),
            states: [0; 5],
            tails: Default::default(),
            pending: BTreeMap::new(),
            chunks: Vec::new(),
            orphan_keys: Vec::new(),
            summary: Some(SummaryCollector::new(
                error_lines.into().unwrap_or(DEFAULT_ERROR_LINES),
            )?),
            failed: false,
            published: false,
        })
    }

    /// Caller splits output at MAX_CHUNK_BYTES, preserving event order.
    /// Any error prevents producing a complete manifest for this writer.
    pub async fn push(&mut self, stream: Stream, bytes: &[u8]) -> Result<(), ArchiveError> {
        if self.failed || self.published {
            return Err(ArchiveError::Invalid);
        }
        self.failed = true;
        if bytes.is_empty() || bytes.len() > MAX_CHUNK_BYTES || self.chunks.len() == MAX_CHUNKS {
            return Err(ArchiveError::Invalid);
        }
        let chunk = self.chunks.len();
        self.chunks.push(None);
        self.pending.insert(
            chunk,
            Pending {
                stream,
                redacted: bytes.into(),
            },
        );
        if self.patterns.len() > 1 {
            for (offset, &original) in bytes.iter().enumerate() {
                let location = ByteLocation { chunk, offset };
                self.redact_byte(stream as usize, location, original);
                self.redact_byte(COMBINED_STREAM, location, original);
            }
        }
        self.flush().await?;
        self.failed = false;
        Ok(())
    }

    fn redact_byte(&mut self, channel: usize, location: ByteLocation, original: u8) {
        let tail = &mut self.tails[channel];
        let state = &mut self.states[channel];
        tail.push_back(location);
        *state = next_pattern(&self.patterns, *state, original);
        let node = &self.patterns[*state];
        for location in tail.iter().rev().take(node.matched) {
            self.pending.get_mut(&location.chunk).unwrap().redacted[location.offset] = b'*';
        }
        // A leaf cannot be extended. Its failure state preserves
        // overlapping or nested prefixes for the next input byte.
        if node.edges.is_empty() {
            *state = node.failure;
        }
        while tail.len() > self.patterns[*state].depth {
            tail.pop_front();
        }
    }

    async fn flush(&mut self) -> Result<(), ArchiveError> {
        let retain_from = self.tails.each_ref().map(|tail| {
            tail.front()
                .map_or(self.chunks.len(), |location| location.chunk)
        });
        let ready: Vec<_> = self
            .pending
            .iter()
            .filter(|(position, chunk)| {
                **position < retain_from[chunk.stream as usize]
                    && **position < retain_from[COMBINED_STREAM]
            })
            .map(|(&position, _)| position)
            .collect();
        for position in ready {
            let Pending { stream, redacted } = self.pending.remove(&position).unwrap();
            let digest = Sha256::digest(&redacted).into();
            let record = self
                .scope
                .record(&format!("chunk/{position}/{}", stream as u8), digest)?;
            let object = self.put_verified(&record, &redacted).await?;
            self.chunks[position] = Some(Chunk {
                stream,
                length: redacted.len() as u32,
                digest,
                object,
            });
        }
        Ok(())
    }

    async fn put_verified(
        &mut self,
        record: &ArchiveRecord,
        bytes: &[u8],
    ) -> Result<ObjectReference, ArchiveError> {
        let (reference, envelope) = self.keys.seal(record, bytes)?;
        // A write may have succeeded before its response was lost.
        self.orphan_keys.push(reference.key.clone());
        self.store.put_if_absent(&reference.key, envelope).await?;
        if read_object(self.store, self.keys, record, &reference, bytes.len()).await? != bytes {
            return Err(ArchiveError::Integrity);
        }
        Ok(reference)
    }

    /// Mark complete only after the source reached its terminal boundary and
    /// forwarded all public events. Use false to retain an interrupted stream.
    pub async fn finish(
        &mut self,
        complete: bool,
    ) -> Result<(ManifestReference, LogSummary), ArchiveError> {
        if self.failed || self.published {
            return Err(ArchiveError::Invalid);
        }
        self.failed = true;
        // Suppress any trailing prefix of a secret, including on interruption.
        for tail in &mut self.tails {
            for location in tail.drain(..) {
                self.pending.get_mut(&location.chunk).unwrap().redacted[location.offset] = b'*';
            }
        }
        self.flush().await?;
        let chunks = std::mem::take(&mut self.chunks);
        let mut summary = self.summary.take().unwrap();
        for (position, chunk) in chunks.iter().enumerate() {
            let chunk = chunk.as_ref().ok_or(ArchiveError::Integrity)?;
            let bytes = read_chunk(self.store, self.keys, &self.scope, position, chunk).await?;
            summary.push(chunk.stream, &bytes);
        }
        let bytes = encode_manifest(&self.scope, complete, &chunks)?;
        let sha256 = Sha256::digest(&bytes).into();
        let record = self.scope.record("manifest", sha256)?;
        let object = self.put_verified(&record, &bytes).await?;
        self.published = true;
        self.orphan_keys.clear();
        Ok((
            ManifestReference {
                object,
                sha256,
                complete,
            },
            summary.finish(),
        ))
    }

    /// Cleanup requires exclusive ownership of an abandoned run and a
    /// durable check that none of these objects belongs to a retained
    /// manifest. Failed deletions remain tracked for retry.
    pub async fn cleanup_abandoned(
        &mut self,
        mut can_delete: impl FnMut(&RunScope, &str) -> bool,
    ) -> Result<(), LogError> {
        if self.published {
            return Err(LogError::Denied);
        }
        self.failed = true;
        while let Some(key) = self.orphan_keys.last() {
            if !can_delete(&self.scope, key) {
                return Err(LogError::Denied);
            }
            self.store.delete(key).await?;
            self.orphan_keys.pop();
        }
        Ok(())
    }

    /// Candidate keys to retain in the owning run journal for crash recovery.
    pub fn orphan_candidates(&self) -> &[String] {
        &self.orphan_keys
    }
}

async fn read_object(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    record: &ArchiveRecord,
    reference: &ObjectReference,
    limit: usize,
) -> Result<Vec<u8>, ArchiveError> {
    let key = keys.read_key(reference)?;
    if key.object_reference(&record.binding(key.version)?) != *reference {
        return Err(ArchiveError::Integrity);
    }
    let envelope = store.get(&reference.key, limit + crate::OVERHEAD).await?;
    if envelope.len() > limit + crate::OVERHEAD {
        return Err(ArchiveError::Integrity);
    }
    key.open(record, reference, &envelope)
}

async fn read_chunk(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    scope: &RunScope,
    position: usize,
    chunk: &Chunk,
) -> Result<Vec<u8>, ArchiveError> {
    let record = scope.record(
        &format!("chunk/{position}/{}", chunk.stream as u8),
        chunk.digest,
    )?;
    let bytes = read_object(store, keys, &record, &chunk.object, chunk.length as usize).await?;
    if bytes.len() != chunk.length as usize {
        return Err(ArchiveError::Integrity);
    }
    Ok(bytes)
}

/// Store one bounded chunk from the authenticated, redacting host.
pub async fn write_redacted_chunk(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    scope: &RunScope,
    position: usize,
    stream: Stream,
    bytes: &[u8],
) -> Result<Chunk, ArchiveError> {
    if position >= MAX_CHUNKS || bytes.is_empty() || bytes.len() > MAX_CHUNK_BYTES {
        return Err(ArchiveError::Invalid);
    }
    let digest = Sha256::digest(bytes).into();
    let record = scope.record(&format!("chunk/{position}/{}", stream as u8), digest)?;
    Ok(Chunk {
        stream,
        length: bytes.len() as u32,
        digest,
        object: put_verified(store, keys, &record, bytes).await?,
    })
}

/// Finalize the durable ordered descriptors after authenticating every chunk.
pub async fn finish_redacted(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    scope: &RunScope,
    complete: bool,
    chunks: Vec<Chunk>,
    summary_limit: usize,
) -> Result<(ManifestReference, LogSummary), ArchiveError> {
    if chunks.len() > MAX_CHUNKS {
        return Err(ArchiveError::Invalid);
    }
    let mut summary = SummaryCollector::new(summary_limit)?;
    {
        let reads = stream::iter(chunks.iter().enumerate())
            .map(|(position, chunk)| async move {
                if chunk.length == 0 || chunk.length as usize > MAX_CHUNK_BYTES {
                    return Err(ArchiveError::Invalid);
                }
                let bytes = read_chunk(store, keys, scope, position, chunk).await?;
                Ok((chunk.stream, bytes))
            })
            .buffered(CHUNK_READ_WINDOW);
        futures_util::pin_mut!(reads);
        while let Some(result) = reads.next().await {
            let (stream, bytes) = result?;
            summary.push(stream, &bytes);
        }
    }
    let chunks = chunks.into_iter().map(Some).collect::<Vec<_>>();
    let bytes = encode_manifest(scope, complete, &chunks)?;
    let sha256 = Sha256::digest(&bytes).into();
    let record = scope.record("manifest", sha256)?;
    let object = put_verified(store, keys, &record, &bytes).await?;
    Ok((
        ManifestReference {
            object,
            sha256,
            complete,
        },
        summary.finish(),
    ))
}

async fn put_verified(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    record: &ArchiveRecord,
    bytes: &[u8],
) -> Result<ObjectReference, ArchiveError> {
    let (reference, envelope) = keys.seal(record, bytes)?;
    store.put_if_absent(&reference.key, envelope).await?;
    if read_object(store, keys, record, &reference, bytes.len()).await? != bytes {
        return Err(ArchiveError::Integrity);
    }
    Ok(reference)
}

fn encode_manifest(
    scope: &RunScope,
    complete: bool,
    chunks: &[Option<Chunk>],
) -> Result<Vec<u8>, ArchiveError> {
    let mut bytes = vec![MANIFEST_VERSION, u8::from(complete)];
    bytes.extend_from_slice(&scope.binding()?);
    for chunk in chunks {
        let chunk = chunk.as_ref().ok_or(ArchiveError::Integrity)?;
        bytes.push(chunk.stream as u8);
        bytes.extend_from_slice(&chunk.length.to_be_bytes());
        bytes.extend_from_slice(&chunk.digest);
        bytes.extend_from_slice(&chunk.object.key_version.to_be_bytes());
        let key = chunk
            .object
            .key
            .strip_prefix("v1/")
            .ok_or(ArchiveError::Integrity)?;
        bytes.extend_from_slice(&hex::decode(key).map_err(|_| ArchiveError::Integrity)?);
    }
    Ok(bytes)
}

/// Authorized archive reads depend only on the persisted run pointer, scope
/// and trusted policy. The visitor receives individually authenticated chunks
/// in global order and may stop on error. Its output is provisional until the
/// whole manifest has been verified and this function returns successfully.
pub async fn read_log(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    scope: &RunScope,
    reference: &ManifestReference,
    now: u64,
    authorized: impl FnOnce(&RunScope) -> bool,
    visit: impl FnMut(Stream, &[u8]) -> Result<(), ArchiveError>,
) -> Result<(), LogError> {
    read_log_page(
        store,
        keys,
        scope,
        reference,
        now,
        0..MAX_CHUNKS,
        authorized,
        visit,
    )
    .await
    .map(|_| ())
}

/// Read only the selected authenticated chunk positions.
#[allow(clippy::too_many_arguments)]
pub async fn read_log_page(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    scope: &RunScope,
    reference: &ManifestReference,
    now: u64,
    range: std::ops::Range<usize>,
    authorized: impl FnOnce(&RunScope) -> bool,
    mut visit: impl FnMut(Stream, &[u8]) -> Result<(), ArchiveError>,
) -> Result<Option<usize>, LogError> {
    if now >= scope.retain_until || !authorized(scope) {
        return Err(LogError::Denied);
    }
    let record = scope.record("manifest", reference.sha256)?;
    let manifest = read_object(store, keys, &record, &reference.object, crate::MAX_PAYLOAD).await?;
    let mut header = vec![MANIFEST_VERSION, u8::from(reference.complete)];
    header.extend_from_slice(&scope.binding()?);
    let entries = manifest
        .strip_prefix(header.as_slice())
        .ok_or(ArchiveError::Integrity)?;
    if entries.len() % ENTRY_BYTES != 0 || entries.len() / ENTRY_BYTES > MAX_CHUNKS {
        return Err(ArchiveError::Integrity.into());
    }
    let next = (range.end < entries.len() / ENTRY_BYTES).then_some(range.end);
    let reads = stream::iter(
        entries
            .chunks_exact(ENTRY_BYTES)
            .enumerate()
            .skip(range.start)
            .take(range.len()),
    )
    .map(|(position, entry)| async move {
        let stream = Stream::try_from(entry[0])?;
        let length = u32::from_be_bytes(entry[1..5].try_into().unwrap());
        if length == 0 || length as usize > MAX_CHUNK_BYTES {
            return Err(ArchiveError::Integrity);
        }
        let chunk = Chunk {
            stream,
            length,
            digest: entry[5..37].try_into().unwrap(),
            object: ObjectReference {
                key_version: u32::from_be_bytes(entry[37..41].try_into().unwrap()),
                key: format!("v1/{}", hex::encode(&entry[41..])),
            },
        };
        let bytes = read_chunk(store, keys, scope, position, &chunk).await?;
        Ok((stream, bytes))
    })
    .buffered(CHUNK_READ_WINDOW);
    let mut reads = std::pin::pin!(reads);
    while let Some(result) = reads.next().await {
        let (stream, bytes) = result?;
        visit(stream, &bytes)?;
    }
    Ok(next)
}

/// Success is possible only for a complete, fully verified archive.
pub async fn verify_complete(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    scope: &RunScope,
    reference: &ManifestReference,
    now: u64,
    authorized: impl FnOnce(&RunScope) -> bool,
) -> Result<(), LogError> {
    if !reference.complete {
        return Err(ArchiveError::Invalid.into());
    }
    read_log(
        store,
        keys,
        scope,
        reference,
        now,
        authorized,
        |_, _| Ok(()),
    )
    .await
}

/// Evidence of an authenticated manifest and all of its ordered chunks.
#[derive(Debug)]
pub struct VerifiedLog {
    scope: RunScope,
    reference: ManifestReference,
    summary_limit: usize,
    summary: LogSummary,
}

impl VerifiedLog {
    pub fn scope(&self) -> &RunScope {
        &self.scope
    }

    pub fn reference(&self) -> &ManifestReference {
        &self.reference
    }

    pub fn summary_limit(&self) -> usize {
        self.summary_limit
    }

    pub fn summary(&self) -> &LogSummary {
        &self.summary
    }
}

/// Verify and summarize an archive using only its authenticated, redacted bytes.
pub async fn verify_log(
    store: &impl LogStore,
    keys: &ArchiveKeyRing,
    scope: &RunScope,
    reference: &ManifestReference,
    now: u64,
    summary_limit: usize,
    authorized: impl FnOnce(&RunScope) -> bool,
) -> Result<VerifiedLog, LogError> {
    let mut collector = SummaryCollector::new(summary_limit)?;
    read_log(
        store,
        keys,
        scope,
        reference,
        now,
        authorized,
        |stream, bytes| {
            collector.push(stream, bytes);
            Ok(())
        },
    )
    .await?;
    Ok(VerifiedLog {
        scope: scope.clone(),
        reference: reference.clone(),
        summary_limit,
        summary: collector.finish(),
    })
}
