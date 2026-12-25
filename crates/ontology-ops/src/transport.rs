//! Revision-bound committed RDF part transport and verification matching
//! `deploy/cloudflare/repository_ontology_transport.py`.

use std::{collections::BTreeMap, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::{is_valid_sha256, run_with_deadline, sha256_hex},
    publish::{
        HISTORY_DEST, MAX_RAW_BYTES, decode_history_manifest, manifest_source, reconstruct,
        shard_source,
    },
};

pub const PROFILE: &str = "tix-rdf-committed-parts-v1";
pub const HISTORY_PROFILE: &str = "tixology-repository-history-proofs-v1";
pub const STAGE_ROUTE: &str = "/imports/rdf-stage";
pub const CHECKSUM_ROUTE: &str = "/imports/rdf-stage/checksum";
pub const PART_ROUTE: &str = "/imports/rdf-stage/checksum/part";
pub const MAX_PARTS: usize = 1280;
pub const MAX_VERSION: i64 = i64::MAX;
pub const MAX_HISTORY_MANIFEST_BYTES: usize = 16 * 1024;

pub fn committed_parts_sha(parts: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"TIXRDFCP1");
    hasher.update((parts.len() as u32).to_be_bytes());
    for part in parts {
        if let Ok(raw) = hex::decode(part) {
            hasher.update(raw);
        }
    }
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preflight {
    pub manifest: String,
    pub sizes: Vec<(u32, u32)>,
    pub sha256: String,
    pub raw_sha256: String,
}

/// Validate and decode a `tix import turtle --preflight` JSON response against `raw`.
pub fn parse_preflight_response(stdout: &[u8], raw: &[u8]) -> OntologyResult<Preflight> {
    let result: Value = serde_json::from_slice(stdout)?;
    let raw_sha = sha256_hex(raw);
    if result.get("raw_sha256").and_then(Value::as_str) != Some(raw_sha.as_str()) {
        return Err(OntologyOpsError::new(
            "invalid_preflight",
            "CLI preflight did not identify the requested ontology bytes",
        ));
    }
    let encoded = result
        .get("manifest")
        .and_then(Value::as_str)
        .ok_or_else(|| OntologyOpsError::new("invalid_preflight", "missing manifest"))?;
    if encoded.len() > 2 * (16 + 40 * MAX_PARTS) {
        return Err(OntologyOpsError::new(
            "invalid_preflight",
            "invalid staged RDF preflight manifest",
        ));
    }
    let wire = hex::decode(encoded)
        .map_err(|_| OntologyOpsError::new("invalid_preflight", "manifest is not valid hex"))?;
    if wire.len() < 16 || &wire[..12] != b"TIXRDF11\0\0\0\0" {
        return Err(OntologyOpsError::new(
            "invalid_preflight",
            "invalid staged RDF preflight manifest header",
        ));
    }
    let count = u32::from_be_bytes([wire[12], wire[13], wire[14], wire[15]]) as usize;
    if count > MAX_PARTS || wire.len() != 16 + 40 * count {
        return Err(OntologyOpsError::new(
            "invalid_preflight",
            "invalid staged RDF preflight part count",
        ));
    }
    let mut sizes = Vec::with_capacity(count);
    let mut parts = Vec::with_capacity(count);
    for idx in 0..count {
        let off = 16 + idx * 40;
        let size = u32::from_be_bytes([wire[off], wire[off + 1], wire[off + 2], wire[off + 3]]);
        let stmts =
            u32::from_be_bytes([wire[off + 4], wire[off + 5], wire[off + 6], wire[off + 7]]);
        if size == 0 || size > 49_152 || stmts == 0 || stmts > 256 {
            return Err(OntologyOpsError::new(
                "invalid_preflight",
                "invalid staged RDF preflight part bounds",
            ));
        }
        sizes.push((size, stmts));
        parts.push(hex::encode(&wire[off + 8..off + 40]));
    }
    let sha = committed_parts_sha(&parts);
    Ok(Preflight {
        manifest: encoded.to_owned(),
        sizes,
        sha256: sha,
        raw_sha256: raw_sha,
    })
}

/// Abstract signed Tix HTTP transport for RDF stage checksum/part calls.
pub trait SignedTransport {
    fn request(&mut self, method: &str, route: &str, body: Option<&Value>)
    -> OntologyResult<Value>;
}

pub struct SubprocessSignedClient {
    cli: Vec<String>,
}

impl SubprocessSignedClient {
    pub fn new(cli: Vec<String>) -> Self {
        Self { cli }
    }
}

impl SignedTransport for SubprocessSignedClient {
    fn request(
        &mut self,
        method: &str,
        route: &str,
        body: Option<&Value>,
    ) -> OntologyResult<Value> {
        let mut args: Vec<String> = self.cli[1..].to_vec();
        args.extend(["request".into(), method.into(), route.into()]);
        let data = if let Some(b) = body {
            args.push("--json".into());
            args.push("-".into());
            Some(serde_json::to_vec(b)?)
        } else {
            None
        };
        let out = run_with_deadline(
            &self.cli[0],
            &args,
            None,
            None,
            data.as_deref(),
            Duration::from_secs(30),
        )?;
        if out.timed_out {
            return Err(OntologyOpsError::new(
                "timeout",
                "signed Tix request timed out",
            ));
        }
        if out.status != 0 {
            if route == CHECKSUM_ROUTE && String::from_utf8_lossy(&out.stderr).contains("HTTP 404")
            {
                return Err(OntologyOpsError::source_not_found(
                    "committed RDF source not found or not visible",
                ));
            }
            return Err(OntologyOpsError::new(
                "subprocess_failed",
                "signed Tix request failed",
            ));
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedSource {
    pub destination: String,
    pub source: String,
    pub version: i64,
    pub sha256: String,
    pub parts: Vec<String>,
}

pub struct SignedSource<'a> {
    transport: &'a mut dyn SignedTransport,
    destination: String,
    source: String,
    negotiated: bool,
}

impl<'a> SignedSource<'a> {
    pub fn new(transport: &'a mut dyn SignedTransport, destination: &str, source: &str) -> Self {
        Self {
            transport,
            destination: destination.to_owned(),
            source: source.to_owned(),
            negotiated: false,
        }
    }

    pub fn check(&mut self, version: Option<i64>) -> OntologyResult<CommittedSource> {
        if let Some(v) = version
            && !(1..=MAX_VERSION).contains(&v)
        {
            return Err(OntologyOpsError::new(
                "invalid_input",
                "invalid requested RDF source version",
            ));
        }
        if !self.negotiated {
            let caps = self.transport.request("GET", STAGE_ROUTE, None)?;
            let cap = caps
                .get("source_checksum")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    OntologyOpsError::new(
                        "unsupported_profile",
                        "server does not advertise the committed RDF checksum profile",
                    )
                })?;
            if cap.get("profile").and_then(Value::as_str) != Some(PROFILE)
                || cap.get("scope").and_then(Value::as_str) != Some("whole-project-read")
                || cap.get("route").and_then(Value::as_str) != Some(CHECKSUM_ROUTE)
                || cap.get("part_route").and_then(Value::as_str) != Some(PART_ROUTE)
            {
                return Err(OntologyOpsError::new(
                    "unsupported_profile",
                    "server does not advertise the committed RDF checksum profile",
                ));
            }
            self.negotiated = true;
        }
        let mut selector = json!({
            "destination": self.destination,
            "source": self.source,
        });
        if let Some(v) = version {
            selector["version"] = json!(v);
        }
        let result = self
            .transport
            .request("POST", CHECKSUM_ROUTE, Some(&selector))?;
        if result.get("destination").and_then(Value::as_str) != Some(self.destination.as_str())
            || result.get("source").and_then(Value::as_str) != Some(self.source.as_str())
            || result.get("profile").and_then(Value::as_str) != Some(PROFILE)
            || version.is_some_and(|v| result.get("version").and_then(Value::as_i64) != Some(v))
        {
            return Err(OntologyOpsError::new(
                "binding_mismatch",
                "committed RDF checksum binding mismatch",
            ));
        }
        let ver = result
            .get("version")
            .and_then(Value::as_i64)
            .filter(|v| (1..=MAX_VERSION).contains(v))
            .ok_or_else(|| {
                OntologyOpsError::new("binding_mismatch", "invalid committed RDF version")
            })?;
        if result.get("state").and_then(Value::as_str) != Some("verified") {
            return Err(OntologyOpsError::new(
                "unverified",
                "committed RDF revision is unverified",
            ));
        }
        let raw_parts = result
            .get("parts")
            .and_then(Value::as_array)
            .ok_or_else(|| OntologyOpsError::new("invalid_parts", "missing parts list"))?;
        if raw_parts.len() > MAX_PARTS {
            return Err(OntologyOpsError::new(
                "invalid_parts",
                "too many committed RDF parts",
            ));
        }
        let mut parts = Vec::with_capacity(raw_parts.len());
        for p in raw_parts {
            let s = p
                .as_str()
                .filter(|s| is_valid_sha256(s))
                .ok_or_else(|| OntologyOpsError::new("invalid_parts", "invalid part digest"))?;
            parts.push(s.to_owned());
        }
        let expected_sha = result
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|s| is_valid_sha256(s))
            .ok_or_else(|| OntologyOpsError::new("invalid_parts", "invalid combined digest"))?;
        let actual = committed_parts_sha(&parts);
        if expected_sha != actual {
            return Err(OntologyOpsError::new(
                "digest_mismatch",
                "committed RDF checksum commitment mismatch",
            ));
        }
        Ok(CommittedSource {
            destination: self.destination.clone(),
            source: self.source.clone(),
            version: ver,
            sha256: actual,
            parts,
        })
    }

    pub fn download(
        &mut self,
        proof: &CommittedSource,
        cached: &BTreeMap<String, Vec<u8>>,
        limit: usize,
    ) -> OntologyResult<Vec<u8>> {
        if proof.destination != self.destination || proof.source != self.source {
            return Err(OntologyOpsError::new(
                "binding_mismatch",
                "committed RDF proof belongs to a different binding",
            ));
        }
        let mut out = Vec::new();
        for (idx, digest) in proof.parts.iter().enumerate() {
            let raw = if let Some(hit) = cached.get(digest) {
                hit.clone()
            } else {
                let selector = json!({
                    "destination": self.destination,
                    "source": self.source,
                    "version": proof.version,
                    "part": idx,
                });
                let result = self
                    .transport
                    .request("POST", PART_ROUTE, Some(&selector))?;
                if result.get("destination").and_then(Value::as_str)
                    != Some(self.destination.as_str())
                    || result.get("source").and_then(Value::as_str) != Some(self.source.as_str())
                    || result.get("version").and_then(Value::as_i64) != Some(proof.version)
                    || result.get("part").and_then(Value::as_u64) != Some(idx as u64)
                    || result.get("sha256").and_then(Value::as_str) != Some(digest.as_str())
                {
                    return Err(OntologyOpsError::new(
                        "binding_mismatch",
                        "committed RDF part binding mismatch",
                    ));
                }
                result
                    .get("turtle")
                    .and_then(Value::as_str)
                    .ok_or_else(|| OntologyOpsError::new("invalid_parts", "missing part turtle"))?
                    .as_bytes()
                    .to_vec()
            };
            if sha256_hex(&raw) != *digest {
                return Err(OntologyOpsError::new(
                    "digest_mismatch",
                    "committed RDF part digest mismatch",
                ));
            }
            if out.len().saturating_add(raw.len()) > limit {
                return Err(OntologyOpsError::new(
                    "size_limit",
                    "committed RDF payload exceeds the repository size limit",
                ));
            }
            out.extend_from_slice(&raw);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedHistory {
    pub version: i64,
    pub sha256: String,
    pub members: Vec<CommittedSource>,
    pub manifest: Option<Vec<u8>>,
}

pub struct SignedHistory<'a> {
    transport: &'a mut dyn SignedTransport,
    source: String,
}

impl<'a> SignedHistory<'a> {
    pub fn new(transport: &'a mut dyn SignedTransport, source: &str) -> Self {
        Self {
            transport,
            source: source.to_owned(),
        }
    }

    fn available(&mut self, name: &str) -> OntologyResult<Option<CommittedSource>> {
        let mut src = SignedSource::new(self.transport, HISTORY_DEST, name);
        match src.check(None) {
            Ok(proof) => Ok(Some(proof)),
            Err(err) if err.code == "source_not_found" => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn check(
        &mut self,
        known_manifest: Option<&[u8]>,
        manifest_preflight: Option<&Preflight>,
    ) -> OntologyResult<CommittedHistory> {
        let source_name = self.source.clone();
        let direct = self.available(&source_name)?;
        let manifest_name = manifest_source(&source_name);
        let manifest = self.available(&manifest_name)?;
        if direct.is_some() && manifest.is_some() {
            return Err(OntologyOpsError::new(
                "invalid_history",
                "both direct and manifest history sources exist",
            ));
        }
        let (members, raw_manifest) = if let Some(d) = direct {
            (vec![d], None)
        } else {
            let Some(m) = manifest else {
                return Err(OntologyOpsError::source_not_found(
                    "history snapshot not found or not visible",
                ));
            };
            if m.parts.len() != 1 {
                return Err(OntologyOpsError::new(
                    "invalid_history",
                    "invalid history manifest transport",
                ));
            }
            let raw = if let Some(pf) = manifest_preflight {
                let bytes = known_manifest.ok_or_else(|| {
                    OntologyOpsError::new("invalid_history", "missing known manifest")
                })?;
                if bytes.len() > MAX_HISTORY_MANIFEST_BYTES
                    || sha256_hex(bytes) != pf.raw_sha256
                    || m.sha256 != pf.sha256
                {
                    return Err(OntologyOpsError::new(
                        "digest_mismatch",
                        "immutable history manifest checksum differs from the publication plan",
                    ));
                }
                bytes.to_vec()
            } else {
                let mut cache = BTreeMap::new();
                if let Some(bytes) = known_manifest
                    && !bytes.is_empty()
                {
                    cache.insert(sha256_hex(bytes), bytes.to_vec());
                }
                let m_name = m.source.clone();
                let mut src = SignedSource::new(self.transport, HISTORY_DEST, &m_name);
                src.download(&m, &cache, MAX_HISTORY_MANIFEST_BYTES)?
            };
            let (_total, _graph_sha, shards) = decode_history_manifest(&self.source, &raw)?;
            let mut list = vec![m];
            for (digest, _) in shards {
                let s_name = shard_source(&digest);
                let Some(part) = self.available(&s_name)? else {
                    return Err(OntologyOpsError::source_not_found(
                        "history snapshot incomplete for this identity: missing shard",
                    ));
                };
                list.push(part);
            }
            (list, Some(raw))
        };
        let wire_items: Vec<Value> = members
            .iter()
            .map(|p| json!([p.source, p.version, p.sha256]))
            .collect();
        let wire = serde_json::to_vec(&wire_items)?;
        let mut combined_in = Vec::with_capacity(HISTORY_PROFILE.len() + 1 + wire.len());
        combined_in.extend_from_slice(HISTORY_PROFILE.as_bytes());
        combined_in.push(b'\n');
        combined_in.extend_from_slice(&wire);
        let combined = sha256_hex(&combined_in);
        Ok(CommittedHistory {
            version: members[0].version,
            sha256: combined,
            members,
            manifest: raw_manifest,
        })
    }

    pub fn download(&mut self, proof: &CommittedHistory) -> OntologyResult<Vec<u8>> {
        let Some(manifest_bytes) = &proof.manifest else {
            let mut src = SignedSource::new(self.transport, HISTORY_DEST, &self.source);
            return src.download(&proof.members[0], &BTreeMap::new(), MAX_RAW_BYTES);
        };
        let by_name: BTreeMap<String, CommittedSource> = proof.members[1..]
            .iter()
            .map(|m| (m.source.clone(), m.clone()))
            .collect();
        let mut remaining = MAX_RAW_BYTES;
        reconstruct(&self.source, manifest_bytes, |name| {
            let part = by_name.get(name).ok_or_else(|| {
                OntologyOpsError::source_not_found("missing history shard member")
            })?;
            let mut src = SignedSource::new(self.transport, HISTORY_DEST, name);
            let raw = src.download(part, &BTreeMap::new(), remaining)?;
            remaining = remaining.saturating_sub(raw.len());
            Ok(raw)
        })
    }
}
