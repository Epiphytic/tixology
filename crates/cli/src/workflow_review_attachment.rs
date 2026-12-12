use super::{CliError, MAX_PATCH_BYTES, Method, Request, failure, lower_hex};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(super) fn download(
    artifact: &Value,
    route: &str,
    mut fetch: impl FnMut(Request) -> Result<Value, CliError>,
) -> Result<Vec<u8>, CliError> {
    const PART_BYTES: usize = 16 * 1024;
    const MAX_BYTES: usize = 32 * PART_BYTES;
    let invalid = || failure("invalid workflow artifact attachment");
    let manifest = &artifact["attachment"];
    let size = manifest["bytes"]
        .as_u64()
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (MAX_PATCH_BYTES + 1..=MAX_BYTES).contains(size))
        .ok_or_else(invalid)?;
    let hashes = manifest["chunks"].as_array().ok_or_else(invalid)?;
    if artifact["bytes"] != size
        || artifact["sha256"] != manifest["sha256"]
        || manifest["format"] != "tixologyWorkflowArtifactV1"
        || hashes.len() != size.div_ceil(PART_BYTES)
        || !hashes
            .iter()
            .all(|hash| hash.as_str().is_some_and(|hash| lower_hex(hash, 64)))
    {
        return Err(invalid());
    }
    let mut patch = Vec::with_capacity(size);
    for (index, hash) in hashes.iter().enumerate() {
        let request = Request::new(Method::GET, format!("{route}/parts/{index}"), None);
        let part = fetch(request)?;
        let count = PART_BYTES.min(size - patch.len());
        let data = part["data"]
            .as_str()
            .filter(|data| part["part"] == index && lower_hex(data, count * 2))
            .ok_or_else(invalid)?;
        let raw = hex::decode(data).map_err(|_| invalid())?;
        if format!("{:x}", Sha256::digest(&raw)) != *hash {
            return Err(invalid());
        }
        patch.extend(raw);
    }
    if patch.contains(&0)
        || std::str::from_utf8(&patch).is_err()
        || format!("{:x}", Sha256::digest(&patch)) != artifact["sha256"]
    {
        return Err(invalid());
    }
    Ok(patch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn download_requires_exact_part_order_and_bytes() {
        let patch = vec![b'a'; MAX_PATCH_BYTES + 1];
        let chunks: Vec<_> = patch.chunks(16 * 1024).collect();
        let sha = format!("{:x}", Sha256::digest(&patch));
        let artifact = json!({
            "bytes": patch.len(), "sha256": sha,
            "attachment": {
                "format": "tixologyWorkflowArtifactV1", "bytes": patch.len(), "sha256": sha,
                "chunks": chunks.iter().map(|chunk| format!("{:x}", Sha256::digest(chunk))).collect::<Vec<_>>(),
            }
        });
        let routes = std::cell::Cell::new(0);
        let result = download(&artifact, "/artifact", |_| {
            let index = routes.get();
            routes.set(index + 1);
            Ok(json!({"part": index, "data": hex::encode(chunks[index])}))
        });
        assert_eq!(result.unwrap(), patch);
        assert_eq!(routes.get(), 3);

        assert!(
            download(&artifact, "/artifact", |_| {
                Ok(json!({"part": 1, "data": hex::encode(chunks[0])}))
            })
            .is_err()
        );
        assert!(
            download(&artifact, "/artifact", |_| {
                Ok(json!({"part": 0, "data": hex::encode(vec![b'b'; chunks[0].len()])}))
            })
            .is_err()
        );
    }
}
