use super::*;
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};
use std::{fmt, result::Result};

pub(super) const FORMAT: &str = "execution-brief-v1";
const MAX_BYTES: usize = 512 * 1024;
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

#[derive(Deserialize, PartialEq, Serialize)]
pub(super) enum Format {
    #[serde(rename = "execution-brief-v1")]
    V1,
}

pub(super) fn check(
    envelope: &Value,
    project: &str,
    ticket: &str,
    generation: &Value,
    revision: &Value,
) -> Output<()> {
    let payload = &envelope["payload"];
    if envelope.as_object().is_none_or(|row| row.len() != 2)
        || payload["format"] != FORMAT
        || payload["project"] != project
        || payload["task"]["id"] != ticket
        || payload["generation"] != *generation
        || generation.as_str().is_none_or(|value| {
            value.len() != 64
                || !value
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
        || payload["revision"] != *revision
        || revision.as_u64().is_none_or(|value| value == 0)
        || payload["input_revisions"]["pinned"] != *revision
    {
        return Err(failure("execution brief differs from the signed claim"));
    }
    let objects = ["task", "progress", "policy", "input_revisions"];
    let arrays = ["rules", "references", "dependencies", "pending_changes"];
    let fields = ["workflow", "state", "review", "blockers", "verification"];
    let policy_arrays = ["requirements", "conflicts", "missing_permissions"];
    if objects.iter().any(|key| !payload[*key].is_object())
        || arrays.iter().any(|key| !payload[*key].is_array())
        || fields.iter().any(|key| payload.get(*key).is_none())
        || payload["task"].get("document").is_none()
        || !payload["policy"]["ready"].is_boolean()
        || policy_arrays
            .iter()
            .any(|key| !payload["policy"][*key].is_array())
    {
        return Err(failure("execution brief payload is incomplete"));
    }
    let mut payload = payload.clone();
    payload.sort_all_objects();
    let canonical = serde_json::to_vec(&payload).map_err(failure)?;
    if canonical.len() > MAX_BYTES
        || envelope["sha256"] != format!("{:x}", Sha256::digest(&canonical))
    {
        return Err(failure("execution brief digest or size is invalid"));
    }
    Ok(())
}

pub(super) fn decode(bytes: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice::<Strict>(bytes).map(|result| result.0)
}

// Check the signed transport before a JSON map can discard duplicate keys.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Self)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with unique keys and safe integers")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Value, E> {
        if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&v) {
            return Err(E::custom("unsafe execution brief JSON number"));
        }
        Ok(json!(v))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Value, E> {
        self.visit_i64(i64::try_from(v).map_err(E::custom)?)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Strict(value)) = sequence.next_element()? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = serde_json::Map::new();
        while let Some((key, Strict(value))) = map.next_entry()? {
            if fields.insert(key, value).is_some() {
                return Err(A::Error::custom("duplicate execution brief JSON key"));
            }
        }
        Ok(Value::Object(fields))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_brief_rejects_duplicate_keys_invalid_unicode_and_unsafe_numbers() {
        for input in [
            br#"{"payload":{"revision":1,"revision":1}}"#.as_slice(),
            br#"{"revision":9007199254740992}"#,
            br#"{"revision":1.0}"#,
            br#"{"task":"\uD800"}"#,
        ] {
            assert!(decode(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn execution_brief_accepts_any_canonical_document_and_rejects_an_omitted_document() {
        let generation = json!("a".repeat(64));
        let revision = json!(1);
        let mut payload = json!({
            "format": FORMAT, "project":"fixture", "generation":generation, "revision":revision,
            "task":{"id":"ticket","title":"An assignment"}, "progress":{}, "rules":[],
            "policy":{"ready":true,"requirements":[],"conflicts":[],"missing_permissions":[]},
            "input_revisions":{"pinned":1}, "references":[], "dependencies":[], "pending_changes":[],
            "workflow":null, "state":null, "review":"pending", "blockers":null, "verification":null,
        });
        let validate = |mut payload: Value| {
            payload.sort_all_objects();
            let canonical = serde_json::to_vec(&payload).unwrap();
            let envelope = json!({
                "sha256": format!("{:x}", Sha256::digest(&canonical)), "payload":payload,
            });
            check(&envelope, "fixture", "ticket", &generation, &revision)
        };
        assert!(validate(payload.clone()).is_err());
        for document in [
            Value::Null,
            json!({}),
            json!([1]),
            json!("work"),
            json!(false),
            json!(1),
        ] {
            payload["task"]["document"] = document.clone();
            assert!(validate(payload.clone()).is_ok(), "{document}");
        }
    }

    #[test]
    fn execution_brief_rejects_a_complete_digest_over_an_incomplete_payload() {
        let generation = json!("a".repeat(64));
        let revision = json!(1);
        let mut payload = json!({
            "format":FORMAT, "project":"fixture", "task":{"id":"ticket"}, "generation":generation,
            "revision":revision, "input_revisions":{"pinned":1},
        });
        payload.sort_all_objects();
        let envelope = json!({
            "sha256":format!("{:x}", Sha256::digest(payload.to_string())), "payload":payload,
        });
        assert!(check(&envelope, "fixture", "ticket", &generation, &revision).is_err());
    }
}
