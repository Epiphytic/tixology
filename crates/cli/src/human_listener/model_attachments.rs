use super::*;

const MAX_ATTACHMENT_BYTES: usize = 4096;
const MAX_ATTACHMENTS: usize = 4;
// JSON escapes ASCII controls as six bytes. Bound the final envelope independently
// from caller-supplied plain input and preserve the existing stdout limit.
pub(super) const MAX_MODEL_ENVELOPE: usize =
    6 * (MAX_INPUT as usize + MAX_ATTACHMENTS * MAX_ATTACHMENT_BYTES) + 4096;

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Selection {
    attachment: String,
    digest: String,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct SelectionList {
    attachments: Vec<Selection>,
}

fn verify_text<'a>(value: &'a Value, selected: &Selection) -> crate::Result<&'a str> {
    let text = value["text"]
        .as_str()
        .ok_or_else(|| why("attachment is not valid UTF-8 text"))?;
    if text.len() > MAX_ATTACHMENT_BYTES
        || value["attachment"] != selected.attachment
        || value["digest"] != selected.digest
        || hex::encode(sha2::Sha256::digest(text.as_bytes())) != selected.digest
    {
        return Err(why(
            "attachment delivery did not match the approved content",
        ));
    }
    Ok(text)
}

pub(super) fn advertised(prompt: &Value) -> crate::Result<bool> {
    match prompt.get("attachment_model_version") {
        None => Ok(false),
        Some(version) if version == 1 => Ok(true),
        _ => Err(why("unsupported model attachment delivery version")),
    }
}

pub(super) fn deliver(
    origin: &str,
    secret: &str,
    conversation_route: &str,
    delivery: &Value,
    prompt: &str,
) -> crate::Result<String> {
    let list = format!("{conversation_route}/attachment-model/list");
    let read = format!("{conversation_route}/attachment-model/read");
    let selected: SelectionList =
        serde_json::from_value(signed_post(origin, secret, &list, delivery)?)?;
    if selected.attachments.is_empty() {
        return Ok(prompt.into());
    }
    if selected.attachments.len() > MAX_ATTACHMENTS {
        return Err(why("too many approved attachments"));
    }
    let mut data = Vec::with_capacity(selected.attachments.len());
    for item in &selected.attachments {
        let request = json!({"attachment":item.attachment,"delivery":delivery});
        let value = signed_post(origin, secret, &read, &request)?;
        data.push(json!({"attachment":item.attachment,"digest":item.digest,"text":verify_text(&value,item)?}));
    }
    let checked: SelectionList =
        serde_json::from_value(signed_post(origin, secret, &list, delivery)?)?;
    if checked != selected {
        return Err(why("attachment permissions changed during delivery"));
    }
    render(prompt, data)
}

fn render(prompt: &str, data: Vec<Value>) -> crate::Result<String> {
    let envelope = serde_json::to_string(&json!({
        "version":1,
        "prompt":prompt,
        "untrusted_attachments":data,
    }))?;
    if envelope.len() > MAX_MODEL_ENVELOPE {
        return Err(why("attachment envelope exceeds the coding input limit"));
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_compatible_capability_enables_attachment_reads() {
        assert!(!advertised(&json!({"text":"old host"})).unwrap());
        assert!(advertised(&json!({"attachment_model_version":1})).unwrap());
        assert!(advertised(&json!({"attachment_model_version":null})).is_err());
    }

    #[test]
    fn fully_escaped_model_input_has_a_separate_bound() {
        let attachments: Vec<_> = (0..MAX_ATTACHMENTS)
            .map(|index| {
                json!({"attachment":format!("file-{index}"),"digest":"a".repeat(64),
                "text":"\0".repeat(MAX_ATTACHMENT_BYTES)})
            })
            .collect();
        let output = render(&"\0".repeat(MAX_INPUT as usize), attachments).unwrap();
        assert!(output.len() as u64 > MAX_INPUT);
        assert!(output.len() <= MAX_MODEL_ENVELOPE);
        assert_eq!(
            serde_json::from_str::<Value>(&output).unwrap()["version"],
            1
        );
    }

    #[test]
    fn changed_attachment_never_reaches_the_adapter() {
        let selected = Selection {
            attachment: "example".into(),
            digest: hex::encode(sha2::Sha256::digest(b"safe")),
        };
        let mut value = json!({"attachment":"example","digest":selected.digest,"text":"safe"});
        assert_eq!(verify_text(&value, &selected).unwrap(), "safe");
        value["text"] = json!("changed");
        assert!(verify_text(&value, &selected).is_err());
    }
}
