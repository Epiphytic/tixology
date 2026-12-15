/// Callers must remove structured secret-provider output and known credential
/// values before capture. This also filters common credential presentations in
/// otherwise unstructured prompt text.
pub fn redact_credentials(prompt: &str) -> String {
    let mut text = String::with_capacity(prompt.len());
    let mut key_block = false;
    let mut block_indent = None;
    for line in prompt.split_inclusive('\n') {
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        if let Some(parent_indent) = block_indent {
            if line.trim().is_empty() || indent > parent_indent {
                continue;
            }
            block_indent = None;
        }
        let lower = line.to_ascii_lowercase();
        let key_start = lower.contains("-----begin ") && lower.contains("private key");
        let key_end = lower.contains("-----end ") && lower.contains("private key");
        if key_start {
            key_block = true;
            text.push_str("[REDACTED]");
            if line.ends_with('\n') {
                text.push('\n');
            }
        }
        if key_block {
            if key_end {
                key_block = false;
            }
            continue;
        }

        // YAML block scalars put the value on subsequent indented lines.
        if let Some((label, value)) = lower.trim_start().split_once(':')
            && credential_label(label.trim_matches([' ', '\t', '\'', '"']))
            && matches!(value.trim().chars().next(), Some('|' | '>') | None)
        {
            block_indent = Some(indent);
        }

        let credential = lower.match_indices([':', '=']).any(|(index, _)| {
            let label = lower[..index]
                .trim_end_matches([' ', '\t', '"', '\''])
                .rsplit(|character: char| {
                    !character.is_ascii_alphanumeric() && character != '_' && character != '-'
                })
                .next()
                .unwrap_or_default();
            credential_label(label)
        }) || lower.contains("bearer ")
            || lower.split_whitespace().any(|word| {
                matches!(
                    word.trim_matches(['"', '\'', '[', ']', ',', '(', ')']),
                    "--password"
                        | "--passwd"
                        | "--token"
                        | "--secret"
                        | "--api-key"
                        | "--lease-token"
                )
            })
            || lower.match_indices("://").any(|(index, _)| {
                let authority = lower[index + 3..]
                    .split(['/', '?', '#', ' ', '\t', '\n'])
                    .next()
                    .unwrap_or_default();
                authority.contains('@')
            })
            || line
                .split(|character: char| {
                    !character.is_ascii_alphanumeric() && !matches!(character, '.' | '-' | '_')
                })
                .any(credential_token);
        if credential {
            text.push_str("[REDACTED]");
            if line.ends_with('\n') {
                text.push('\n');
            }
        } else {
            text.push_str(line);
        }
    }
    text
}

fn credential_label(label: &str) -> bool {
    matches!(
        label,
        "authorization"
            | "proxy-authorization"
            | "password"
            | "passwd"
            | "secret"
            | "token"
            | "apikey"
            | "cookie"
            | "set-cookie"
            | "secret_provider_output"
            | "secret-provider-output"
    ) || [
        "_token",
        "-token",
        "_secret",
        "-secret",
        "_password",
        "-password",
        "_key",
        "-key",
    ]
    .iter()
    .any(|suffix| label.ends_with(suffix))
}

fn credential_token(token: &str) -> bool {
    let length = token.len();
    (length >= 50 && token.starts_with("nsec1"))
        || (length >= 40 && token.starts_with("eyJ") && token.matches('.').count() == 2)
        || (length >= 24
            && [
                "ghp_",
                "gho_",
                "ghu_",
                "ghs_",
                "ghr_",
                "github_pat_",
                "sk-",
                "xoxb-",
                "xoxp-",
            ]
            .iter()
            .any(|prefix| token.starts_with(prefix)))
        || (length == 20
            && (token.starts_with("AKIA") || token.starts_with("ASIA"))
            && token
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()))
}
