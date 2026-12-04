use crate::{Error, framed_hash};

fn is_uri_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
}

pub(crate) fn valid_trust_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 255
        && domain
            .bytes()
            .all(|byte| !byte.is_ascii_uppercase() && is_uri_character(byte))
}

/// Return the trust domain of a canonical SPIFFE ID without URI normalization.
pub fn spiffe_trust_domain(id: &str) -> Result<&str, Error> {
    if id.len() > 2048 {
        return Err(Error::SpiffeId);
    }
    let authority_and_path = id.strip_prefix("spiffe://").ok_or(Error::SpiffeId)?;
    let (domain, path) = authority_and_path
        .split_once('/')
        .map_or((authority_and_path, None), |(domain, path)| {
            (domain, Some(path))
        });
    if !valid_trust_domain(domain)
        || path.is_some_and(|path| {
            path.split('/').any(|segment| {
                segment.is_empty()
                    || matches!(segment, "." | "..")
                    || !segment.bytes().all(is_uri_character)
            })
        })
    {
        return Err(Error::SpiffeId);
    }
    Ok(domain)
}

/// Derive a project-local principal shared by the JWT and X.509 SVID formats.
pub fn spiffe_principal(id: &str, project: &str) -> Result<String, Error> {
    let domain = spiffe_trust_domain(id)?;
    if id.len() == "spiffe://".len() + domain.len() {
        return Err(Error::SpiffeId);
    }
    Ok(framed_hash(
        "spiffe",
        b"tixology/spiffe-principal/v1",
        &[id, project],
    ))
}
