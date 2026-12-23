use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use axum::{Router, body::Body, http::HeaderMap};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig,
    SignatureScheme,
    client::danger::HandshakeSignatureValid,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tixology_identity::{
    CredentialMechanism, FederatedEvidence, Verified, spiffe_principal, spiffe_trust_domain,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

const MAX_TRUST_DOMAINS: usize = 16;
const MAX_ANCHORS_PER_DOMAIN: usize = 16;
const REQUEST_WINDOW: i64 = 60;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    server_cert: PathBuf,
    server_key: PathBuf,
    trust_domains: BTreeMap<String, PathBuf>,
}

pub(crate) struct Listener {
    socket: TcpListener,
    acceptor: TlsAcceptor,
}

impl Listener {
    pub(crate) async fn new(json: &str, loopback_only: bool) -> Result<Self, Error> {
        let config: Config = serde_json::from_str(json)?;
        if loopback_only && !config.listen.ip().is_loopback() {
            return Err("local CI archive requires a loopback X.509 listener".into());
        }
        if !(1..=MAX_TRUST_DOMAINS).contains(&config.trust_domains.len()) {
            return Err("X.509 requires between 1 and 16 SPIFFE trust domains".into());
        }
        let mut domains = BTreeMap::new();
        let mut subjects = Vec::new();
        for (domain, bundle) in config.trust_domains {
            if spiffe_trust_domain(&format!("spiffe://{domain}"))? != domain {
                return Err("invalid X.509 SPIFFE trust domain".into());
            }
            let mut roots = RootCertStore::empty();
            for certificate in CertificateDer::pem_file_iter(bundle)? {
                if roots.len() >= MAX_ANCHORS_PER_DOMAIN {
                    return Err("too many X.509 trust anchors in a domain".into());
                }
                roots.add(certificate?)?;
            }
            subjects.extend(roots.subjects());
            domains.insert(
                domain,
                WebPkiClientVerifier::builder(Arc::new(roots)).build()?,
            );
        }
        let signatures = domains.values().next().unwrap().clone();
        let verifier = Arc::new(SpiffeVerifier {
            domains,
            subjects,
            signatures,
        });
        let certificate =
            CertificateDer::pem_file_iter(config.server_cert)?.collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(config.server_key)?;
        let mut tls = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certificate, key)?;
        // Each connection presents and proves possession of a currently trusted peer certificate.
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.send_tls13_tickets = 0;
        let socket = TcpListener::bind(config.listen).await?;
        Ok(Self {
            socket,
            acceptor: TlsAcceptor::from(Arc::new(tls)),
        })
    }

    pub(crate) fn address(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn serve(mut self, app: Router) -> std::io::Result<()> {
        loop {
            let (socket, address) = axum::serve::Listener::accept(&mut self.socket).await;
            let acceptor = self.acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(Ok(socket)) =
                    tokio::time::timeout(Duration::from_secs(10), acceptor.accept(socket)).await
                else {
                    return;
                };
                let Some(peer) = socket
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(peer_evidence)
                else {
                    return;
                };
                let service =
                    service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
                        request.extensions_mut().insert(peer.clone());
                        request
                            .extensions_mut()
                            .insert(axum::extract::ConnectInfo(address));
                        app.clone().oneshot(request.map(Body::new))
                    });
                let _ = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .serve_connection(TokioIo::new(socket), service)
                    .with_upgrades()
                    .await;
            });
        }
    }
}

#[derive(Debug)]
struct SpiffeVerifier {
    domains: BTreeMap<String, Arc<dyn ClientCertVerifier>>,
    subjects: Vec<DistinguishedName>,
    signatures: Arc<dyn ClientCertVerifier>,
}

impl ClientCertVerifier for SpiffeVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.subjects
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let Some((id, _)) = leaf_identity(leaf) else {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        };
        let domain = spiffe_trust_domain(id)
            .map_err(|_| CertificateError::ApplicationVerificationFailure)?;
        let trusted = self
            .domains
            .get(domain)
            .ok_or(CertificateError::UnknownIssuer)?;
        trusted.verify_client_cert(leaf, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures
            .verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signatures
            .verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_verify_schemes()
    }
}

fn leaf_identity<'a>(certificate: &'a CertificateDer<'_>) -> Option<(&'a str, i64)> {
    let (trailing, certificate) = parse_x509_certificate(certificate.as_ref()).ok()?;
    let constraints = certificate.basic_constraints().ok()??;
    if !trailing.is_empty() || constraints.value.ca {
        return None;
    }
    let usage = certificate.key_usage().ok()??;
    if !usage.critical
        || !usage.value.digital_signature()
        || usage.value.key_cert_sign()
        || usage.value.crl_sign()
    {
        return None;
    }
    if let Some(usage) = certificate.extended_key_usage().ok()?
        && !(usage.value.client_auth && usage.value.server_auth)
    {
        return None;
    }
    let san = certificate.subject_alternative_name().ok()??;
    if certificate.subject().iter().next().is_none() && !san.critical {
        return None;
    }
    let mut uris = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        });
    let id = uris.next()?;
    if uris.next().is_some() || !id.strip_prefix("spiffe://")?.contains('/') {
        return None;
    }
    spiffe_trust_domain(id).ok()?;
    Some((id, certificate.validity().not_after.timestamp()))
}

// Only the listener creates this extension after a completed mTLS handshake.
#[derive(Clone)]
pub(crate) struct Peer {
    id: Arc<str>,
    expires_at: i64,
}

fn peer_evidence(chain: &[CertificateDer<'_>]) -> Option<Peer> {
    let (leaf, intermediates) = chain.split_first()?;
    let (id, mut expires_at) = leaf_identity(leaf)?;
    for cert in intermediates {
        let (_, certificate) = parse_x509_certificate(cert.as_ref()).ok()?;
        expires_at = expires_at.min(certificate.validity().not_after.timestamp());
    }
    Some(Peer {
        id: Arc::from(id),
        expires_at,
    })
}

impl Peer {
    pub(crate) fn authenticate(
        &self,
        project: &str,
        headers: &HeaderMap,
        now: i64,
        read_only: bool,
    ) -> Option<Verified> {
        if now >= self.expires_at {
            return None;
        }
        let principal = spiffe_principal(&self.id, project).ok()?;
        let (event_id, valid_until) = if read_only {
            (String::new(), self.expires_at - 1)
        } else {
            let mutation_id = headers.get("tixology-mutation-id")?.to_str().ok()?;
            if mutation_id.is_empty()
                || mutation_id.len() > 128
                || !mutation_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                return None;
            }
            let issued_at = headers.get("tixology-issued-at")?.to_str().ok()?;
            if issued_at.is_empty() || !issued_at.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let issued_at = issued_at.parse::<i64>().ok()?;
            if issued_at.abs_diff(now) > REQUEST_WINDOW as u64 {
                return None;
            }
            let mut hash = Sha256::new();
            hash.update(b"tixology/x509-mutation/v1");
            for field in [principal.as_str(), project, mutation_id] {
                hash.update((field.len() as u64).to_be_bytes());
                hash.update(field.as_bytes());
            }
            (
                format!("x509:{}", hex::encode(hash.finalize())),
                issued_at.checked_add(REQUEST_WINDOW)?,
            )
        };
        Some(Verified {
            principal,
            event_id,
            valid_until,
            mechanism: CredentialMechanism::X509Svid,
            credential_expires_at: Some(self.expires_at),
            jwt_expires_at: None,
            evidence: Some(FederatedEvidence::Spiffe {
                id: self.id.to_string(),
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, IsCa, KeyPair, KeyUsagePurpose, SanType};

    #[test]
    fn spiffe_leaf_requires_explicit_non_ca_basic_constraints() {
        let key = KeyPair::generate().unwrap();
        let id = "spiffe://example.org/workload";
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = vec![SanType::URI(id.try_into().unwrap())];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

        let missing = params.self_signed(&key).unwrap();
        assert!(leaf_identity(missing.der()).is_none());

        params.is_ca = IsCa::ExplicitNoCa;
        let explicit = params.self_signed(&key).unwrap();
        assert_eq!(leaf_identity(explicit.der()).map(|(id, _)| id), Some(id));
    }
}

#[cfg(test)]
mod loopback;
