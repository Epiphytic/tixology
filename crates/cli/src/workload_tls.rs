use crate::{CliError, canonical_origin, failure, input_error};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
};
use std::{path::Path, sync::Arc, time::Duration};
use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig};

type Result<T> = std::result::Result<T, CliError>;

pub(crate) struct Transport {
    pub origin: String,
    pub id: String,
    pub http: TlsConfig,
    pub socket: Arc<ClientConfig>,
}

impl Transport {
    pub fn fetch(
        origin: &str,
        selected: Option<&str>,
        id: &str,
        ca: Option<&Path>,
    ) -> Result<Self> {
        let (expected, url) = canonical_origin(origin).map_err(input_error)?;
        if url.scheme() != "https" {
            return Err(input_error("X.509-SVID requires HTTPS"));
        }
        if selected.and_then(|s| canonical_origin(s).ok()).map(|s| s.0) != Some(expected) {
            return Err(input_error("credential profile origin mismatch"));
        }
        tixology_identity::spiffe_trust_domain(id).map_err(input_error)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(failure)?;
        let context = runtime
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    spiffe::WorkloadApiClient::connect_env()
                        .await?
                        .fetch_x509_context()
                        .await
                })
                .await
            })
            .map_err(|_| failure("Workload API timed out"))?
            .map_err(|_| failure("could not obtain X.509-SVID"))?;
        let mut candidates = context
            .svids()
            .iter()
            .filter(|s| s.spiffe_id().to_string() == id);
        let svid = candidates
            .next()
            .ok_or_else(|| input_error("requested workload identity was not issued"))?;
        if candidates.next().is_some() {
            return Err(input_error("ambiguous X.509 workload identity"));
        }
        let chain: Vec<_> = svid
            .cert_chain()
            .iter()
            .map(|c| CertificateDer::from(c.as_bytes().to_owned()))
            .collect();
        let certs: Vec<_> = chain
            .iter()
            .map(|c| Certificate::from_der(c).to_owned())
            .collect();
        let private = svid.private_key().as_bytes();
        use base64::Engine;
        use zeroize::Zeroizing;
        let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(private));
        let pem = Zeroizing::new(format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            encoded.as_str()
        ));
        let key = PrivateKey::from_pem(pem.as_bytes()).map_err(failure)?;
        let mut http =
            TlsConfig::builder().client_cert(Some(ClientCert::new_with_certs(&certs, key)));
        let mut roots = RootCertStore::empty();
        if let Some(path) = ca {
            if !path.is_absolute() {
                return Err(input_error("server_ca must be an absolute PEM file path"));
            }
            let mut server_certs = Vec::new();
            for cert in root_certificates(path)? {
                server_certs.push(Certificate::from_der(&cert).to_owned());
                roots.add(cert).map_err(failure)?;
            }
            if roots.is_empty() {
                return Err(input_error("empty server CA bundle"));
            }
            http = http.root_certs(RootCerts::new_with_certs(&server_certs));
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let socket =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(failure)?
                .with_root_certificates(roots)
                .with_client_auth_cert(chain, PrivatePkcs8KeyDer::from(private.to_vec()).into())
                .map_err(failure)?;
        Ok(Self {
            id: id.to_owned(),
            origin: expected.to_owned(),
            http: http.build(),
            socket: Arc::new(socket),
        })
    }
}

pub(crate) fn root_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(failure)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(failure)?;
    if certs.is_empty() {
        return Err(input_error("empty CA bundle"));
    }
    Ok(certs)
}
