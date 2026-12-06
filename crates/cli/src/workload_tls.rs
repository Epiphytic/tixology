use crate::{
    CliError, canonical_origin, execution_trace::recovery_event, failure, input_error,
    recovery_budget,
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
};
use spiffe::{
    WorkloadApiClient, WorkloadApiError,
    transport::{GrpcStatusCode, TransportError},
};
use std::{
    error::Error,
    io,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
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
        let mut roots = RootCertStore::empty();
        let http_roots = if let Some(path) = ca {
            if !path.is_absolute() {
                return Err(input_error("server_ca must be an absolute PEM file path"));
            }
            let mut server_certs = Vec::new();
            for cert in root_certificates(path)? {
                server_certs.push(Certificate::from_der(&cert).to_owned());
                roots.add(cert).map_err(failure)?;
            }
            Some(RootCerts::new_with_certs(&server_certs))
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            None
        };
        fetch_workload(
            "spiffe_x509",
            async |client| client.fetch_x509_context().await,
            |context| Self::from_context(context, expected, id, roots, http_roots),
        )
    }

    fn from_context(
        context: spiffe::X509Context,
        origin: &str,
        id: &str,
        roots: RootCertStore,
        http_roots: Option<RootCerts>,
    ) -> Result<Self> {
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
        if let Some(roots) = http_roots {
            http = http.root_certs(roots);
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
            origin: origin.to_owned(),
            http: http.build(),
            socket: Arc::new(socket),
        })
    }
}

/// Only fetch credential material here. Application requests have their own
/// replay rules and run only after the fetched credential has been checked.
pub(crate) fn fetch_workload<T, U>(
    operation: &'static str,
    fetch: impl AsyncFn(WorkloadApiClient) -> std::result::Result<T, WorkloadApiError>,
    accept: impl FnOnce(T) -> Result<U>,
) -> Result<U> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failure)?;
    let started = Instant::now();
    let mut recovery = None;
    let mut delay = Duration::from_millis(20);
    loop {
        let attempt = recovery_budget::with_attempt(recovery.map(|(end, _)| end), |end| {
            let now = Instant::now();
            let limit = now + Duration::from_secs(5);
            let limit = end.map_or(limit, |end| end.min(limit));
            (limit > now).then(|| {
                runtime.block_on(async {
                    tokio::time::timeout_at(limit.into(), async {
                        let client = WorkloadApiClient::connect_env().await?;
                        fetch(client).await
                    })
                    .await
                })
            })
        });
        let (reason, retryable, error) = match attempt {
            Some(Ok(Ok(value))) => {
                let accepted = accept(value);
                if accepted.is_err() {
                    recovery_event(
                        operation,
                        "provider_rejected",
                        started.elapsed(),
                        "permanent",
                    );
                } else if let Some((_, reason)) = recovery {
                    recovery_event(operation, reason, started.elapsed(), "recovered");
                }
                return accepted;
            }
            Some(Ok(Err(error))) => workload_error(error),
            Some(Err(_)) | None => ("deadline", true, failure("Workload API deadline exceeded")),
        };
        if !retryable {
            recovery_event(operation, reason, started.elapsed(), "permanent");
            return Err(error);
        }
        let end =
            recovery.map_or_else(|| recovery_budget::deadline(Instant::now()), |(end, _)| end);
        if Instant::now() < end {
            recovery_event(operation, reason, started.elapsed(), "retry");
            std::thread::sleep(delay.min(end.saturating_duration_since(Instant::now())));
        }
        if Instant::now() >= end {
            recovery_event(operation, reason, started.elapsed(), "exhausted");
            return Err(error);
        }
        recovery = Some((end, reason));
        delay = (delay * 2).min(Duration::from_millis(250));
    }
}

fn workload_error(error: WorkloadApiError) -> (&'static str, bool, CliError) {
    use WorkloadApiError::*;
    match error {
        Transport(TransportError::Status(status)) => {
            let code = status.code();
            let (reason, retryable) = match code {
                GrpcStatusCode::Unavailable => ("server_unavailable", true),
                GrpcStatusCode::DeadlineExceeded => ("deadline", true),
                GrpcStatusCode::PermissionDenied | GrpcStatusCode::Unauthenticated => {
                    ("authority_ended", false)
                }
                _ => ("provider_rejected", false),
            };
            // Remote diagnostic text can contain credential material.
            (
                reason,
                retryable,
                failure(format!("Workload API gRPC status {code}")),
            )
        }
        Transport(TransportError::Connect(error)) => {
            let mut cause = error.source();
            while let Some(error) = cause {
                if let Some(error) = error.downcast_ref::<io::Error>() {
                    match error.kind() {
                        io::ErrorKind::PermissionDenied
                        | io::ErrorKind::InvalidInput
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::Unsupported => {
                            return (
                                "provider_config",
                                false,
                                input_error(format!("Workload API socket: {}", error.kind())),
                            );
                        }
                        io::ErrorKind::TimedOut => {
                            return (
                                "deadline",
                                true,
                                failure("Workload API connection timed out"),
                            );
                        }
                        kind => {
                            return (
                                "connect",
                                true,
                                failure(format!(
                                    "could not connect to Workload API socket: {kind}"
                                )),
                            );
                        }
                    }
                }
                cause = error.source();
            }
            (
                "connect",
                true,
                failure("could not connect to Workload API socket"),
            )
        }
        PermissionDenied(_) => (
            "authority_ended",
            false,
            failure("Workload API permission denied"),
        ),
        NoIdentityIssued => (
            "authority_ended",
            false,
            failure("Workload API issued no identity for this workload"),
        ),
        NotUnicodeEndpointSocket(_) => (
            "provider_config",
            false,
            input_error("SPIFFE_ENDPOINT_SOCKET must be valid UTF-8"),
        ),
        MissingEndpointSocket
        | Endpoint(_)
        | Transport(TransportError::UnsupportedEndpointTransport { .. }) => {
            ("provider_config", false, input_error(error))
        }
        EmptyResponse => ("provider_rejected", false, failure(error)),
        MissingRequiredField { .. } | InvalidResponseField { .. } => {
            ("protocol", false, failure(error))
        }
        JwtSvid(_) => (
            "provider_rejected",
            false,
            failure("Workload API returned an invalid JWT-SVID"),
        ),
        X509Svid(_) | X509Bundle(_) => (
            "provider_rejected",
            false,
            failure("Workload API returned an invalid X.509-SVID or trust bundle"),
        ),
        _ => ("protocol", false, failure("invalid Workload API response")),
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
