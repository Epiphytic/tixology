use std::{
    fs,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Extension, Router,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use rcgen::{
    CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, RootCertStore,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use tempfile::{Builder, NamedTempFile};
use tixology_identity::{CredentialMechanism, FederatedEvidence, spiffe_principal};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use super::{Listener, Peer};

const TRUST_DOMAIN: &str = "loopback.test";
const PROJECT: &str = "mtls-test";
const EXPECTED_ID: &str = "spiffe://loopback.test/workload";
const PRIMARY_HOST: &str = "primary.loopback.test";
const ALTERNATE_HOST: &str = "alternate.loopback.test";
const PRIMARY_ROUTE: &str = "/identity";
const ALTERNATE_ROUTE: &str = "/alternate/identity";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
enum Credential {
    Valid,
    Missing,
    Untrusted,
    Expired,
    Future,
    WrongDomain,
    WrongWorkload,
}

#[derive(Debug, PartialEq, Eq)]
enum Rejection {
    Alert(AlertDescription),
    ServerName,
}

type Reply = Result<(u16, String), Rejection>;

type Authority = CertifiedIssuer<'static, KeyPair>;

struct Fixture {
    address: SocketAddr,
    directory: PathBuf,
    key: PathBuf,
    roots: Arc<RootCertStore>,
    issuer: Authority,
}

impl Fixture {
    fn run<T>(scenario: impl AsyncFnOnce(&Self) -> T) -> T {
        let mut builder = Builder::new();
        builder.prefix("spiffe-loopback-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let directory = builder.tempdir().unwrap();
        let mut key_file = NamedTempFile::new_in(directory.path()).unwrap();
        let runtime = runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // The runtime owns the listener and connection tasks. It drops before the files,
        // including during an unwind from the scenario.
        let result = runtime.block_on(async {
            let root = root_authority("Trusted Test Root");
            let issuer = Authority::signed_by(
                ca_params("Intermediate"),
                KeyPair::generate().unwrap(),
                &root,
            )
            .unwrap();
            let server_key = KeyPair::generate().unwrap();
            let server_params =
                CertificateParams::new([PRIMARY_HOST.to_string(), ALTERNATE_HOST.to_string()])
                    .unwrap();
            let server = server_params.signed_by(&server_key, &issuer).unwrap();
            let server_cert = directory.path().join("server.pem");
            fs::write(&server_cert, server.pem() + &issuer.pem()).unwrap();
            key_file
                .write_all(server_key.serialize_pem().as_bytes())
                .unwrap();
            let bundle = directory.path().join("root.pem");
            fs::write(&bundle, root.pem()).unwrap();

            let config = serde_json::json!({
                "listen": SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                "server_cert": server_cert,
                "server_key": key_file.path(),
                "trust_domains": { TRUST_DOMAIN: bundle }
            });
            let listener = Listener::new(&config.to_string(), true).await.unwrap();
            let address = listener.address().unwrap();
            let app = Router::new()
                .route(PRIMARY_ROUTE, get(identity))
                .route(ALTERNATE_ROUTE, get(identity));
            tokio::spawn(listener.serve(app));

            let mut roots = RootCertStore::empty();
            roots.add(root.der().clone()).unwrap();
            let fixture = Self {
                address,
                directory: directory.path().to_owned(),
                key: key_file.path().to_owned(),
                roots: Arc::new(roots),
                issuer,
            };
            scenario(&fixture).await
        });
        drop(runtime);
        key_file.close().expect("remove the temporary server key");
        directory
            .close()
            .expect("remove the temporary credentials directory");
        result
    }

    fn client(&self, credential: Credential) -> TlsConnector {
        let builder = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(self.roots.clone());
        let config = match credential {
            Credential::Missing => builder.with_no_client_auth(),
            _ => {
                let key = KeyPair::generate().unwrap();
                let id = match credential {
                    Credential::WrongDomain => "spiffe://other.test/workload",
                    Credential::WrongWorkload => "spiffe://loopback.test/other-workload",
                    _ => EXPECTED_ID,
                };
                let mut params = CertificateParams::default();
                params
                    .subject_alt_names
                    .push(SanType::URI(id.try_into().unwrap()));
                params.is_ca = IsCa::ExplicitNoCa;
                params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
                // These fixed windows keep the cases deterministic through 2089.
                let (start, end) = match credential {
                    Credential::Expired => (1990, 2000),
                    Credential::Future => (2090, 2100),
                    _ => (2020, 2090),
                };
                params.not_before = date_time_ymd(start, 1, 1);
                params.not_after = date_time_ymd(end, 1, 1);
                let rogue;
                let issuer = if matches!(credential, Credential::Untrusted) {
                    rogue = root_authority("Untrusted Test Root");
                    &rogue
                } else {
                    &self.issuer
                };
                let leaf = params.signed_by(&key, issuer).unwrap();
                builder
                    .with_client_auth_cert(
                        vec![leaf.der().clone(), issuer.der().clone()],
                        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                    )
                    .unwrap()
            }
        };
        TlsConnector::from(Arc::new(config))
    }

    async fn request(
        &self,
        credential: Credential,
        server_name: &str,
        host: &str,
        route: &str,
        identity_header: Option<&str>,
    ) -> Reply {
        let mut request = format!("GET {route} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        if let Some(id) = identity_header {
            request.push_str(&format!("X-SPIFFE-ID: {id}\r\n"));
        }
        request.push_str("\r\n");
        let result = timeout(IO_TIMEOUT, async {
            let socket = tokio::net::TcpStream::connect(self.address).await?;
            let name = ServerName::try_from(server_name.to_string()).unwrap();
            let mut tls = self.client(credential).connect(name, socket).await?;
            tls.write_all(request.as_bytes()).await?;
            tls.flush().await?;
            let mut response = String::new();
            // In TLS 1.3 the server can reject the client after connect() succeeds.
            tls.read_to_string(&mut response).await?;
            Ok::<_, io::Error>(response)
        })
        .await
        .expect("loopback request timed out");

        match result {
            Ok(response) => {
                let (head, body) = response.split_once("\r\n\r\n").expect("HTTP response");
                let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
                Ok((status, body.to_owned()))
            }
            Err(error) => match error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<rustls::Error>())
            {
                Some(rustls::Error::AlertReceived(alert)) => Err(Rejection::Alert(*alert)),
                Some(rustls::Error::InvalidCertificate(
                    CertificateError::NotValidForName
                    | CertificateError::NotValidForNameContext { .. },
                )) => Err(Rejection::ServerName),
                other => panic!(
                    "unexpected loopback failure for {credential:?}: {:?} {other:?}",
                    error.kind()
                ),
            },
        }
    }
}

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params
}

fn root_authority(name: &str) -> Authority {
    Authority::self_signed(ca_params(name), KeyPair::generate().unwrap()).unwrap()
}

async fn identity(peer: Option<Extension<Peer>>, headers: HeaderMap) -> (StatusCode, String) {
    let Some(Extension(peer)) = peer else {
        return (StatusCode::UNAUTHORIZED, String::new());
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let Some(verified) = peer.authenticate(PROJECT, &headers, now, true) else {
        return (StatusCode::FORBIDDEN, String::new());
    };
    match verified.evidence {
        Some(FederatedEvidence::Spiffe { id })
            if verified.mechanism == CredentialMechanism::X509Svid
                && verified.principal == spiffe_principal(EXPECTED_ID, PROJECT).unwrap() =>
        {
            (StatusCode::OK, id)
        }
        _ => (StatusCode::FORBIDDEN, String::new()),
    }
}

fn assert_alert(credential: Credential, alert: AlertDescription) {
    Fixture::run(async |fixture| {
        assert_eq!(
            fixture
                .request(credential, PRIMARY_HOST, PRIMARY_HOST, PRIMARY_ROUTE, None)
                .await,
            Err(Rejection::Alert(alert))
        );
    });
}

#[test]
fn application_receives_verified_peer_identity() {
    Fixture::run(async |fixture| {
        assert!(fixture.address.ip().is_loopback());
        assert_ne!(fixture.address.port(), 0);
        assert_eq!(
            fixture
                .request(
                    Credential::Valid,
                    PRIMARY_HOST,
                    PRIMARY_HOST,
                    PRIMARY_ROUTE,
                    Some("spiffe://loopback.test/header-value"),
                )
                .await,
            Ok((200, EXPECTED_ID.into()))
        );
    });
}

#[test]
fn missing_client_certificate_is_rejected() {
    assert_alert(Credential::Missing, AlertDescription::CertificateRequired);
}

#[test]
fn untrusted_issuer_is_rejected() {
    assert_alert(Credential::Untrusted, AlertDescription::UnknownCA);
}

#[test]
fn expired_certificate_is_rejected() {
    assert_alert(Credential::Expired, AlertDescription::CertificateExpired);
}

#[test]
fn not_yet_valid_certificate_is_rejected() {
    assert_alert(Credential::Future, AlertDescription::CertificateExpired);
}

#[test]
fn unconfigured_uri_trust_domain_is_rejected() {
    assert_alert(Credential::WrongDomain, AlertDescription::UnknownCA);
}

#[test]
fn wrong_workload_in_trusted_domain_is_rejected_at_application() {
    Fixture::run(async |fixture| {
        assert_eq!(
            fixture
                .request(
                    Credential::WrongWorkload,
                    PRIMARY_HOST,
                    PRIMARY_HOST,
                    PRIMARY_ROUTE,
                    Some(EXPECTED_ID),
                )
                .await,
            Ok((403, String::new()))
        );
    });
}

#[test]
fn alternate_hostnames_and_routes_require_verified_peer() {
    Fixture::run(async |fixture| {
        for server_name in [PRIMARY_HOST, ALTERNATE_HOST] {
            for host in [PRIMARY_HOST, ALTERNATE_HOST] {
                for route in [PRIMARY_ROUTE, ALTERNATE_ROUTE] {
                    assert_eq!(
                        fixture
                            .request(Credential::Valid, server_name, host, route, None)
                            .await,
                        Ok((200, EXPECTED_ID.into())),
                        "{server_name} {host} {route}"
                    );
                    assert_eq!(
                        fixture
                            .request(
                                Credential::Missing,
                                server_name,
                                host,
                                route,
                                Some(EXPECTED_ID)
                            )
                            .await,
                        Err(Rejection::Alert(AlertDescription::CertificateRequired)),
                        "{server_name} {host} {route}"
                    );
                }
            }
        }
    });
}

#[test]
fn client_checks_the_server_hostname() {
    Fixture::run(async |fixture| {
        assert_eq!(
            fixture
                .request(
                    Credential::Valid,
                    "wrong.loopback.test",
                    PRIMARY_HOST,
                    PRIMARY_ROUTE,
                    None,
                )
                .await,
            Err(Rejection::ServerName)
        );
    });
}

fn resources(fixture: &Fixture) -> (SocketAddr, PathBuf, PathBuf) {
    assert!(fixture.directory.is_dir());
    assert!(fixture.key.is_file());
    assert!(TcpStream::connect_timeout(&fixture.address, IO_TIMEOUT).is_ok());
    (
        fixture.address,
        fixture.directory.clone(),
        fixture.key.clone(),
    )
}

fn assert_cleaned((address, directory, key): (SocketAddr, PathBuf, PathBuf)) {
    assert!(!key.try_exists().unwrap(), "server key still exists");
    assert!(
        !directory.try_exists().unwrap(),
        "credential directory still exists"
    );
    assert_eq!(
        TcpStream::connect_timeout(&address, IO_TIMEOUT)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::ConnectionRefused,
        "listener still running or its shutdown could not be verified"
    );
}

#[test]
fn cleans_up_after_success() {
    let allocated = Fixture::run(async |fixture| {
        assert_eq!(
            fixture
                .request(
                    Credential::Valid,
                    PRIMARY_HOST,
                    PRIMARY_HOST,
                    PRIMARY_ROUTE,
                    None
                )
                .await,
            Ok((200, EXPECTED_ID.into()))
        );
        resources(fixture)
    });
    assert_cleaned(allocated);
}

#[cfg(unix)]
#[test]
fn temporary_credentials_have_private_permissions() {
    use std::os::unix::fs::PermissionsExt;

    Fixture::run(async |fixture| {
        for path in [&fixture.directory, &fixture.key] {
            let mode = fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "temporary credentials must be private");
        }
    });
}

#[test]
fn cleans_up_after_a_scenario_panics() {
    #[derive(Debug)]
    struct InjectedFailure;

    let mut allocated = None;
    let result = catch_unwind(AssertUnwindSafe(|| {
        Fixture::run(async |fixture| {
            allocated = Some(resources(fixture));
            panic_any(InjectedFailure);
        });
    }));
    assert!(result.unwrap_err().is::<InjectedFailure>());
    assert_cleaned(allocated.expect("fixture started before failure"));
}
