use crate::{CliError, Credentials, canonical_origin, failure, input_error, keystore};
use serde::Deserialize;
use std::{env, fs, io::ErrorKind, path::PathBuf, time::Duration};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, CliError>;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum Profile {
    Oidc(crate::oidc::Config),
    #[serde(rename = "x509-svid")]
    X509Svid {
        origin: String,
        spiffe_id: String,
        server_ca: Option<PathBuf>,
    },
    JwtSvid {
        origin: String,
        server_profile: String,
        audience: String,
        spiffe_id: String,
    },
}

impl Profile {
    pub(crate) fn origin(&self) -> &str {
        match self {
            Self::JwtSvid { origin, .. } | Self::X509Svid { origin, .. } => origin,
            Self::Oidc(config) => &config.origin,
        }
    }
    pub(crate) fn load(name: &str) -> Result<Option<Self>> {
        keystore::profile_name(name)?;
        let Some(path) = profile_path(name) else {
            return Ok(None);
        };
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failure(error)),
        };
        use std::io::Read;
        if file.metadata().map_err(failure)?.len() > 16384 {
            return Err(input_error("credential profile exceeds 16 KiB"));
        }
        let config = serde_json::from_reader(file.take(16385))
            .map_err(|_| input_error("invalid credential profile JSON"))?;
        Ok(Some(config))
    }

    pub(crate) fn credentials(
        self,
        name: &str,
        selected_origin: Option<&str>,
    ) -> Result<Credentials> {
        if [
            "TIXOLOGY_SECRET_KEY",
            "TIXOLOGY_ACCESS_TOKEN",
            "TIXOLOGY_DPOP_SECRET_KEY",
        ]
        .iter()
        .any(|k| env::var_os(k).is_some())
        {
            return Err(input_error(
                "choose either a credential profile or environment credentials",
            ));
        }
        match self {
            Self::X509Svid {
                origin,
                spiffe_id,
                server_ca,
            } => crate::workload_tls::Transport::fetch(
                &origin,
                selected_origin,
                &spiffe_id,
                server_ca.as_deref(),
            )
            .map(Box::new)
            .map(Credentials::X509),
            Self::Oidc(config) => config.credentials(name, selected_origin),
            Self::JwtSvid {
                origin,
                server_profile,
                audience,
                spiffe_id,
            } => {
                let (expected, _) = canonical_origin(&origin).map_err(input_error)?;
                if selected_origin
                    .and_then(|s| canonical_origin(s).ok())
                    .map(|(s, _)| s)
                    != Some(expected)
                {
                    return Err(input_error("credential profile origin mismatch"));
                }
                keystore::profile_name(&server_profile)?;
                tixology_identity::spiffe_trust_domain(&spiffe_id).map_err(input_error)?;
                if audience.trim().is_empty() || audience.len() > 1024 {
                    return Err(input_error("invalid JWT-SVID audience"));
                }
                let id = spiffe::SpiffeId::try_from(spiffe_id.as_str()).map_err(input_error)?;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(failure)?;
                let svid = runtime
                    .block_on(async {
                        tokio::time::timeout(Duration::from_secs(5), async {
                            let client = spiffe::WorkloadApiClient::connect_env().await?;
                            client.fetch_jwt_svid([&audience], Some(&id)).await
                        })
                        .await
                    })
                    .map_err(|_| failure("Workload API timed out"))?
                    .map_err(|_| failure("Workload API could not issue a JWT-SVID"))?;
                if svid.spiffe_id() != &id || !svid.audience().contains(&audience) {
                    return Err(failure(
                        "Workload API returned a different identity or audience",
                    ));
                }
                Ok(Credentials::Workload {
                    token: Zeroizing::new(svid.token().to_owned()),
                    selector: server_profile,
                    origin: expected.to_owned(),
                })
            }
        }
    }
}

fn profile_path(name: &str) -> Option<PathBuf> {
    let dir = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".config"))
        });
    dir.map(|dir| dir.join("tixology/profiles").join(format!("{name}.json")))
}
pub(super) fn profile_lock(name: &str) -> Result<fs::File> {
    let path =
        profile_path(name).ok_or_else(|| input_error("credential profile directory missing"))?;
    let file = crate::setup::config::open_lock(&path)?;
    file.lock().map_err(failure)?;
    Ok(file)
}
