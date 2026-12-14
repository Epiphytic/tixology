//! Incremental sync of an exact signed manifest into a private content cache.
use std::{
    fs::{self, DirBuilder, OpenOptions},
    path::PathBuf,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use tixology_identity::evidence::registry::{self, File as ManifestFile};

use super::*;

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Download only missing content from one pinned registry manifest
    Sync(SyncArgs),
    /// Qualify and manage private workflow bundles offline
    #[cfg(feature = "workflow-role-preview")]
    #[command(subcommand)]
    Rehearse(crate::workflow_catalog::RegistryRehearsal),
}

#[derive(clap::Args)]
pub(crate) struct SyncArgs {
    #[command(flatten)]
    pin: ManifestPin,
    /// Private content cache directory (the parent must already exist)
    #[arg(long)]
    cache: PathBuf,
}

#[derive(clap::Args, Debug, Eq, PartialEq, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManifestPin {
    /// Trusted logical HTTPS origin in the signed manifest
    #[arg(long)]
    #[serde(rename = "origin")]
    registry_origin: String,
    #[arg(long)]
    publisher: String,
    #[arg(long)]
    namespace: String,
    #[arg(long)]
    name: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    pub(crate) manifest_digest: String,
}

type SyncResult<T> = std::result::Result<T, CliError>;

#[derive(Deserialize)]
struct ManifestReply {
    envelope: String,
}

#[derive(Deserialize)]
struct PayloadReply {
    manifest_digest: String,
    path: String,
    size: u64,
    sha256: String,
    content: String,
}

fn check_bytes(file: &ManifestFile, bytes: &[u8]) -> bool {
    bytes.len() as u64 == file.size && registry::sha256(bytes) == file.sha256
}

struct Cache<'a> {
    directory: &'a Path,
}

impl<'a> Cache<'a> {
    fn open(directory: &'a Path) -> SyncResult<Self> {
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(directory) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(failure(error)),
        }
        let cache = Self { directory };
        cache.validate_directory()?;
        Ok(cache)
    }

    fn validate_directory(&self) -> SyncResult<()> {
        let metadata = fs::symlink_metadata(self.directory).map_err(failure)?;
        if !metadata.is_dir() {
            return Err(input_error("registry cache must be a real directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(input_error(
                    "registry cache directory must be private (mode 0700)",
                ));
            }
        }
        Ok(())
    }

    fn verified_object(&self, path: &Path, descriptor: &ManifestFile) -> SyncResult<bool> {
        Ok(self
            .read(path, descriptor.size)?
            .is_some_and(|bytes| check_bytes(descriptor, &bytes)))
    }

    fn read(&self, path: &Path, limit: u64) -> SyncResult<Option<Vec<u8>>> {
        self.validate_directory()?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let object = match options.open(path) {
            Ok(object) => object,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failure(error)),
        };
        let metadata = object.metadata().map_err(failure)?;
        if !metadata.is_file() {
            return Err(input_error("expected a regular registry cache object"));
        }
        if metadata.len() > limit {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        object
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(failure)?;
        Ok((bytes.len() as u64 <= limit).then_some(bytes))
    }

    fn save(&self, path: &Path, bytes: &[u8]) -> SyncResult<()> {
        self.validate_directory()?;
        let mut staged = tempfile::Builder::new()
            .prefix(".registry-sync-")
            .tempfile_in(self.directory)
            .map_err(failure)?;
        staged.write_all(bytes).map_err(failure)?;
        staged.as_file().sync_all().map_err(failure)?;
        staged.persist(path).map_err(failure)?;
        #[cfg(unix)]
        File::open(self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(failure)?;
        Ok(())
    }
}

pub(crate) fn run(
    command: Command,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> SyncResult<()> {
    let args = match command {
        Command::Sync(args) => args,
        #[cfg(feature = "workflow-role-preview")]
        Command::Rehearse(_) => unreachable!("registry rehearsal is offline"),
    };
    let result = sync(&args, |route, body| {
        query(origin, project, credentials, route, body)
    })?;
    writeln!(io::stdout().lock(), "{result}").map_err(failure)
}

fn query(
    origin: &str,
    project: &str,
    credentials: &Credentials,
    route: &str,
    body: Value,
) -> SyncResult<Vec<u8>> {
    let request = Request::new(
        Method::POST,
        route,
        Some(serde_json::to_vec(&body).map_err(input_error)?),
    );
    let url = request.url(origin, project).map_err(input_error)?;
    let mut signed_headers = None;
    recover_http(
        &request,
        &url,
        credentials,
        |response| {
            response
                .body_mut()
                .with_config()
                .limit(MAX_BODY as u64)
                .read_to_vec()
                .map_err(|error| http_transport_error(error, true))
        },
        &mut |request, url, deadline, retrying| {
            http_exchange_inner(
                request,
                url,
                credentials,
                deadline,
                retrying,
                &mut signed_headers,
            )
        },
    )
}

fn sync(
    args: &SyncArgs,
    mut request: impl FnMut(&str, Value) -> SyncResult<Vec<u8>>,
) -> SyncResult<Value> {
    let pin = &args.pin;
    pin.validate()?;
    let selector = json!({"publisher": pin.publisher, "namespace": pin.namespace,
                          "name": pin.name, "version": pin.version});
    let bytes = request("/registry/read", selector.clone())?;
    let reply: ManifestReply = serde_json::from_slice(&bytes)
        .map_err(|_| failure("invalid registry manifest response"))?;
    let manifest = pin.verify(reply.envelope.as_bytes())?;

    let cache = Cache::open(&args.cache)?;
    let mut fetched = 0;
    let mut payload_bytes = 0;
    for descriptor in &manifest.payloads {
        let object = args.cache.join(format!("blob-{}", descriptor.sha256));
        if cache.verified_object(&object, descriptor)? {
            continue;
        }
        let mut pin = selector.clone();
        pin["manifest_digest"] = json!(args.pin.manifest_digest);
        pin["path"] = json!(descriptor.path);
        let response = request("/registry/payload", pin)?;
        let payload: PayloadReply = serde_json::from_slice(&response)
            .map_err(|_| failure("invalid registry payload response"))?;
        if payload.manifest_digest != args.pin.manifest_digest
            || payload.path != descriptor.path
            || payload.sha256 != descriptor.sha256
            || payload.size != descriptor.size
        {
            return Err(failure(
                "registry payload metadata differs from the signed manifest",
            ));
        }
        let bytes = STANDARD
            .decode(payload.content)
            .map_err(|_| failure("invalid registry payload encoding"))?;
        if !check_bytes(descriptor, &bytes) {
            return Err(failure("registry payload differs from the signed manifest"));
        }
        cache.save(&object, &bytes)?;
        fetched += 1;
        payload_bytes += bytes.len();
    }
    cache.save(&pin.manifest_path(&args.cache), reply.envelope.as_bytes())?;

    Ok(
        json!({"manifest_digest": args.pin.manifest_digest, "files": manifest.payloads.len(),
             "fetched": fetched, "payload_bytes": payload_bytes}),
    )
}

impl ManifestPin {
    pub(crate) fn validate(&self) -> SyncResult<()> {
        if !registry::origin(&self.registry_origin)
            || !registry::publisher(&self.publisher)
            || !registry::namespace(&self.namespace)
            || !registry::object_name(&self.name)
            || !registry::version(&self.version)
            || !registry::digest(&self.manifest_digest)
        {
            return Err(input_error(
                "invalid registry origin, publisher, selector or digest",
            ));
        }

        Ok(())
    }

    fn verify(&self, envelope: &[u8]) -> SyncResult<registry::Manifest> {
        let verified =
            registry::verify(envelope, &self.publisher, &self.registry_origin).map_err(failure)?;
        let manifest = verified.manifest;
        if manifest.namespace != self.namespace
            || manifest.name != self.name
            || manifest.version != self.version
        {
            return Err(failure("registry manifest selector differs"));
        }
        if verified.manifest_digest != self.manifest_digest {
            return Err(failure("registry manifest digest differs"));
        }

        Ok(manifest)
    }

    fn manifest_path(&self, directory: &Path) -> PathBuf {
        directory.join(format!("manifest-{}.dsse.json", self.manifest_digest))
    }
}

/// Read the exact qualified workflow bundle from verified local objects.
#[cfg(feature = "workflow-role-preview")]
pub(crate) fn cached_workflow_bundle(
    directory: &Path,
    pin: &ManifestPin,
) -> SyncResult<(Vec<u8>, Vec<u8>)> {
    use tixology_identity::evidence::MAX_ENVELOPE_BYTES;

    pin.validate()?;
    let cache = Cache { directory };
    let envelope = cache
        .read(&pin.manifest_path(directory), MAX_ENVELOPE_BYTES as u64)?
        .ok_or_else(|| failure("missing or oversized cached registry envelope"))?;
    let manifest = pin.verify(&envelope)?;
    let [lock, request] = manifest.payloads.as_slice() else {
        return Err(input_error(
            "registry workflow bundle must contain exactly lock.json and request.json",
        ));
    };
    if manifest.kind != registry::Kind::Workflow
        || lock.path != "lock.json"
        || request.path != "request.json"
    {
        return Err(input_error(
            "registry workflow bundle must contain exactly lock.json and request.json",
        ));
    }
    let read = |file: &ManifestFile| {
        cache
            .read(&directory.join(format!("blob-{}", file.sha256)), file.size)?
            .filter(|bytes| check_bytes(file, bytes))
            .ok_or_else(|| failure("missing or invalid registry cache payload"))
    };
    Ok((read(request)?, read(lock)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_rehashes_objects_before_reusing_them() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("registry");
        let cache = Cache::open(&directory).unwrap();
        let path = directory.join("object");
        let expected = ManifestFile {
            path: "module.ttl".into(),
            size: 4,
            sha256: registry::sha256(b"test"),
        };
        assert!(!cache.verified_object(&path, &expected).unwrap());
        cache.save(&path, b"fake").unwrap();
        assert!(!cache.verified_object(&path, &expected).unwrap());
        cache.save(&path, b"test").unwrap();
        let alternate_path = ManifestFile {
            path: "unchanged.ttl".into(),
            ..expected
        };
        assert!(cache.verified_object(&path, &alternate_path).unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn cache_rejects_symlinked_directories_and_objects() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("registry");
        let cache = Cache::open(&directory).unwrap();
        let other = root.path().join("elsewhere");
        std::os::unix::fs::symlink(&directory, &other).unwrap();
        assert!(Cache::open(&other).is_err());
        let private = root.path().join("private");
        fs::write(&private, b"test").unwrap();
        let object = directory.join("object");
        std::os::unix::fs::symlink(&private, &object).unwrap();
        let descriptor = ManifestFile {
            path: "module.ttl".into(),
            size: 4,
            sha256: registry::sha256(b"test"),
        };
        assert!(cache.verified_object(&object, &descriptor).is_err());
        assert_eq!(fs::read(private).unwrap(), b"test");
    }
}
