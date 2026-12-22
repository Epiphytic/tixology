use std::{
    cell::RefCell,
    fs,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};

use super::{
    fixture::{Error, MAX_PAYLOAD},
    local_r2::LocalR2,
};

pub const OVERHEAD: usize = 1 + 12 + 16;
const FORMAT_VERSION: u8 = 1;

fn associated_data(key: &str) -> String {
    format!("tix-r2-fixture/aes256gcm/v{FORMAT_VERSION}:{key}")
}

enum Storage {
    Directory(PathBuf),
    Workerd(RefCell<LocalR2>),
}

pub struct Bucket {
    storage: Storage,
    encryption: aead::LessSafeKey,
    naming: hmac::Key,
    manifests: hmac::Key,
}

pub fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Integrity)?;
    Ok(bytes)
}

pub struct Keys {
    encryption: [u8; 32],
    naming: [u8; 32],
    manifests: [u8; 32],
}

impl Keys {
    pub fn fixture() -> Result<Self, Error> {
        Ok(Self {
            encryption: random()?,
            naming: random()?,
            manifests: random()?,
        })
    }
}

impl Bucket {
    pub fn new(directory: &Path, keys: &Keys) -> Result<Self, Error> {
        fs::create_dir(directory)?;
        Self::open(directory, keys)
    }

    pub fn open(directory: &Path, keys: &Keys) -> Result<Self, Error> {
        if !fs::symlink_metadata(directory)?.is_dir() {
            return Err(Error::Integrity);
        }
        Self::with_storage(Storage::Directory(directory.to_owned()), keys)
    }

    pub fn r2(directory: &Path, keys: &Keys) -> Result<Self, Error> {
        Self::with_storage(
            Storage::Workerd(RefCell::new(LocalR2::open(directory)?)),
            keys,
        )
    }

    fn with_storage(storage: Storage, keys: &Keys) -> Result<Self, Error> {
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &keys.encryption)
            .map_err(|_| Error::Integrity)?;
        Ok(Self {
            storage,
            encryption: aead::LessSafeKey::new(key),
            naming: hmac::Key::new(hmac::HMAC_SHA256, &keys.naming),
            manifests: hmac::Key::new(hmac::HMAC_SHA256, &keys.manifests),
        })
    }

    pub fn seal_manifest(&self, bytes: &[u8]) -> hmac::Tag {
        hmac::sign(&self.manifests, bytes)
    }

    pub fn verify_manifest(&self, bytes: &[u8], tag: &[u8]) -> Result<(), Error> {
        hmac::verify(&self.manifests, bytes, tag).map_err(|_| Error::Integrity)
    }

    pub fn key(&self, record_digest: &[u8; 32]) -> String {
        let tag = hmac::sign(&self.naming, record_digest);
        tag.as_ref()
            .iter()
            .fold(String::with_capacity(64), |mut text, byte| {
                use std::fmt::Write;
                write!(&mut text, "{byte:02x}").expect("string formatter");
                text
            })
    }

    fn validate_key(key: &str) -> Result<(), Error> {
        if key.len() != 64
            || !key
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn directory(&self) -> Result<&Path, Error> {
        match &self.storage {
            Storage::Directory(directory) => Ok(directory),
            Storage::Workerd(_) => Err(Error::Invalid),
        }
    }

    pub fn path(&self, key: &str) -> Result<PathBuf, Error> {
        Self::validate_key(key)?;
        Ok(self.directory()?.join(key))
    }

    pub fn raw_r2(&self, key: &str) -> Result<Vec<u8>, Error> {
        Self::validate_key(key)?;
        match &self.storage {
            Storage::Workerd(adapter) => adapter.borrow_mut().get(key),
            Storage::Directory(_) => Err(Error::Invalid),
        }
    }

    fn read_file(&self, key: &str) -> Result<Vec<u8>, Error> {
        let path = self.path(key)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| {
                if error.raw_os_error() == Some(libc::ELOOP) {
                    Error::Integrity
                } else {
                    error.into()
                }
            })?;
        let metadata = file.metadata()?;
        let limit = (MAX_PAYLOAD + OVERHEAD) as u64;
        if !metadata.is_file() || metadata.len() > limit {
            return Err(Error::Integrity);
        }
        let mut envelope = Vec::new();
        file.take(limit + 1).read_to_end(&mut envelope)?;
        Ok(envelope)
    }

    pub fn read(&self, key: &str) -> Result<Vec<u8>, Error> {
        let mut envelope = match &self.storage {
            Storage::Directory(_) => self.read_file(key)?,
            Storage::Workerd(_) => self.raw_r2(key)?,
        };
        if !(OVERHEAD..=MAX_PAYLOAD + OVERHEAD).contains(&envelope.len()) {
            return Err(Error::Integrity);
        }
        if envelope[0] != FORMAT_VERSION {
            return Err(Error::Integrity);
        }
        let binding = associated_data(key);
        let nonce = aead::Nonce::try_assume_unique_for_key(&envelope[1..13])
            .map_err(|_| Error::Integrity)?;
        self.encryption
            .open_in_place(
                nonce,
                aead::Aad::from(binding.as_bytes()),
                &mut envelope[13..],
            )
            .map(|data| data.to_vec())
            .map_err(|_| Error::Integrity)
    }

    /// Local model of a conditional create. An existing object is immutable
    /// and must decrypt to the exact expected bytes before a retry advances.
    fn put_file_if_absent(&self, key: &str, plaintext: &[u8]) -> Result<(), Error> {
        let path = self.path(key)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut staged = tempfile::NamedTempFile::new_in(self.directory()?)?;
                staged.write_all(&self.seal(key, plaintext)?)?;
                staged.as_file().sync_all()?;
                if let Err(error) = staged.persist_noclobber(&path)
                    && error.error.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(error.error.into());
                }
                fs::File::open(self.directory()?)?.sync_all()?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    fn seal(&self, key: &str, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let nonce = random::<12>()?;
        let binding = associated_data(key);
        let mut sealed = plaintext.to_vec();
        self.encryption
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(binding.as_bytes()),
                &mut sealed,
            )
            .map_err(|_| Error::Integrity)?;
        let mut envelope = Vec::with_capacity(plaintext.len() + OVERHEAD);
        envelope.push(FORMAT_VERSION);
        envelope.extend(nonce);
        envelope.extend(sealed);
        Ok(envelope)
    }

    pub fn put_exact(&self, key: &str, plaintext: &[u8]) -> Result<(), Error> {
        Self::validate_key(key)?;
        if plaintext.len() > MAX_PAYLOAD {
            return Err(Error::Invalid);
        }
        match &self.storage {
            Storage::Directory(_) => self.put_file_if_absent(key, plaintext)?,
            Storage::Workerd(adapter) => adapter
                .borrow_mut()
                .put_if_absent(key, &self.seal(key, plaintext)?)?,
        }
        if self.read(key)? != plaintext {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    pub fn count(&self) -> usize {
        fs::read_dir(self.directory().unwrap()).unwrap().count()
    }
}
