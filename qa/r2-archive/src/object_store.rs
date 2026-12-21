use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};

use super::fixture::{Error, MAX_PAYLOAD};

pub const OVERHEAD: usize = 1 + 12 + 16;
const FORMAT_VERSION: u8 = 1;

fn associated_data(key: &str) -> String {
    format!("tix-r2-fixture/aes256gcm/v{FORMAT_VERSION}:{key}")
}

pub struct Bucket {
    directory: PathBuf,
    encryption: aead::LessSafeKey,
    naming: hmac::Key,
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Integrity)?;
    Ok(bytes)
}

impl Bucket {
    pub fn new(directory: &Path) -> Result<Self, Error> {
        fs::create_dir(directory)?;
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &random::<32>()?)
            .map_err(|_| Error::Integrity)?;
        Ok(Self {
            directory: directory.to_owned(),
            encryption: aead::LessSafeKey::new(key),
            naming: hmac::Key::new(hmac::HMAC_SHA256, &random::<32>()?),
        })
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

    pub fn path(&self, key: &str) -> Result<PathBuf, Error> {
        if key.len() != 64
            || !key
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Integrity);
        }
        Ok(self.directory.join(key))
    }

    pub fn read(&self, key: &str) -> Result<Vec<u8>, Error> {
        let path = self.path(key)?;
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.len() > (MAX_PAYLOAD + OVERHEAD) as u64 {
            return Err(Error::Integrity);
        }
        let mut envelope = fs::read(path)?;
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
    pub fn put_exact(&self, key: &str, plaintext: &[u8]) -> Result<(), Error> {
        let path = self.path(key)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let nonce = random::<12>()?;
                let mut sealed = plaintext.to_vec();
                let binding = associated_data(key);
                self.encryption
                    .seal_in_place_append_tag(
                        aead::Nonce::assume_unique_for_key(nonce),
                        aead::Aad::from(binding.as_bytes()),
                        &mut sealed,
                    )
                    .map_err(|_| Error::Integrity)?;
                let mut staged = tempfile::NamedTempFile::new_in(&self.directory)?;
                staged.write_all(&[FORMAT_VERSION])?;
                staged.write_all(&nonce)?;
                staged.write_all(&sealed)?;
                staged.as_file().sync_all()?;
                if let Err(error) = staged.persist_noclobber(&path)
                    && error.error.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(error.error.into());
                }
                fs::File::open(&self.directory)?.sync_all()?;
            }
            Err(error) => return Err(error.into()),
        }
        if self.read(key)? != plaintext {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    pub fn count(&self) -> usize {
        fs::read_dir(&self.directory).unwrap().count()
    }
}
