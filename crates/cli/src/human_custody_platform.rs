//! Production backend for a trusted HID controller.
use tixology_cli::human_custody::{Backend, Custody, Error};

use crate::{Credentials, keystore, scoped_operation};

pub struct Platform;

impl Platform {
    pub fn custody() -> Custody<Self> {
        Custody::new(Self)
    }

    fn credentials(profile: &str, public: &str) -> Result<Credentials, Error> {
        let credentials = Credentials::Nostr(keystore::load(profile).map_err(|_| Error::Storage)?);
        if credentials.public_key().map_err(|_| Error::Denied)? != public {
            return Err(Error::Denied);
        }
        Ok(credentials)
    }
}

impl Backend for Platform {
    fn generate(&mut self, profile: &str) -> Result<String, Error> {
        keystore::generate(profile).map_err(|_| Error::Storage)
    }

    fn recover(&mut self, profile: &str, public: &str) -> Result<(), Error> {
        Self::credentials(profile, public).map(drop)
    }

    fn remove(&mut self, profile: &str, public: &str) -> Result<(), Error> {
        keystore::delete_hid(profile, public).map_err(|_| Error::Storage)
    }

    fn read_task(
        &mut self,
        profile: &str,
        public: &str,
        origin: &str,
        project: &str,
        task: &str,
    ) -> Result<serde_json::Value, Error> {
        let credentials = Self::credentials(profile, public)?;
        scoped_operation::once(
            scoped_operation::get(format!("/nodes/{task}")),
            origin,
            project,
            &credentials,
        )
        .and_then(|reply| reply.ok())
        .map_err(|_| Error::Denied)
    }
}
