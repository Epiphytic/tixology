//! Trusted daemon-side custody. Adapters receive only an attenuated read handle.
use std::collections::BTreeMap;

#[cfg(unix)]
mod state;

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    person: String,
    daemon: String,
    instance: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Denied,
    Storage,
}

fn component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

pub fn hid_profile(profile: &str) -> bool {
    profile.strip_prefix("hid-").is_some_and(|suffix| {
        suffix.len() == 28 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

impl Scope {
    pub fn new(person: &str, daemon: &str, instance: &str) -> Result<Self, Error> {
        if ![person, daemon, instance].into_iter().all(component) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            person: person.into(),
            daemon: daemon.into(),
            instance: instance.into(),
        })
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct Project {
    origin: String,
    name: String,
}

impl Project {
    pub fn new(origin: &str, name: &str) -> Result<Self, Error> {
        let url = url::Url::parse(origin).map_err(|_| Error::Invalid)?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !component(name)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            name: name.into(),
        })
    }
}

/// Implemented inside the trusted controller. Key material stays in the
/// platform store or existing broker, and signed headers stay in the transport.
pub trait Backend {
    fn generate(&mut self, profile: &str) -> Result<String, Error>;
    fn recover(&mut self, profile: &str, public: &str) -> Result<(), Error>;
    /// Delete only an exact profile/public-key match. An already-absent
    /// profile is success so an ambiguous deletion can be retried safely.
    fn remove(&mut self, profile: &str, public: &str) -> Result<(), Error>;
    fn read_task(
        &mut self,
        profile: &str,
        public: &str,
        origin: &str,
        project: &str,
        task: &str,
    ) -> Result<serde_json::Value, Error>;
}

pub struct Session {
    scope: Scope,
    epoch: [u8; 32],
}

pub struct Reader {
    session: Session,
    project: Project,
    grant: [u8; 32],
}

struct Record {
    profile: String,
    public: String,
    epoch: Option<[u8; 32]>,
    projects: BTreeMap<Project, [u8; 32]>,
    removing: bool,
}

pub struct Custody<B> {
    backend: B,
    records: BTreeMap<Scope, Record>,
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut value = [0; N];
    getrandom::fill(&mut value).map_err(|_| Error::Storage)?;
    Ok(value)
}

impl<B: Backend> Custody<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            records: BTreeMap::new(),
        }
    }

    pub fn enroll(&mut self, scope: Scope) -> Result<(Session, String), Error> {
        if self.records.contains_key(&scope) {
            return Err(Error::Denied);
        }
        let profile = format!("hid-{}", hex::encode(random::<14>()?));
        let epoch = random()?;
        let public = self.backend.generate(&profile)?;
        self.records.insert(
            scope.clone(),
            Record {
                profile,
                public: public.clone(),
                epoch: Some(epoch),
                projects: BTreeMap::new(),
                removing: false,
            },
        );
        Ok((Session { scope, epoch }, public))
    }

    fn active(&mut self, session: &Session) -> Result<&mut Record, Error> {
        self.records
            .get_mut(&session.scope)
            .filter(|r| !r.removing && r.epoch == Some(session.epoch))
            .ok_or(Error::Denied)
    }

    /// Called by the trusted controller after verifying a grant for this key.
    pub fn enable_project(&mut self, session: &Session, project: Project) -> Result<(), Error> {
        let record = self.active(session)?;
        if let std::collections::btree_map::Entry::Vacant(entry) = record.projects.entry(project) {
            entry.insert(random()?);
        }
        Ok(())
    }

    pub fn lose_project(&mut self, session: &Session, project: &Project) -> Result<(), Error> {
        self.active(session)?.projects.remove(project);
        Ok(())
    }

    pub fn reader(&mut self, session: &Session, project: &Project) -> Result<Reader, Error> {
        let grant = *self
            .active(session)?
            .projects
            .get(project)
            .ok_or(Error::Denied)?;
        Ok(Reader {
            session: Session {
                scope: session.scope.clone(),
                epoch: session.epoch,
            },
            project: project.clone(),
            grant,
        })
    }

    pub fn read_task(&mut self, reader: &Reader, task: &str) -> Result<serde_json::Value, Error> {
        if !component(task) {
            return Err(Error::Invalid);
        }
        let record = self.active(&reader.session)?;
        if record.projects.get(&reader.project) != Some(&reader.grant) {
            return Err(Error::Denied);
        }
        let (profile, public) = (record.profile.clone(), record.public.clone());
        self.backend.read_task(
            &profile,
            &public,
            &reader.project.origin,
            &reader.project.name,
            task,
        )
    }

    pub fn logout(&mut self, session: Session) -> Result<(), Error> {
        self.active(&session)?.epoch = None;
        Ok(())
    }

    /// Caller must authenticate the human and bind the scope before recovery.
    pub fn recover(&mut self, scope: &Scope) -> Result<Session, Error> {
        let record = self
            .records
            .get_mut(scope)
            .filter(|r| !r.removing && r.epoch.is_none())
            .ok_or(Error::Denied)?;
        let epoch = random()?;
        self.backend.recover(&record.profile, &record.public)?;
        record.epoch = Some(epoch);
        Ok(Session {
            scope: scope.clone(),
            epoch,
        })
    }

    /// Invalidate all handles before attempting deletion. A failed platform
    /// deletion leaves this scope quarantined and permits trusted cleanup retry.
    pub fn remove(&mut self, scope: &Scope) -> Result<(), Error> {
        let record = self.records.get_mut(scope).ok_or(Error::Denied)?;
        record.removing = true;
        record.epoch = None;
        self.backend.remove(&record.profile, &record.public)?;
        self.records.remove(scope);
        Ok(())
    }

    /// The trusted operator revokes old grants and enrolls the returned key.
    pub fn rotate(&mut self, scope: &Scope) -> Result<(Session, String), Error> {
        self.remove(scope)?;
        self.enroll(scope.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Offline {
        profiles: BTreeMap<String, String>,
        lose_removal_reply: bool,
    }

    impl Backend for Offline {
        fn generate(&mut self, profile: &str) -> Result<String, Error> {
            let public = format!("{:0>64}", &profile[4..]);
            self.profiles.insert(profile.into(), public.clone());
            Ok(public)
        }

        fn recover(&mut self, profile: &str, public: &str) -> Result<(), Error> {
            if self.profiles.get(profile).map(String::as_str) != Some(public) {
                return Err(Error::Denied);
            }
            Ok(())
        }

        fn remove(&mut self, profile: &str, public: &str) -> Result<(), Error> {
            if self.profiles.contains_key(profile) {
                self.recover(profile, public)?;
            }
            self.profiles.remove(profile);
            if std::mem::take(&mut self.lose_removal_reply) {
                return Err(Error::Storage);
            }
            Ok(())
        }

        fn read_task(
            &mut self,
            profile: &str,
            public: &str,
            origin: &str,
            project: &str,
            task: &str,
        ) -> Result<serde_json::Value, Error> {
            self.recover(profile, public)?;
            Ok(serde_json::json!({"origin":origin,"project":project,"task":task}))
        }
    }

    #[test]
    fn sessions_do_not_cross_people_or_survive_logout() {
        let mut custody = Custody::new(Offline::default());
        let alice = Scope::new("alice", "desktop", "one").unwrap();
        let bob = Scope::new("bob", "desktop", "one").unwrap();
        let instance = Scope::new("alice", "desktop", "two").unwrap();
        let (a, alice_public) = custody.enroll(alice.clone()).unwrap();
        let (b, bob_public) = custody.enroll(bob).unwrap();
        let (other, other_public) = custody.enroll(instance).unwrap();
        assert_ne!(alice_public, bob_public);
        assert_ne!(alice_public, other_public);

        let first = Project::new("https://example.test", "first").unwrap();
        let second = Project::new("https://example.test", "second").unwrap();
        let foreign_origin = Project::new("https://other.test", "second").unwrap();
        assert!(Project::new("https://user:secret@example.test", "second").is_err());
        assert!(Project::new("https://example.test?token=secret", "second").is_err());
        assert!(matches!(
            custody.reader(&a, &foreign_origin),
            Err(Error::Denied)
        ));
        custody.enable_project(&a, first.clone()).unwrap();
        custody.enable_project(&a, second.clone()).unwrap();
        assert!(matches!(custody.reader(&b, &first), Err(Error::Denied)));
        assert!(matches!(custody.reader(&other, &first), Err(Error::Denied)));
        let revoked = custody.reader(&a, &first).unwrap();
        let reader = custody.reader(&a, &second).unwrap();
        assert_eq!(
            custody.read_task(&reader, "ticket").unwrap()["project"],
            "second"
        );
        assert_eq!(custody.read_task(&reader, "../first"), Err(Error::Invalid));

        custody.enable_project(&a, first.clone()).unwrap();
        assert!(custody.read_task(&revoked, "ticket").is_ok());
        custody.lose_project(&a, &first).unwrap();
        assert_eq!(custody.read_task(&revoked, "ticket"), Err(Error::Denied));
        custody.enable_project(&a, first.clone()).unwrap();
        assert_eq!(custody.read_task(&revoked, "ticket"), Err(Error::Denied));
        assert!(custody.read_task(&reader, "ticket").is_ok());
        custody.logout(a).unwrap();
        assert_eq!(custody.read_task(&reader, "ticket"), Err(Error::Denied));
        let a = custody.recover(&alice).unwrap();
        let recovered = custody.reader(&a, &second).unwrap();
        assert!(custody.read_task(&recovered, "ticket").is_ok());
        let (rotated, public) = custody.rotate(&alice).unwrap();
        assert_ne!(public, alice_public);
        assert_eq!(custody.read_task(&recovered, "ticket"), Err(Error::Denied));
        assert!(matches!(
            custody.reader(&rotated, &second),
            Err(Error::Denied)
        ));
        custody.remove(&alice).unwrap();
        assert!(matches!(custody.recover(&alice), Err(Error::Denied)));
    }
    #[cfg(unix)]
    #[test]
    fn restart_restores_public_binding_but_requires_human_login_and_grant_verification() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let file = directory.path().canonicalize().unwrap().join("state.json");
        let scope = Scope::new("alice", "desktop", "one").unwrap();
        let mut custody = Custody::new(Offline::default());
        let (session, public) = custody.enroll(scope.clone()).unwrap();
        let project = Project::new("https://example.test", "first").unwrap();
        custody.enable_project(&session, project.clone()).unwrap();
        let reader = custody.reader(&session, &project).unwrap();
        custody.checkpoint(&file).unwrap();
        let state = std::fs::read_to_string(&file).unwrap();
        assert!(state.contains(&public));
        assert!(!state.contains("first"));
        let mut custody = Custody::reopen(custody.backend, &file).unwrap();
        assert_eq!(custody.read_task(&reader, "ticket"), Err(Error::Denied));
        let session = custody.recover(&scope).unwrap();
        assert!(matches!(
            custody.reader(&session, &project),
            Err(Error::Denied)
        ));
        custody.enable_project(&session, project.clone()).unwrap();
        let reader = custody.reader(&session, &project).unwrap();
        assert!(custody.read_task(&reader, "ticket").is_ok());
    }
    #[test]
    fn ambiguous_removal_quarantines_the_scope_and_retries_idempotently() {
        let backend = Offline {
            lose_removal_reply: true,
            ..Offline::default()
        };
        let mut custody = Custody::new(backend);
        let scope = Scope::new("alice", "desktop", "one").unwrap();
        let (session, _) = custody.enroll(scope.clone()).unwrap();
        let project = Project::new("https://example.test", "first").unwrap();
        custody.enable_project(&session, project.clone()).unwrap();
        let reader = custody.reader(&session, &project).unwrap();
        assert_eq!(custody.remove(&scope), Err(Error::Storage));
        assert_eq!(custody.read_task(&reader, "task"), Err(Error::Denied));
        assert!(matches!(
            custody.reader(&session, &project),
            Err(Error::Denied)
        ));
        assert!(matches!(custody.recover(&scope), Err(Error::Denied)));
        assert!(matches!(custody.enroll(scope.clone()), Err(Error::Denied)));
        custody.remove(&scope).unwrap();
        assert!(custody.enroll(scope).is_ok());
    }
}
