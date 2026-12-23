//! Private workspace composition. This module performs no remote requests.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tixology_identity::client::canonical_origin;

#[cfg(unix)]
mod state;

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Branch {
    Personal,
    Family,
    Professional,
    Community,
}

impl Branch {
    pub const ALL: [Self; 4] = [
        Self::Personal,
        Self::Family,
        Self::Professional,
        Self::Community,
    ];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Conflict,
    Missing,
    Storage,
    NotFound,
    Capacity,
}

const MAX_MOUNTS: usize = 128;

fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn subtree(path: &str) -> bool {
    path.len() <= 2048
        && path
            .strip_prefix('/')
            .and_then(|path| path.strip_suffix('/'))
            .is_some_and(|path| path.split('/').all(id))
}

fn public_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Exact inputs the trusted controller must revalidate against the origin.
/// Grant identifiers are references, never bearer credentials.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Binding {
    origin: String,
    project: String,
    subtree: String,
    principal: String,
    grant: String,
}

impl Binding {
    pub fn new(
        origin: &str,
        project: &str,
        path: &str,
        principal: &str,
        grant: &str,
    ) -> Result<Self, Error> {
        let (origin, _) = canonical_origin(origin).map_err(|_| Error::Invalid)?;
        if origin.len() > 512
            || !id(project)
            || !subtree(path)
            || !public_key(principal)
            || !id(grant)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            origin: origin.into(),
            project: project.into(),
            subtree: path.into(),
            principal: principal.into(),
            grant: grant.into(),
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn project(&self) -> &str {
        &self.project
    }
    pub fn subtree(&self) -> &str {
        &self.subtree
    }
    pub fn principal(&self) -> &str {
        &self.principal
    }
    pub fn grant(&self) -> &str {
        &self.grant
    }

    /// Key derived data by both the node and the full verified access binding.
    pub fn read_cache_key(&self, node: &str, path: &str) -> Result<(Self, NodeIdentity), Error> {
        Ok((self.clone(), self.qualify(node, path)?))
    }

    /// Pin the exact transport target for the H3 custody controller.
    /// The controller must separately verify the mount's grant and principal.
    pub fn custody_project(&self) -> Result<crate::human_custody::Project, Error> {
        crate::human_custody::Project::new(&self.origin, &self.project).map_err(|_| Error::Invalid)
    }

    /// Qualify a node returned by this origin under the verified binding.
    pub fn qualify(&self, node: &str, path: &str) -> Result<NodeIdentity, Error> {
        if !id(node) || !subtree(path) || !path.starts_with(&self.subtree) {
            return Err(Error::Invalid);
        }
        Ok(NodeIdentity {
            origin: self.origin.clone(),
            project: self.project.clone(),
            node: node.into(),
        })
    }
}

/// Stable remote identity for deduplicating views. Never use it for authorization
/// or as a cache key for returned content. Use the full binding for access.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct NodeIdentity {
    origin: String,
    project: String,
    node: String,
}

/// Controller-owned state for authenticated principals. Never hand this
/// registry or its manifest to an adapter.
#[derive(Clone, Default)]
pub struct Workspace {
    mounts: BTreeMap<(String, Branch, String), Binding>,
    #[cfg(unix)]
    snapshot: std::cell::RefCell<Option<state::Snapshot>>,
}

impl Workspace {
    pub fn attach(&mut self, branch: Branch, alias: &str, binding: Binding) -> Result<(), Error> {
        if !id(alias) {
            return Err(Error::Invalid);
        }
        // Bound the worst-case serialized manifest below the 512 KiB limit.
        if self.mounts.len() >= MAX_MOUNTS {
            return Err(Error::Capacity);
        }
        match self
            .mounts
            .entry((binding.principal.clone(), branch, alias.into()))
        {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(binding);
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(_) => Err(Error::Conflict),
        }
    }

    pub fn resolve(&self, principal: &str, branch: Branch, alias: &str) -> Result<&Binding, Error> {
        self.mounts
            .get(&(principal.into(), branch, alias.into()))
            .ok_or(Error::Missing)
    }

    pub fn rename(
        &mut self,
        principal: &str,
        branch: Branch,
        alias: &str,
        new_alias: &str,
    ) -> Result<(), Error> {
        if !id(new_alias) {
            return Err(Error::Invalid);
        }
        self.resolve(principal, branch, alias)?;
        if alias != new_alias {
            let source = (principal.into(), branch, alias.into());
            let target = (principal.into(), branch, new_alias.into());
            if self.mounts.contains_key(&target) {
                return Err(Error::Conflict);
            }
            let binding = self.mounts.remove(&source).ok_or(Error::Missing)?;
            self.mounts.insert(target, binding);
        }
        Ok(())
    }

    pub fn detach(&mut self, principal: &str, branch: Branch, alias: &str) -> Result<(), Error> {
        self.mounts
            .remove(&(principal.into(), branch, alias.into()))
            .map(drop)
            .ok_or(Error::Missing)
    }

    pub fn aliases<'a>(
        &'a self,
        principal: &'a str,
    ) -> impl Iterator<Item = (Branch, &'a str, &'a Binding)> {
        self.mounts
            .iter()
            .filter_map(move |((owner, branch, alias), binding)| {
                (owner == principal).then_some((*branch, alias.as_str(), binding))
            })
    }

    /// Exact duplicate mounts collapse, while different grants remain separate.
    pub fn distinct_mounts<'a>(&'a self, principal: &'a str) -> BTreeSet<&'a Binding> {
        self.aliases(principal)
            .map(|(_, _, binding)| binding)
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_exposes_four_private_branches() {
        assert_eq!(Branch::ALL.len(), 4);
        assert_eq!(
            Workspace::default().distinct_mounts(&"a".repeat(64)).len(),
            0
        );
    }
    #[test]
    fn aliases_deduplicate_views_without_combining_mounted_authority() {
        let alice = "a".repeat(64);
        let bob = "b".repeat(64);
        let mut w = Workspace::default();
        let shared =
            Binding::new("https://one.test", "shared", "/task/a/", &alice, "grant").unwrap();
        let remote =
            Binding::new("https://two.test", "shared", "/task/a/", &alice, "grant").unwrap();
        let other = Binding::new("https://one.test", "shared", "/task/a/", &bob, "other").unwrap();
        let alias =
            Binding::new("https://one.test/", "shared", "/task/a/", &alice, "grant").unwrap();
        w.attach(Branch::Personal, "home", shared.clone()).unwrap();
        w.attach(Branch::Family, "home", alias.clone()).unwrap();
        w.attach(Branch::Professional, "home", remote.clone())
            .unwrap();
        w.attach(Branch::Personal, "home", other.clone()).unwrap();
        assert_eq!(w.distinct_mounts(&alice).len(), 2);
        assert_eq!(w.distinct_mounts(&bob).len(), 1);
        assert_eq!(
            shared.qualify("same", "/task/a/sub/"),
            alias.qualify("same", "/task/a/sub/")
        );
        assert_eq!(
            shared.qualify("same", "/task/a/sub/"),
            other.qualify("same", "/task/a/sub/")
        );
        assert_ne!(
            shared.qualify("same", "/task/a/sub/"),
            remote.qualify("same", "/task/a/sub/")
        );
        assert_ne!(
            shared.read_cache_key("same", "/task/a/sub/"),
            other.read_cache_key("same", "/task/a/sub/")
        );
        assert!(shared.qualify("same", "/task/ab/sub/").is_err());
        assert!(
            Binding::new(
                "https://one.test?token=ignored",
                "shared",
                "/task/a/",
                &alice,
                "grant"
            )
            .is_err()
        );
        w.rename(&alice, Branch::Personal, "home", "renamed")
            .unwrap();
        assert_eq!(w.resolve(&alice, Branch::Personal, "renamed"), Ok(&shared));
        assert_eq!(
            w.resolve(&bob, Branch::Personal, "renamed"),
            Err(Error::Missing)
        );
        w.detach(&alice, Branch::Personal, "renamed").unwrap();
        assert_eq!(w.resolve(&bob, Branch::Personal, "home"), Ok(&other));
        assert_eq!(w.resolve(&alice, Branch::Family, "home"), Ok(&alias));
    }

    #[cfg(unix)]
    #[test]
    fn private_manifest_reopens_and_rejects_public_file() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("workspace.json");
        let principal = "a".repeat(64);
        let mount = Binding::new(
            "https://one.test",
            "shared",
            "/task/a/",
            &principal,
            "grant",
        )
        .unwrap();
        let mut workspace = Workspace::default();
        workspace
            .attach(Branch::Community, "local", mount.clone())
            .unwrap();
        workspace.checkpoint(&path).unwrap();
        assert_eq!(
            Workspace::reopen(&path)
                .unwrap()
                .resolve(&principal, Branch::Community, "local"),
            Ok(&mount)
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(Workspace::reopen(&path), Err(Error::Storage)));
        assert_eq!(Workspace::default().checkpoint(&path), Err(Error::Storage));
    }
    #[cfg(unix)]
    #[test]
    fn stale_writer_and_unopened_manifest_cannot_overwrite() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("workspace.json");
        assert!(matches!(Workspace::reopen(&path), Err(Error::NotFound)));
        Workspace::default().checkpoint(&path).unwrap();
        assert_eq!(Workspace::default().checkpoint(&path), Err(Error::Conflict));
        let mut fresh = Workspace::reopen(&path).unwrap();
        let stale = Workspace::reopen(&path).unwrap();
        let principal = "a".repeat(64);
        let binding = Binding::new(
            "https://one.test",
            "shared",
            "/task/a/",
            &principal,
            "grant",
        )
        .unwrap();
        fresh.attach(Branch::Community, "new", binding).unwrap();
        fresh.checkpoint(&path).unwrap();
        assert_eq!(stale.checkpoint(&path), Err(Error::Conflict));
    }
    #[test]
    fn mount_capacity_still_permits_rename_and_detach() {
        let mut workspace = Workspace::default();
        let principal = "a".repeat(64);
        let binding = Binding::new(
            "https://one.test",
            "shared",
            "/task/a/",
            &principal,
            "grant",
        )
        .unwrap();
        for i in 0..MAX_MOUNTS {
            workspace
                .attach(Branch::Personal, &format!("a{i}"), binding.clone())
                .unwrap();
        }
        assert_eq!(
            workspace.attach(Branch::Personal, "extra", binding.clone()),
            Err(Error::Capacity)
        );
        workspace
            .rename(&principal, Branch::Personal, "a0", "renamed")
            .unwrap();
        workspace
            .detach(&principal, Branch::Personal, "renamed")
            .unwrap();
        workspace
            .attach(Branch::Personal, "extra", binding)
            .unwrap();
    }
}
