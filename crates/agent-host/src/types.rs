use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub const MAX_HOSTS: usize = 64;
pub const MAX_TTL_MS: u64 = 60_000;
pub const MAX_CHECKPOINT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    Macos,
    Linux,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    Aarch64,
    X86_64,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sandbox {
    Seatbelt,
    Namespaces,
    Container,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Runtime {
    Codex,
    Claude,
    Sol,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Build,
    Test,
    Review,
    Browser,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Admit,
    Drain,
    Maintain,
    Return,
    Retire,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    Ready,
    Draining,
    Maintenance,
    Retired,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub slots: u16,
    pub cpu_millis: u32,
    pub memory_mib: u32,
}

impl Budget {
    pub const MAX: Self = Self {
        slots: 64,
        cpu_millis: 256_000,
        memory_mib: 1_048_576,
    };
    pub(crate) const ZERO: Self = Self {
        slots: 0,
        cpu_millis: 0,
        memory_mib: 0,
    };

    pub(crate) fn contains(self, other: Self) -> bool {
        self.slots >= other.slots
            && self.cpu_millis >= other.cpu_millis
            && self.memory_mib >= other.memory_mib
    }

    pub(crate) fn valid_request(self) -> bool {
        self.slots != 0 && self.cpu_millis != 0 && self.memory_mib != 0 && Self::MAX.contains(self)
    }

    pub(crate) fn remaining(self, used: Self) -> Option<Self> {
        Some(Self {
            slots: self.slots.checked_sub(used.slots)?,
            cpu_millis: self.cpu_millis.checked_sub(used.cpu_millis)?,
            memory_mib: self.memory_mib.checked_sub(used.memory_mib)?,
        })
    }

    pub(crate) fn plus(self, other: Self) -> Option<Self> {
        Some(Self {
            slots: self.slots.checked_add(other.slots)?,
            cpu_millis: self.cpu_millis.checked_add(other.cpu_millis)?,
            memory_mib: self.memory_mib.checked_add(other.memory_mib)?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostSpec {
    pub id: String,
    /// Account dedicated to this host's execution authority in this project.
    pub dedicated_account: String,
    pub public_key: String,
    pub os: Os,
    pub arch: Arch,
    pub maximum: Budget,
    pub sandboxes: BTreeSet<Sandbox>,
    pub runtimes: BTreeMap<Runtime, String>,
    pub capabilities: BTreeSet<Capability>,
    pub operations: BTreeSet<Operation>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub project: String,
    pub host: HostSpec,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lifecycle {
    pub project: String,
    pub host: String,
    pub generation: u64,
    pub sequence: u64,
    pub operation: Operation,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capacity {
    pub project: String,
    pub host: String,
    pub generation: u64,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Total schedulable budget, including work already admitted.
    pub total: Budget,
}

#[derive(Clone, Debug)]
pub struct Requirement {
    pub budget: Budget,
    pub os: Os,
    pub arch: Arch,
    pub sandbox: Sandbox,
    pub runtime: Runtime,
    pub capabilities: BTreeSet<Capability>,
}
