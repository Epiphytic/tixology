use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_agent_provider::{Feature, Fence, Kind, Provider};
use tixology_identity::managed_authority::valid_principal;

use crate::{Address, Definition, InvalidDefinition, Lookup};

impl Definition {
    pub fn digest(&self) -> Result<[u8; 32], InvalidDefinition> {
        if ![&self.provider, &self.project, &self.cluster]
            .into_iter()
            .all(|value| identifier(value))
            || !valid_principal(&self.operator)
            || !dns_label(&self.namespace)
            || matches!(
                self.namespace.as_str(),
                "default" | "kube-system" | "kube-public" | "kube-node-lease"
            )
            || ![&self.worker_account, &self.controller_account]
                .into_iter()
                .all(|value| dns_label(value) && value != "default")
            || self.worker_account == self.controller_account
            || !image_digest(&self.image)
            || self.resources(self.max_units).is_none()
            || !(1..=1024).contains(&self.max_concurrency)
            || !(1..=86_400).contains(&self.max_active_seconds)
            || self.provision_until_ms == 0
            || self.capabilities.len() > 32
            || !self.capabilities.iter().all(|value| identifier(value))
            || self.unit_cost == 0
            || !self
                .unit_cost
                .checked_mul(self.max_units.into())
                .is_some_and(|cost| cost <= self.max_cost)
        {
            return Err(InvalidDefinition);
        }
        hash(b"tixology/agent-kubernetes/definition/v1\0", self)
    }

    pub fn provider(&self) -> Result<Provider, InvalidDefinition> {
        Ok(Provider {
            kind: Kind::Managed,
            definition: self.digest()?,
            features: [Feature::Create, Feature::Destroy].into(),
            capabilities: self.capabilities.clone(),
            max_concurrency: self.max_concurrency,
            max_cost: self.max_cost,
            unit_cost: self.unit_cost,
        })
    }

    pub fn controller_rbac(&self) -> Result<[Value; 2], InvalidDefinition> {
        let digest = hex::encode(self.digest()?);
        let name = format!("tix-pods-{}", &digest[..32]);
        let metadata = json!({ "name": name, "namespace": self.namespace });
        Ok([
            json!({ "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": metadata,
                "rules": [{ "apiGroups": [""], "resources": ["pods"], "verbs": ["create", "get", "delete"] }] }),
            json!({ "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": metadata,
                "subjects": [{ "kind": "ServiceAccount", "name": self.controller_account, "namespace": self.namespace }],
                "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name } }),
        ])
    }

    pub(crate) fn address(&self, fence: &Fence) -> Option<Address> {
        let identity = hex::encode(hash(b"tixology/agent-kubernetes/pod-name/v1\0", fence).ok()?);
        Some(Address {
            cluster: self.cluster.clone(),
            namespace: self.namespace.clone(),
            name: format!("tix-{}", &identity[..48]),
        })
    }

    pub(crate) fn manifest(&self, lookup: &Lookup, create_operation: &str) -> Option<Value> {
        let [cpu, memory, storage] = self.resources(lookup.units)?;
        let resources = json!({ "cpu": format!("{cpu}m"), "memory": format!("{memory}Mi"), "ephemeral-storage": format!("{storage}Mi") });
        let owner = hash(b"tixology/agent-kubernetes/pod-owner/v1\0", &lookup.owner).ok()?;
        Some(json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": { "name": lookup.address.name, "namespace": lookup.address.namespace,
                "labels": { "app.kubernetes.io/managed-by": "tixology-kubernetes" },
                "annotations": { "tixology.dev/owner": hex::encode(owner), "tixology.dev/create-operation": create_operation,
                    "tixology.dev/definition": hex::encode(lookup.owner.definition) }
            },
            "spec": { "os": { "name": "linux" }, "nodeSelector": { "kubernetes.io/os": "linux" },
                "serviceAccountName": self.worker_account, "automountServiceAccountToken": false, "enableServiceLinks": false,
                "restartPolicy": "Never", "activeDeadlineSeconds": self.max_active_seconds, "terminationGracePeriodSeconds": 30,
                "hostNetwork": false, "hostPID": false, "hostIPC": false, "shareProcessNamespace": false,
                "securityContext": { "runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
                    "seccompProfile": { "type": "RuntimeDefault" } },
                "containers": [{ "name": "worker", "image": self.image, "workingDir": "/work", "imagePullPolicy": "IfNotPresent",
                    "securityContext": { "privileged": false, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
                        "capabilities": { "drop": ["ALL"] } },
                    "volumeMounts": [{ "name": "work", "mountPath": "/work" }],
                    "resources": { "requests": resources, "limits": resources }
                }], "volumes": [{ "name": "work", "emptyDir": { "sizeLimit": format!("{storage}Mi") } }]
            }
        }))
    }

    pub(crate) fn resources(&self, units: u32) -> Option<[u32; 3]> {
        if !(1..=self.max_units).contains(&units) {
            return None;
        }
        combine(
            [
                self.cpu_millis_per_unit,
                self.memory_mib_per_unit,
                self.storage_mib_per_unit,
            ],
            units,
        )
    }
}

fn combine([cpu, memory, storage]: [u32; 3], units: u32) -> Option<[u32; 3]> {
    [cpu, memory, storage]
        .into_iter()
        .all(|value| value > 0)
        .then_some(())?;
    Some([
        cpu.checked_mul(units)?,
        memory.checked_mul(units)?,
        storage.checked_mul(units)?,
    ])
}

fn image_digest(image: &str) -> bool {
    let Some((path, digest)) = image.split_once("@sha256:") else {
        return false;
    };
    let Some((registry, repository)) = path.split_once('/') else {
        return false;
    };
    let (host, port) = registry
        .split_once(':')
        .map_or((registry, None), |(host, port)| (host, Some(port)));
    path.len() <= 255
        && hex_digest(digest)
        && (host.contains('.') || port.is_some())
        && host.split('.').all(dns_label)
        && port.is_none_or(|port| port.parse::<u16>().is_ok_and(|port| port > 0))
        && repository.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
}

fn dns_label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(crate) fn hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn hash(domain: &[u8], value: &impl Serialize) -> Result<[u8; 32], InvalidDefinition> {
    Ok(Sha256::new()
        .chain_update(domain)
        .chain_update(serde_json::to_vec(value).map_err(|_| InvalidDefinition)?)
        .finalize()
        .into())
}
