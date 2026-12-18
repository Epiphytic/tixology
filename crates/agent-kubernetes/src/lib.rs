//! Kubernetes provider, workload identity and broker custody contracts.

mod adapter;
mod custody;
mod definition;
mod model;

pub use model::*;

pub struct Kubernetes<A, S> {
    definition: Definition,
    pin: [u8; 32],
    api: A,
    scopes: S,
}

impl<A: KubernetesApi, S: ScopeApi> Kubernetes<A, S> {
    pub fn new(
        definition: Definition,
        pin: [u8; 32],
        api: A,
        scopes: S,
    ) -> Result<Self, InvalidDefinition> {
        if definition.digest()? != pin || definition.cluster != api.cluster() {
            return Err(InvalidDefinition);
        }
        Ok(Self {
            definition,
            pin,
            api,
            scopes,
        })
    }

    pub fn into_transports(self) -> (A, S) {
        (self.api, self.scopes)
    }
}
