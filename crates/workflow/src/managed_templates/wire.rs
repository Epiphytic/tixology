use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};

use super::{ArtifactRef, Id, MAX_REFERENCES, Version};

pub(super) fn optional_environment<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<Id, Version>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Environment>::deserialize(deserializer).map(|map| map.map(|map| map.0))
}

struct Environment(BTreeMap<Id, Version>);

impl<'de> Deserialize<'de> for Environment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EnvironmentVisitor;

        impl<'de> Visitor<'de> for EnvironmentVisitor {
            type Value = Environment;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("environment variable names mapped to versioned references")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Environment, A::Error> {
                let mut result = BTreeMap::new();
                while let Some((key, value)) = entries.next_entry()? {
                    if result.len() >= MAX_REFERENCES {
                        return Err(A::Error::custom("too many environment references"));
                    }
                    if result.insert(key, value).is_some() {
                        return Err(A::Error::custom("duplicate environment variable"));
                    }
                }
                Ok(Environment(result))
            }
        }

        deserializer.deserialize_map(EnvironmentVisitor)
    }
}

pub(super) fn optional_plugins<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeSet<ArtifactRef>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Plugins>::deserialize(deserializer).map(|plugins| plugins.map(|plugins| plugins.0))
}

struct Plugins(BTreeSet<ArtifactRef>);

impl<'de> Deserialize<'de> for Plugins {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PluginsVisitor;

        impl<'de> Visitor<'de> for PluginsVisitor {
            type Value = Plugins;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a bounded sequence of uniquely named plugin references")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<Plugins, A::Error> {
                let mut plugins = BTreeMap::new();
                while let Some(reference) = entries.next_element::<ArtifactRef>()? {
                    if plugins.len() >= MAX_REFERENCES {
                        return Err(A::Error::custom("too many plugin references"));
                    }
                    if plugins.insert(reference.name.clone(), reference).is_some() {
                        return Err(A::Error::custom("duplicate plugin name"));
                    }
                }
                Ok(Plugins(plugins.into_values().collect()))
            }
        }

        deserializer.deserialize_seq(PluginsVisitor)
    }
}
