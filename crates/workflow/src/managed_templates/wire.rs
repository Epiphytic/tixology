use std::{collections::BTreeMap, fmt};

use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};

use super::{Id, MAX_REFERENCES, Version};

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
