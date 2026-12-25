//! Strict, depth-bounded TOML and duplicate-key-rejecting JSON parsers.

use std::{collections::BTreeSet, fmt};

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use toml_edit::{Array, DocumentMut, Item, TableLike, Value as TomlValue};

use crate::{MAX_NESTING_DEPTH, error::ConfigError};

pub fn parse_toml_to_value(input: &str) -> Result<Value, ConfigError> {
    let doc = input
        .parse::<DocumentMut>()
        .map_err(|err| format_toml_parse_error(input, &err))?;
    convert_table_like(doc.as_table(), 0)
}

fn byte_offset_to_line_col(input: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(input.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for b in input.as_bytes().iter().take(clamped) {
        if *b == b'\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

fn format_toml_parse_error(input: &str, err: &toml_edit::TomlError) -> ConfigError {
    let raw_message = err.message();
    let safe_message = if raw_message.contains("duplicate key") {
        "duplicate key"
    } else if raw_message.contains('`') || raw_message.contains('"') {
        "invalid TOML syntax"
    } else {
        raw_message
    };
    let message = match err.span() {
        Some(span) => {
            let (line, col) = byte_offset_to_line_col(input, span.start);
            format!("TOML parse error at line {line}, column {col}: {safe_message}")
        }
        None => format!("TOML parse error: {safe_message}"),
    };
    ConfigError::new("toml_parse_error", message)
}

fn convert_table_like(table: &dyn TableLike, depth: usize) -> Result<Value, ConfigError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ConfigError::new(
            "nesting_depth_exceeded",
            format!("configuration exceeds maximum nesting depth of {MAX_NESTING_DEPTH}"),
        ));
    }
    let mut map = Map::new();
    for (key, item) in table.iter() {
        let converted = convert_item(item, depth + 1)?;
        if map.insert(key.to_owned(), converted).is_some() {
            return Err(ConfigError::new("duplicate_key", "duplicate TOML key"));
        }
    }
    Ok(Value::Object(map))
}

fn convert_item(item: &Item, depth: usize) -> Result<Value, ConfigError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ConfigError::new(
            "nesting_depth_exceeded",
            format!("configuration exceeds maximum nesting depth of {MAX_NESTING_DEPTH}"),
        ));
    }
    match item {
        Item::Value(value) => convert_value(value, depth),
        Item::Table(table) => convert_table_like(table, depth),
        Item::ArrayOfTables(tables) => {
            let mut items = Vec::with_capacity(tables.len());
            for table in tables {
                items.push(convert_table_like(table, depth + 1)?);
            }
            Ok(Value::Array(items))
        }
        Item::None => Err(ConfigError::new(
            "toml_parse_error",
            "unexpected empty TOML item",
        )),
    }
}

fn convert_value(value: &TomlValue, depth: usize) -> Result<Value, ConfigError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ConfigError::new(
            "nesting_depth_exceeded",
            format!("configuration exceeds maximum nesting depth of {MAX_NESTING_DEPTH}"),
        ));
    }
    match value {
        TomlValue::String(s) => Ok(Value::String(s.value().clone())),
        TomlValue::Integer(i) => Ok(Value::Number(Number::from(*i.value()))),
        TomlValue::Float(f) => {
            let raw = *f.value();
            if !raw.is_finite() {
                return Err(ConfigError::new(
                    "invalid_number",
                    "non-finite floating-point values (NaN/Infinity) are forbidden",
                ));
            }
            Number::from_f64(raw)
                .map(Value::Number)
                .ok_or_else(|| ConfigError::new("invalid_number", "invalid floating-point value"))
        }
        TomlValue::Boolean(b) => Ok(Value::Bool(*b.value())),
        TomlValue::Datetime(dt) => Ok(Value::String(dt.value().to_string())),
        TomlValue::Array(arr) => convert_array(arr, depth + 1),
        TomlValue::InlineTable(tbl) => convert_table_like(tbl, depth + 1),
    }
}

fn convert_array(array: &Array, depth: usize) -> Result<Value, ConfigError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ConfigError::new(
            "nesting_depth_exceeded",
            format!("configuration exceeds maximum nesting depth of {MAX_NESTING_DEPTH}"),
        ));
    }
    let mut items = Vec::with_capacity(array.len());
    for elem in array.iter() {
        items.push(convert_value(elem, depth)?);
    }
    Ok(Value::Array(items))
}

pub fn parse_json_unique(input: &str) -> Result<Value, ConfigError> {
    let mut de = serde_json::Deserializer::from_str(input);
    let value = DepthUniqueSeed(0)
        .deserialize(&mut de)
        .map_err(|err| classify_json_error(&err))?;
    de.end().map_err(|err| {
        ConfigError::new(
            "json_parse_error",
            format!(
                "invalid JSON at line {}, column {}",
                err.line(),
                err.column()
            ),
        )
    })?;
    Ok(value)
}

fn classify_json_error(err: &serde_json::Error) -> ConfigError {
    let message = err.to_string();
    if message.contains("duplicate key") {
        ConfigError::new("duplicate_key", "duplicate key in JSON object")
    } else if message.contains("maximum nesting depth") {
        ConfigError::new(
            "nesting_depth_exceeded",
            format!("JSON exceeds maximum nesting depth of {MAX_NESTING_DEPTH}"),
        )
    } else if message.contains("non-finite floating-point") {
        ConfigError::new(
            "invalid_number",
            "non-finite floating-point value is forbidden",
        )
    } else {
        ConfigError::new(
            "json_parse_error",
            format!(
                "invalid JSON at line {}, column {}",
                err.line(),
                err.column()
            ),
        )
    }
}

struct DepthUniqueSeed(usize);

impl<'de> DeserializeSeed<'de> for DepthUniqueSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        if self.0 > MAX_NESTING_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "JSON exceeds maximum nesting depth of {MAX_NESTING_DEPTH}"
            )));
        }
        deserializer.deserialize_any(UniqueValueVisitor(self.0))
    }
}

struct UniqueValueVisitor(usize);

impl<'de> Visitor<'de> for UniqueValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite floating-point value is forbidden"))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(DepthUniqueSeed(self.0 + 1))? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut map = Map::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = access.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom("duplicate key in JSON object"));
            }
            let val = access.next_value_seed(DepthUniqueSeed(self.0 + 1))?;
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }
}
