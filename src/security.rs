//! Defensive validation for untrusted contact metadata.
//!
//! Rust values cannot contain JavaScript accessors, proxies, undefined values,
//! or cyclic serde_json::Value graphs, but they can still be oversized or
//! carry prototype-pollution property names in JSON objects. This module
//! mirrors the TypeScript aggregate budgets and validates at every boundary.

use serde_json::Value;

use crate::errors::MajikContactError;
use crate::security_limits::SecurityLimits;
use crate::types::MajikContactMeta;
use crate::utils::js_len;

type Result<T> = std::result::Result<T, MajikContactError>;

const FORBIDDEN_METADATA_KEYS: [&str; 3] = ["__proto__", "prototype", "constructor"];

#[derive(Default)]
struct MetadataBudget {
    nodes: usize,
    properties: usize,
    string_length: usize,
}

fn fail(message: impl Into<String>) -> MajikContactError {
    MajikContactError::new(message)
}

fn validate_value(
    value: &Value,
    path: &str,
    depth: usize,
    budget: &mut MetadataBudget,
) -> Result<()> {
    budget.nodes = budget.nodes.saturating_add(1);
    if budget.nodes > SecurityLimits::MAX_METADATA_NODES {
        return Err(fail(
            "Contact metadata exceeds the aggregate value-count limit",
        ));
    }
    if depth > SecurityLimits::MAX_METADATA_DEPTH {
        return Err(fail(format!(
            "Contact metadata exceeds maximum nesting depth at {path}"
        )));
    }

    match value {
        Value::Null | Value::Bool(_) => Ok(()),
        Value::Number(number) => {
            if number.as_f64().is_some_and(|value| value.is_finite()) {
                Ok(())
            } else {
                Err(fail(format!(
                    "Contact metadata at {path} must contain finite JSON numbers only"
                )))
            }
        }
        Value::String(value) => {
            let length = js_len(value);
            if length > SecurityLimits::MAX_METADATA_STRING_LENGTH {
                return Err(fail(format!(
                    "Contact metadata string at {path} exceeds the per-value size limit"
                )));
            }
            budget.string_length = budget.string_length.saturating_add(length);
            if budget.string_length > SecurityLimits::MAX_METADATA_TOTAL_STRING_LENGTH {
                return Err(fail(
                    "Contact metadata exceeds the aggregate string-size limit",
                ));
            }
            Ok(())
        }
        Value::Array(values) => {
            if values.len() > SecurityLimits::MAX_METADATA_ARRAY_LENGTH {
                return Err(fail(format!(
                    "Contact metadata array at {path} exceeds the item limit"
                )));
            }
            for (index, value) in values.iter().enumerate() {
                validate_value(value, &format!("{path}[{index}]"), depth + 1, budget)?;
            }
            Ok(())
        }
        Value::Object(properties) => {
            budget.properties = budget.properties.saturating_add(properties.len());
            if budget.properties > SecurityLimits::MAX_METADATA_PROPERTIES {
                return Err(fail(
                    "Contact metadata exceeds the aggregate property-count limit",
                ));
            }
            for (key, value) in properties {
                if FORBIDDEN_METADATA_KEYS.contains(&key.as_str()) {
                    return Err(fail(format!(
                        "Contact metadata contains a forbidden property name at {path}.{key}"
                    )));
                }
                validate_value(value, &format!("{path}.{key}"), depth + 1, budget)?;
            }
            Ok(())
        }
    }
}

/// Validates all standard and custom metadata fields without mutating the input.
///
/// The entire metadata object shares one budget, including standard fields
/// (label, notes, timestamps) and every nested custom value in extra.
pub fn validate_contact_metadata(meta: &MajikContactMeta) -> Result<()> {
    let value = serde_json::to_value(meta).map_err(|error| {
        MajikContactError::with_cause("Contact metadata is not serializable", error)
    })?;
    if !value.is_object() {
        return Err(fail("Contact metadata must be an object"));
    }

    validate_value(&value, "meta", 0, &mut MetadataBudget::default())
}

/// Deep-clones and validates a metadata structure before it is stored.
///
/// The returned value is detached from the caller's input. In Rust this is
/// naturally achieved by serializing to an owned JSON value and deserializing
/// it back into the typed model after validation.
pub fn clone_contact_metadata(meta: &MajikContactMeta) -> Result<MajikContactMeta> {
    validate_contact_metadata(meta)?;
    let value = serde_json::to_value(meta).map_err(|error| {
        MajikContactError::with_cause("Contact metadata is not serializable", error)
    })?;
    serde_json::from_value(value)
        .map_err(|error| MajikContactError::with_cause("Contact metadata clone failed", error))
}
