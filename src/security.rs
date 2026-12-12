//! Defensive validation for untrusted contact metadata.
//!
//! Typed metadata is traversed directly: validation does not first serialize the
//! entire structure into another JSON tree. This keeps validation bounded before
//! the defensive clone is made and avoids temporary whole-document allocations.

use serde_json::Value;

use crate::errors::MajikContactError;
use crate::security_limits::SecurityLimits;
use crate::types::MajikContactMeta;
use crate::utils::js_len;

type Result<T> = std::result::Result<T, MajikContactError>;

const FORBIDDEN_METADATA_KEYS: [&str; 3] = ["__proto__", "prototype", "constructor"];
const STANDARD_METADATA_KEYS: [&str; 5] = ["label", "notes", "blocked", "createdAt", "updatedAt"];

#[derive(Default)]
struct MetadataBudget {
    nodes: usize,
    properties: usize,
    string_length: usize,
}

fn fail(message: impl Into<String>) -> MajikContactError {
    MajikContactError::new(message)
}

fn add_node(budget: &mut MetadataBudget) -> Result<()> {
    budget.nodes = budget.nodes.saturating_add(1);
    if budget.nodes > SecurityLimits::MAX_METADATA_NODES {
        return Err(fail(
            "Contact metadata exceeds the aggregate value-count limit",
        ));
    }
    Ok(())
}

fn add_properties(count: usize, budget: &mut MetadataBudget) -> Result<()> {
    budget.properties = budget.properties.saturating_add(count);
    if budget.properties > SecurityLimits::MAX_METADATA_PROPERTIES {
        return Err(fail(
            "Contact metadata exceeds the aggregate property-count limit",
        ));
    }
    Ok(())
}

fn validate_string(value: &str, budget: &mut MetadataBudget) -> Result<()> {
    let length = js_len(value);
    if length > SecurityLimits::MAX_METADATA_STRING_LENGTH {
        return Err(fail(
            "Contact metadata string exceeds the per-value size limit",
        ));
    }
    budget.string_length = budget.string_length.saturating_add(length);
    if budget.string_length > SecurityLimits::MAX_METADATA_TOTAL_STRING_LENGTH {
        return Err(fail(
            "Contact metadata exceeds the aggregate string-size limit",
        ));
    }
    Ok(())
}

fn validate_value(value: &Value, depth: usize, budget: &mut MetadataBudget) -> Result<()> {
    add_node(budget)?;
    if depth > SecurityLimits::MAX_METADATA_DEPTH {
        return Err(fail(
            "Contact metadata exceeds maximum nesting depth",
        ));
    }

    match value {
        Value::Null | Value::Bool(_) => Ok(()),
        Value::Number(number) => {
            if number.as_f64().is_some_and(|value| value.is_finite()) {
                Ok(())
            } else {
                Err(fail(
                    "Contact metadata must contain finite JSON numbers only",
                ))
            }
        }
        Value::String(value) => validate_string(value, budget),
        Value::Array(values) => {
            if values.len() > SecurityLimits::MAX_METADATA_ARRAY_LENGTH {
                return Err(fail(
                    "Contact metadata array exceeds the item limit",
                ));
            }
            for value in values {
                validate_value(value, depth + 1, budget)?;
            }
            Ok(())
        }
        Value::Object(properties) => {
            add_properties(properties.len(), budget)?;
            for (key, value) in properties {
                if FORBIDDEN_METADATA_KEYS.contains(&key.as_str()) {
                    return Err(fail(
                        "Contact metadata contains a forbidden property name",
                    ));
                }
                validate_value(value, depth + 1, budget)?;
            }
            Ok(())
        }
    }
}

fn validate_optional_string(
    value: Option<&str>,
    budget: &mut MetadataBudget,
) -> Result<()> {
    if let Some(value) = value {
        add_properties(1, budget)?;
        add_node(budget)?;
        validate_string(value, budget)?;
    }
    Ok(())
}

/// Validates all standard and custom metadata fields without mutating or cloning the input.
///
/// The root metadata object, each present standard field, and every nested custom
/// JSON value share the same node, property, depth, and aggregate string budgets.
pub fn validate_contact_metadata(meta: &MajikContactMeta) -> Result<()> {
    let mut budget = MetadataBudget::default();
    add_node(&mut budget)?;

    validate_optional_string(meta.label.as_deref(), &mut budget)?;
    validate_optional_string(meta.notes.as_deref(), &mut budget)?;
    if meta.blocked.is_some() {
        add_properties(1, &mut budget)?;
        add_node(&mut budget)?;
    }
    validate_optional_string(meta.created_at.as_deref(), &mut budget)?;
    validate_optional_string(meta.updated_at.as_deref(), &mut budget)?;

    add_properties(meta.extra.len(), &mut budget)?;
    for (key, value) in &meta.extra {
        if FORBIDDEN_METADATA_KEYS.contains(&key.as_str()) {
            return Err(fail(
                "Contact metadata contains a forbidden property name",
            ));
        }
        if STANDARD_METADATA_KEYS.contains(&key.as_str()) {
            return Err(fail(
                "Contact metadata extension key collides with a standard metadata field",
            ));
        }
        validate_value(value, 1, &mut budget)?;
    }

    Ok(())
}

/// Validates and returns a detached metadata copy.
///
/// Validation runs before cloning, and the clone is an ordinary owned Rust clone;
/// it does not perform a serialize/deserialize round trip.
pub fn clone_contact_metadata(meta: &MajikContactMeta) -> Result<MajikContactMeta> {
    validate_contact_metadata(meta)?;
    Ok(meta.clone())
}
