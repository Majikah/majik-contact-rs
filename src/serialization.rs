//! Versioned contact and contact-card serialization.
//!
//! V2 is the canonical wire format. Unversioned V1 records remain accepted
//! through explicit migration and normalization helpers.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::errors::MajikContactError;
use crate::security::validate_contact_metadata;
use crate::key_id::is_valid_contact_key_id;
use crate::security_limits::SecurityLimits;
use crate::types::{
    MajikContactCard, MajikContactCardV2, SerializedContactPublicKeyEntry, SerializedMajikContact,
    SerializedMajikContactV2,
};
use crate::utils::{array_to_base64, base64_to_bytes, js_len};

type Result<T> = std::result::Result<T, MajikContactError>;

const CONTACT_ALIASES: [(&str, &str); 4] = [
    ("classic:x25519", "publicKeyBase64"),
    ("pq:ml-kem-768", "mlKey"),
    ("classic:ed25519", "edPublicKeyBase64"),
    ("pq:ml-dsa-87", "mlDsaPublicKeyBase64"),
];

const CARD_ALIASES: [(&str, &str); 4] = [
    ("classic:x25519", "publicKey"),
    ("pq:ml-kem-768", "mlKey"),
    ("classic:ed25519", "edPublicKeyBase64"),
    ("pq:ml-dsa-87", "mlDsaPublicKeyBase64"),
];

fn fail(message: impl Into<String>) -> MajikContactError {
    MajikContactError::new(message)
}

fn assert_identity(value: &str, name: &str, max: usize) -> Result<()> {
    if value.is_empty() || js_len(value) > max || value.chars().any(char::is_control) {
        return Err(fail(format!(
            "{name} must be a non-empty string of at most {max} characters without control characters"
        )));
    }
    Ok(())
}

fn assert_contact_identity(id: &str, fingerprint: &str, context: &str) -> Result<()> {
    assert_identity(
        id,
        &format!("{context} ID"),
        SecurityLimits::MAX_CONTACT_ID_LENGTH,
    )?;
    assert_identity(
        fingerprint,
        &format!("{context} fingerprint"),
        SecurityLimits::MAX_FINGERPRINT_LENGTH,
    )
}

fn decode_canonical_key(value: &str, context: &str) -> Result<Vec<u8>> {
    let max_encoded = 4 * SecurityLimits::MAX_PUBLIC_KEY_BYTES.div_ceil(3);
    if value.is_empty() || value.len() > max_encoded {
        return Err(fail(format!(
            "{context} must be a non-empty Base64 string within the encoded size limit"
        )));
    }

    let bytes = base64_to_bytes(value)
        .map_err(|e| MajikContactError::with_cause(format!("{context} is invalid Base64"), e))?;
    if bytes.is_empty()
        || bytes.len() > SecurityLimits::MAX_PUBLIC_KEY_BYTES
        || array_to_base64(&bytes) != value
    {
        return Err(fail(format!(
            "{context} must be non-empty canonical Base64 within the per-key size limit"
        )));
    }
    Ok(bytes)
}

fn normalize_key_entries(
    entries: Vec<SerializedContactPublicKeyEntry>,
    context: &str,
) -> Result<Vec<SerializedContactPublicKeyEntry>> {
    if entries.len() > SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT {
        return Err(fail(format!(
            "{context} exceeds the maximum of {} public keys",
            SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT
        )));
    }

    let mut seen = BTreeSet::new();
    let mut total_bytes = 0usize;
    for entry in &entries {
        if !is_valid_contact_key_id(&entry.id) {
            return Err(fail(format!(
                "{context} contains an invalid namespaced key identifier"
            )));
        }
        if !seen.insert(entry.id.as_str()) {
            return Err(fail(format!(
                "{context} contains duplicate public-key identifier: {}",
                entry.id
            )));
        }
        let bytes =
            decode_canonical_key(&entry.public_key, &format!("{context} key {}", entry.id))?;
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > SecurityLimits::MAX_TOTAL_PUBLIC_KEY_BYTES {
            return Err(fail(format!(
                "{context} exceeds the aggregate public-key byte limit"
            )));
        }
    }

    let mut normalized = entries;
    normalized.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(normalized)
}

fn get_bounded_alias(value: &Value, field: &str, context: &str) -> Result<String> {
    let alias = value.get(field).and_then(Value::as_str).ok_or_else(|| {
        fail(format!(
            "{context} compatibility alias {field} must be a string"
        ))
    })?;
    if alias.len() > 4 * SecurityLimits::MAX_PUBLIC_KEY_BYTES.div_ceil(3) {
        return Err(fail(format!(
            "{context} compatibility alias {field} exceeds the encoded size limit"
        )));
    }
    Ok(alias.to_owned())
}

fn assert_aliases_match(
    entries: &[SerializedContactPublicKeyEntry],
    value: &Value,
    aliases: &[(&str, &str)],
    context: &str,
) -> Result<()> {
    let by_id: BTreeMap<&str, &str> = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry.public_key.as_str()))
        .collect();
    for (id, field) in aliases {
        let alias = get_bounded_alias(value, field, context)?;
        let canonical = by_id.get(id).copied().unwrap_or("");
        if alias != canonical {
            return Err(fail(format!(
                "{context} compatibility alias {field} conflicts with canonical key {id}"
            )));
        }
    }
    Ok(())
}

fn build_legacy_entries(
    fields: &[(String, String, bool)],
    context: &str,
) -> Result<Vec<SerializedContactPublicKeyEntry>> {
    let mut entries = Vec::new();
    for (id, field, required) in fields {
        if field.is_empty() && !required {
            continue;
        }
        let bytes = decode_canonical_key(field, &format!("{context} legacy key field {id}"))?;
        entries.push(SerializedContactPublicKeyEntry {
            id: id.clone(),
            public_key: array_to_base64(&bytes),
        });
    }
    entries.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(entries)
}

fn alias_for(entries: &[SerializedContactPublicKeyEntry], id: &str) -> String {
    entries
        .iter()
        .find(|entry| entry.id == id)
        .map(|entry| entry.public_key.clone())
        .unwrap_or_default()
}

fn migrate_contact_value(value: Value) -> Result<SerializedMajikContactV2> {
    if !value.is_object() {
        return Err(fail("V1 serialized contact must be an object"));
    }
    if value.get("schemaVersion").is_some() {
        return Err(fail("V1 migration requires an unversioned contact record"));
    }

    let v1: SerializedMajikContact = serde_json::from_value(value.clone())
        .map_err(|e| MajikContactError::with_cause("V1 serialized contact is malformed", e))?;
    assert_contact_identity(&v1.id, &v1.fingerprint, "V1 contact")?;
    if let Some(meta) = &v1.meta {
        validate_contact_metadata(meta).map_err(|error| {
            MajikContactError::with_cause("V1 contact metadata is invalid", error)
        })?;
    }

    let fields = vec![
        (
            "classic:x25519".to_owned(),
            v1.public_key_base64.clone(),
            true,
        ),
        ("pq:ml-kem-768".to_owned(), v1.ml_key.clone(), true),
        (
            "classic:ed25519".to_owned(),
            v1.ed_public_key_base64.clone().unwrap_or_default(),
            false,
        ),
        (
            "pq:ml-dsa-87".to_owned(),
            v1.ml_dsa_public_key_base64.clone().unwrap_or_default(),
            false,
        ),
    ];
    let keys = build_legacy_entries(&fields, "V1 contact")?;

    Ok(SerializedMajikContactV2 {
        schema_version: 2,
        id: v1.id,
        fingerprint: v1.fingerprint,
        keys: keys.clone(),
        meta: v1.meta,
        majikah_registered: v1.majikah_registered,
        public_key_base64: alias_for(&keys, "classic:x25519"),
        ml_key: alias_for(&keys, "pq:ml-kem-768"),
        ed_public_key_base64: alias_for(&keys, "classic:ed25519"),
        ml_dsa_public_key_base64: alias_for(&keys, "pq:ml-dsa-87"),
    })
}

/// Migrates an unversioned V1 contact record into canonical V2 JSON form.
///
/// Required V1 X25519 and ML-KEM keys and any supplied optional signing keys
/// must already be canonical Base64. Migration preserves metadata and the
/// optional registration state, and does not infer any additional key types.
pub fn migrate_majik_contact_v1_to_v2(
    serialized: SerializedMajikContact,
) -> Result<SerializedMajikContactV2> {
    let value = serde_json::to_value(serialized)
        .map_err(|e| MajikContactError::with_cause("Failed to encode V1 contact", e))?;
    migrate_contact_value(value)
}

/// Validates and normalizes either an unversioned V1 or schemaVersion 2 contact.
///
/// V2 keys are sorted by ID; duplicate IDs, non-canonical Base64, unsupported
/// versions, mismatched aliases, and resource-limit violations are rejected.
pub fn normalize_serialized_majik_contact(value: Value) -> Result<SerializedMajikContactV2> {
    if !value.is_object() {
        return Err(fail("Serialized contact must be an object"));
    }

    match value.get("schemaVersion") {
        None => migrate_contact_value(value),
        Some(version) if version.as_u64() == Some(2) => {
            let mut v2: SerializedMajikContactV2 =
                serde_json::from_value(value.clone()).map_err(|e| {
                    MajikContactError::with_cause("V2 serialized contact is malformed", e)
                })?;
            assert_contact_identity(&v2.id, &v2.fingerprint, "V2 contact")?;
            if let Some(meta) = &v2.meta {
                validate_contact_metadata(meta).map_err(|error| {
                    MajikContactError::with_cause("V2 contact metadata is invalid", error)
                })?;
            }
            v2.keys = normalize_key_entries(v2.keys, "V2 contact")?;
            assert_aliases_match(&v2.keys, &value, &CONTACT_ALIASES, "V2 contact")?;
            Ok(v2)
        }
        Some(version) => Err(fail(format!(
            "Unsupported MajikContact schemaVersion: {version}"
        ))),
    }
}

fn migrate_card_value(value: Value) -> Result<MajikContactCardV2> {
    if !value.is_object() {
        return Err(fail("V1 contact card must be an object"));
    }
    if value.get("schemaVersion").is_some() {
        return Err(fail(
            "V1 card migration requires an unversioned contact card",
        ));
    }

    let card: MajikContactCard = serde_json::from_value(value)
        .map_err(|e| MajikContactError::with_cause("V1 contact card is malformed", e))?;
    assert_contact_identity(&card.id, &card.fingerprint, "V1 contact card")?;
    if js_len(&card.label) > SecurityLimits::MAX_METADATA_STRING_LENGTH {
        return Err(fail("V1 contact card label must be a bounded string"));
    }

    let fields = vec![
        ("classic:x25519".to_owned(), card.public_key.clone(), true),
        ("pq:ml-kem-768".to_owned(), card.ml_key.clone(), true),
        (
            "classic:ed25519".to_owned(),
            card.ed_public_key_base64.clone().unwrap_or_default(),
            false,
        ),
        (
            "pq:ml-dsa-87".to_owned(),
            card.ml_dsa_public_key_base64.clone().unwrap_or_default(),
            false,
        ),
    ];
    let keys = build_legacy_entries(&fields, "V1 contact card")?;
    Ok(MajikContactCardV2 {
        schema_version: 2,
        id: card.id,
        label: card.label,
        fingerprint: card.fingerprint,
        keys: keys.clone(),
        public_key: alias_for(&keys, "classic:x25519"),
        ml_key: alias_for(&keys, "pq:ml-kem-768"),
        ed_public_key_base64: alias_for(&keys, "classic:ed25519"),
        ml_dsa_public_key_base64: alias_for(&keys, "pq:ml-dsa-87"),
    })
}

/// Migrates an unversioned V1 contact card into canonical V2 form.
pub fn migrate_majik_contact_card_v1_to_v2(card: MajikContactCard) -> Result<MajikContactCardV2> {
    let value = serde_json::to_value(card)
        .map_err(|e| MajikContactError::with_cause("Failed to encode V1 contact card", e))?;
    migrate_card_value(value)
}

/// Validates and normalizes either an unversioned V1 or schemaVersion 2 card.
pub fn normalize_majik_contact_card(value: Value) -> Result<MajikContactCardV2> {
    if !value.is_object() {
        return Err(fail("Contact card must be an object"));
    }

    match value.get("schemaVersion") {
        None => migrate_card_value(value),
        Some(version) if version.as_u64() == Some(2) => {
            let mut v2: MajikContactCardV2 = serde_json::from_value(value.clone())
                .map_err(|e| MajikContactError::with_cause("V2 contact card is malformed", e))?;
            assert_contact_identity(&v2.id, &v2.fingerprint, "V2 contact card")?;
            if js_len(&v2.label) > SecurityLimits::MAX_METADATA_STRING_LENGTH {
                return Err(fail("V2 contact card label must be a bounded string"));
            }
            v2.keys = normalize_key_entries(v2.keys, "V2 contact card")?;
            assert_aliases_match(&v2.keys, &value, &CARD_ALIASES, "V2 contact card")?;
            Ok(v2)
        }
        Some(version) => Err(fail(format!(
            "Unsupported MajikContactCard schemaVersion: {version}"
        ))),
    }
}
