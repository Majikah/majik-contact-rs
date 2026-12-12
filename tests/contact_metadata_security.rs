//! Adversarial regression tests for bounded Contact metadata.

mod helpers;

use helpers::test_contact;
use majik_contact::*;
use serde_json::{json, Value};

fn meta_with_extra(key: &str, value: Value) -> MajikContactMeta {
    let mut meta = MajikContactMeta::default();
    meta.extra.insert(key.to_owned(), value);
    meta
}

#[test]
fn metadata_accepts_bounded_json_and_deep_copies_custom_values() {
    let mut source = meta_with_extra(
        "profile",
        json!({
            "roles": ["owner", "reviewer"],
            "preferences": {"theme": "dark", "compact": true},
            "score": 4.5
        }),
    );
    let copied = clone_contact_metadata(&source).unwrap();
    source.extra.insert("profile".into(), json!({"roles": []}));

    assert_eq!(
        copied.extra["profile"]["roles"],
        json!(["owner", "reviewer"])
    );
}

#[test]
fn metadata_rejects_forbidden_prototype_property_names() {
    for forbidden in ["__proto__", "prototype", "constructor"] {
        let meta = meta_with_extra(forbidden, json!({"polluted": true}));
        let error = validate_contact_metadata(&meta).unwrap_err();
        assert!(error.to_string().contains("forbidden property"));
    }
}

#[test]
fn metadata_enforces_per_string_array_depth_and_aggregate_string_limits() {
    let too_long = meta_with_extra(
        "long",
        json!("x".repeat(SecurityLimits::MAX_METADATA_STRING_LENGTH + 1)),
    );
    assert!(validate_contact_metadata(&too_long)
        .unwrap_err()
        .to_string()
        .contains("per-value"));

    let too_many_items = meta_with_extra(
        "array",
        Value::Array(vec![
            json!(0);
            SecurityLimits::MAX_METADATA_ARRAY_LENGTH + 1
        ]),
    );
    assert!(validate_contact_metadata(&too_many_items)
        .unwrap_err()
        .to_string()
        .contains("item limit"));

    let mut deep = json!("leaf");
    for _ in 0..9 {
        deep = json!({"nested": deep});
    }
    let too_deep = meta_with_extra("deep", deep);
    assert!(validate_contact_metadata(&too_deep)
        .unwrap_err()
        .to_string()
        .contains("nesting depth"));

    let mut aggregate = MajikContactMeta::default();
    for index in 0..17 {
        aggregate.extra.insert(
            format!("field-{index}"),
            json!("x".repeat(SecurityLimits::MAX_METADATA_STRING_LENGTH)),
        );
    }
    assert!(validate_contact_metadata(&aggregate)
        .unwrap_err()
        .to_string()
        .contains("aggregate string-size"));
}

#[test]
fn metadata_enforces_aggregate_property_and_node_budgets() {
    let mut too_many_properties = MajikContactMeta::default();
    for index in 0..=SecurityLimits::MAX_METADATA_PROPERTIES {
        too_many_properties
            .extra
            .insert(format!("field-{index}"), json!(index));
    }
    assert!(validate_contact_metadata(&too_many_properties)
        .unwrap_err()
        .to_string()
        .contains("property-count"));

    let nested_arrays = (0..256)
        .map(|_| Value::Array(vec![json!(0); 16]))
        .collect::<Vec<_>>();
    let too_many_nodes = meta_with_extra("nodes", Value::Array(nested_arrays));
    assert!(validate_contact_metadata(&too_many_nodes)
        .unwrap_err()
        .to_string()
        .contains("value-count"));
}

#[test]
fn metadata_mutators_are_atomic_when_validation_fails() {
    let mut contact = test_contact(9);
    contact.update_label("Valid label").unwrap();
    contact.update_notes("Existing note").unwrap();
    let before = contact.meta.clone();

    let too_long = "x".repeat(SecurityLimits::MAX_METADATA_STRING_LENGTH + 1);
    assert!(contact.update_notes(too_long).is_err());
    assert_eq!(contact.meta, before);

    let mut patch = MajikContactMeta::default();
    for index in 0..17 {
        patch.extra.insert(
            format!("field-{index}"),
            json!("x".repeat(SecurityLimits::MAX_METADATA_STRING_LENGTH)),
        );
    }
    assert!(contact.update_meta(patch).is_err());
    assert_eq!(contact.meta, before);
}

#[test]
fn constructor_and_serialization_revalidate_metadata() {
    let invalid = meta_with_extra("constructor", json!(true));
    let result = MajikContact::create_v2(MajikContactDataV2 {
        id: "contact".into(),
        fingerprint: "fingerprint".into(),
        keys: vec![ContactPublicKeyEntry {
            id: ContactKeyId::ED25519.into(),
            public_key: vec![1, 2, 3],
        }],
        meta: Some(invalid),
        majikah_registered: None,
    });
    assert!(result.is_err());

    let mut contact = test_contact(10);
    contact.meta.extra.insert("prototype".into(), json!("bad"));
    assert!(contact.to_json().is_err());
    assert!(contact.to_contact_card().is_err());
}

#[test]
fn v1_and_v2_json_normalization_rejects_unsafe_metadata() {
    let v2 = json!({
        "schemaVersion": 2,
        "id": "contact",
        "fingerprint": "fingerprint",
        "keys": [],
        "meta": {
            "label": "Contact",
            "constructor": {"polluted": true}
        },
        "publicKeyBase64": "",
        "mlKey": "",
        "edPublicKeyBase64": "",
        "mlDsaPublicKeyBase64": ""
    });
    assert!(normalize_serialized_majik_contact(v2)
        .unwrap_err()
        .to_string()
        .contains("metadata"));

    let mut v1 = serde_json::json!({
        "id": "legacy-contact",
        "fingerprint": "legacy-fingerprint",
        "publicKeyBase64": helpers::b64(&[1, 2, 3]),
        "mlKey": helpers::b64(&[4, 5, 6]),
        "meta": {"__proto__": {"polluted": true}}
    });
    assert!(normalize_serialized_majik_contact(v1.clone())
        .unwrap_err()
        .to_string()
        .contains("metadata"));

    v1["meta"] = json!({"label": "Legacy"});
    assert!(normalize_serialized_majik_contact(v1).is_ok());
}


#[test]
fn metadata_rejects_extension_keys_that_collide_with_flattened_fields() {
    for reserved in ["label", "notes", "blocked", "createdAt", "updatedAt"] {
        let meta = meta_with_extra(reserved, json!("ambiguous"));
        assert!(
            validate_contact_metadata(&meta)
                .unwrap_err()
                .to_string()
                .contains("collides"),
            "extension key {reserved} must not shadow a standard field"
        );
    }
}
