//! Cross-version wire-format tests for V1 migration and canonical V2 serialization.

mod helpers;

use helpers::b64;
use majik_contact::*;

fn legacy_contact() -> SerializedMajikContact {
    SerializedMajikContact {
        id: "contact-legacy".into(),
        fingerprint: "fingerprint-legacy".into(),
        meta: Some(MajikContactMeta {
            label: Some("Legacy contact".into()),
            notes: Some("preserved note".into()),
            ..Default::default()
        }),
        public_key_base64: b64(&[1, 2, 3]),
        ml_key: b64(&[4, 5, 6]),
        majikah_registered: Some(false),
        ed_public_key_base64: Some(b64(&[7, 8])),
        ml_dsa_public_key_base64: None,
    }
}

#[test]
fn v1_contact_migration_emits_v2_with_sorted_keys_and_derived_aliases() {
    let v2 = migrate_majik_contact_v1_to_v2(legacy_contact()).unwrap();

    assert_eq!(v2.schema_version, 2);
    assert_eq!(v2.id, "contact-legacy");
    assert_eq!(v2.public_key_base64, b64(&[1, 2, 3]));
    assert_eq!(v2.ml_key, b64(&[4, 5, 6]));
    assert_eq!(v2.ed_public_key_base64, b64(&[7, 8]));
    assert_eq!(v2.ml_dsa_public_key_base64, "");
    assert_eq!(v2.majikah_registered, Some(false));
    assert_eq!(v2.meta.as_ref().unwrap().extra.len(), 0);
    assert_eq!(
        v2.keys
            .iter()
            .map(|key| key.id.as_str())
            .collect::<Vec<_>>(),
        vec![
            ContactKeyId::ED25519,
            ContactKeyId::X25519,
            ContactKeyId::ML_KEM_768
        ]
    );

    let normalized =
        normalize_serialized_majik_contact(serde_json::to_value(&v2).unwrap()).unwrap();
    assert_eq!(normalized, v2);
}

#[test]
fn v1_contact_migration_rejects_invalid_or_noncanonical_key_material() {
    let mut v1 = legacy_contact();
    v1.public_key_base64 = "AQI".into();
    assert!(migrate_majik_contact_v1_to_v2(v1)
        .unwrap_err()
        .to_string()
        .contains("canonical Base64"));

    let mut v1 = legacy_contact();
    v1.ml_key = "not base64".into();
    assert!(migrate_majik_contact_v1_to_v2(v1).is_err());
}

#[test]
fn v2_normalization_preserves_future_namespaced_ids_and_sorts_them() {
    let value = serde_json::json!({
        "schemaVersion": 2,
        "id": "future-contact",
        "fingerprint": "future-fingerprint",
        "keys": [
            {"id": "pq:ml-dsa-87", "publicKey": b64(&[3, 4])},
            {"id": "future:algorithm-v9", "publicKey": b64(&[5, 6])},
            {"id": "classic:ed25519", "publicKey": b64(&[1, 2])}
        ],
        "meta": {"label": "Future"},
        "publicKeyBase64": "",
        "mlKey": "",
        "edPublicKeyBase64": b64(&[1, 2]),
        "mlDsaPublicKeyBase64": b64(&[3, 4])
    });

    let normalized = normalize_serialized_majik_contact(value).unwrap();
    assert_eq!(
        normalized
            .keys
            .iter()
            .map(|key| key.id.as_str())
            .collect::<Vec<_>>(),
        vec![
            ContactKeyId::ED25519,
            "future:algorithm-v9",
            ContactKeyId::ML_DSA_87
        ]
    );
}

#[test]
fn v2_normalization_rejects_duplicate_ids_alias_conflicts_and_unsupported_versions() {
    let mut value =
        serde_json::to_value(migrate_majik_contact_v1_to_v2(legacy_contact()).unwrap()).unwrap();

    value["keys"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": ContactKeyId::ED25519,
            "publicKey": b64(&[99])
        }));
    assert!(normalize_serialized_majik_contact(value)
        .unwrap_err()
        .to_string()
        .contains("duplicate"));

    let mut value = serde_json::to_value(
        migrate_majik_contact_v1_to_v2(legacy_contact()).unwrap()
    )
    .unwrap();
    value["publicKeyBase64"] = serde_json::json!(b64(&[99]));
    assert!(normalize_serialized_majik_contact(value)
        .unwrap_err()
        .to_string()
        .contains("conflicts"));

    let unsupported = serde_json::json!({
        "schemaVersion": 3,
        "id": "contact",
        "fingerprint": "fingerprint"
    });
    assert!(normalize_serialized_majik_contact(unsupported)
        .unwrap_err()
        .to_string()
        .contains("Unsupported"));
}

#[test]
fn v1_and_v2_contact_cards_normalize_to_the_same_v2_contract() {
    let v1 = MajikContactCard {
        id: "card-001".into(),
        public_key: b64(&[1, 2, 3]),
        fingerprint: "card-fingerprint".into(),
        label: "Card".into(),
        ml_key: b64(&[4, 5]),
        ed_public_key_base64: Some(b64(&[6, 7])),
        ml_dsa_public_key_base64: None,
    };
    let v2 = migrate_majik_contact_card_v1_to_v2(v1).unwrap();

    assert_eq!(v2.schema_version, 2);
    assert_eq!(v2.public_key, b64(&[1, 2, 3]));
    assert_eq!(v2.ml_key, b64(&[4, 5]));
    assert_eq!(v2.ed_public_key_base64, b64(&[6, 7]));
    assert_eq!(v2.ml_dsa_public_key_base64, "");
    let normalized = normalize_majik_contact_card(serde_json::to_value(&v2).unwrap()).unwrap();
    assert_eq!(normalized, v2);
}

#[test]
fn contact_from_json_accepts_v1_and_v2_and_to_json_always_emits_v2() {
    let v1 = legacy_contact();
    let from_v1 = MajikContact::from_json_v1(v1.clone()).unwrap();
    let serialized_v2 = from_v1.to_json();

    assert_eq!(serialized_v2.schema_version, 2);
    assert_eq!(serialized_v2.keys, from_v1.get_public_keys_base64());
    assert_eq!(serialized_v2.public_key_base64, b64(&[1, 2, 3]));

    let from_v2 = MajikContact::from_json(serde_json::to_value(&serialized_v2).unwrap()).unwrap();
    assert_eq!(from_v2, from_v1);

    let from_v1_value = MajikContact::from_json(serde_json::to_value(v1).unwrap()).unwrap();
    assert_eq!(from_v1_value.id(), from_v1.id());
    assert_eq!(from_v1_value.fingerprint(), from_v1.fingerprint());
    assert_eq!(from_v1_value.get_public_keys(), from_v1.get_public_keys());
    assert_eq!(from_v1_value.meta.label, from_v1.meta.label);
    assert_eq!(from_v1_value.meta.notes, from_v1.meta.notes);
}

#[test]
fn invalid_v2_alias_is_not_silently_repaired_by_contact_constructor() {
    let mut v2 =
        serde_json::to_value(migrate_majik_contact_v1_to_v2(legacy_contact()).unwrap()).unwrap();
    v2["mlKey"] = serde_json::json!("");

    let error = MajikContact::from_json(v2).unwrap_err();
    assert!(error.to_string().contains("compatibility alias"));
}
