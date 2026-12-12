//! Rust-native parser and ownership/security contract tests.

use majik_contact::*;

#[test]
fn contact_byte_entrypoint_rejects_duplicate_root_and_nested_keys() {
    let duplicate_root = br#"{
        "schemaVersion": 2,
        "schemaVersion": 2,
        "id": "alice",
        "fingerprint": "fingerprint",
        "keys": [],
        "publicKeyBase64": "",
        "mlKey": "",
        "edPublicKeyBase64": "",
        "mlDsaPublicKeyBase64": ""
    }"#;
    let error = MajikContact::from_json_slice(duplicate_root).unwrap_err();
    assert!(error.to_string().contains("duplicate JSON object key"));

    let duplicate_nested = br#"{
        "schemaVersion": 2,
        "id": "alice",
        "fingerprint": "fingerprint",
        "keys": [],
        "meta": { "profile": { "role": "user", "role": "admin" } },
        "publicKeyBase64": "",
        "mlKey": "",
        "edPublicKeyBase64": "",
        "mlDsaPublicKeyBase64": ""
    }"#;
    assert!(MajikContact::from_json_slice(duplicate_nested).is_err());
}

#[test]
fn contact_card_and_group_byte_entrypoints_reject_duplicate_keys() {
    let card = br#"{
        "schemaVersion": 2,
        "schemaVersion": 2,
        "id": "card",
        "label": "Alice",
        "fingerprint": "fingerprint",
        "keys": [],
        "publicKey": "",
        "mlKey": "",
        "edPublicKeyBase64": "",
        "mlDsaPublicKeyBase64": ""
    }"#;
    assert!(normalize_majik_contact_card_slice(card)
        .unwrap_err()
        .to_string()
        .contains("duplicate JSON object key"));

    let group = br#"{
        "id": "engineering",
        "id": "attacker-controlled",
        "isSystem": false,
        "meta": { "name": "Engineering" },
        "memberIds": []
    }"#;
    assert!(MajikContactGroup::from_json_slice(group)
        .unwrap_err()
        .to_string()
        .contains("duplicate JSON object key"));
}

#[test]
fn contact_string_entrypoint_uses_the_same_strict_parser() {
    let json = r#"{
        "schemaVersion": 2,
        "schemaVersion": 2,
        "id": "alice",
        "fingerprint": "fingerprint",
        "keys": [],
        "publicKeyBase64": "",
        "mlKey": "",
        "edPublicKeyBase64": "",
        "mlDsaPublicKeyBase64": ""
    }"#;
    assert!(MajikContact::from_json_str(json).is_err());
}

#[test]
fn strict_parsers_reject_oversized_documents_before_json_syntax_errors() {
    let contact = vec![b' '; SecurityLimits::MAX_CONTACT_JSON_BYTES + 1];
    assert!(MajikContact::from_json_slice(&contact)
        .unwrap_err()
        .to_string()
        .contains("document exceeds"));

    let card = vec![b' '; SecurityLimits::MAX_CONTACT_CARD_JSON_BYTES + 1];
    assert!(normalize_majik_contact_card_slice(&card)
        .unwrap_err()
        .to_string()
        .contains("document exceeds"));

    let group = vec![b' '; SecurityLimits::MAX_GROUP_JSON_BYTES + 1];
    assert!(MajikContactGroup::from_json_slice(&group)
        .unwrap_err()
        .to_string()
        .contains("document exceeds"));
}

#[test]
fn parsed_contact_and_group_models_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<MajikContact>();
    assert_send_sync::<MajikContactGroup>();
    assert_send_sync::<MajikContactMeta>();
    assert_send_sync::<MajikContactGroupMeta>();
}

#[test]
fn strict_contact_parser_accepts_canonical_v1_and_v2_payloads() {
    let v1 = br#"{
        "id": "legacy-contact",
        "fingerprint": "legacy-fingerprint",
        "publicKeyBase64": "AQID",
        "mlKey": "BAUG"
    }"#;
    let contact = MajikContact::from_json_slice(v1).unwrap();
    assert_eq!(contact.id(), "legacy-contact");
    assert_eq!(contact.to_json().unwrap().schema_version, 2);

    let v2 = br#"{
        "schemaVersion": 2,
        "id": "modern-contact",
        "fingerprint": "modern-fingerprint",
        "keys": [],
        "publicKeyBase64": "",
        "mlKey": "",
        "edPublicKeyBase64": "",
        "mlDsaPublicKeyBase64": ""
    }"#;
    let card_source = normalize_serialized_majik_contact_slice(v2).unwrap();
    assert_eq!(card_source.schema_version, 2);
    assert_eq!(card_source.id, "modern-contact");
}


#[test]
fn maximum_aggregate_key_contact_and_card_round_trip_with_strict_document_caps() {
    let key_bytes = vec![0x5a; SecurityLimits::MAX_PUBLIC_KEY_BYTES];
    let contact = MajikContact::new_v2(MajikContactDataV2 {
        id: "maximum-key-contact".into(),
        fingerprint: "maximum-key-fingerprint".into(),
        keys: vec![
            ContactPublicKeyEntry {
                id: ContactKeyId::X25519.into(),
                public_key: key_bytes.clone(),
            },
            ContactPublicKeyEntry {
                id: ContactKeyId::ML_KEM_768.into(),
                public_key: key_bytes.clone(),
            },
            ContactPublicKeyEntry {
                id: ContactKeyId::ED25519.into(),
                public_key: key_bytes.clone(),
            },
            ContactPublicKeyEntry {
                id: ContactKeyId::ML_DSA_87.into(),
                public_key: key_bytes,
            },
        ],
        ..Default::default()
    })
    .unwrap();

    let contact_json = serde_json::to_vec(&contact.to_json().unwrap()).unwrap();
    assert!(contact_json.len() > 8 * 1_024 * 1_024);
    assert!(contact_json.len() <= SecurityLimits::MAX_CONTACT_JSON_BYTES);
    let restored = MajikContact::from_json_slice(&contact_json).unwrap();
    assert_eq!(restored.get_public_keys(), contact.get_public_keys());

    let card_json = serde_json::to_vec(&contact.to_contact_card().unwrap()).unwrap();
    assert!(card_json.len() > 8 * 1_024 * 1_024);
    assert!(card_json.len() <= SecurityLimits::MAX_CONTACT_CARD_JSON_BYTES);
    let restored_card = normalize_majik_contact_card_slice(&card_json).unwrap();
    assert_eq!(restored_card.keys, contact.get_public_keys_base64());
}
