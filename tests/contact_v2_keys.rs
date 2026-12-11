//! Focused regression tests for the algorithm-indexed byte-native Contact API.

mod helpers;

use helpers::b64;
use majik_contact::*;

fn v2_contact(keys: Vec<ContactPublicKeyEntry>) -> MajikContact {
    MajikContact::new_v2(MajikContactDataV2 {
        id: "contact-001".into(),
        fingerprint: "fingerprint-001".into(),
        keys,
        meta: None,
        majikah_registered: None,
    })
    .unwrap()
}

fn key(id: &str, bytes: &[u8]) -> ContactPublicKeyEntry {
    ContactPublicKeyEntry {
        id: id.into(),
        public_key: bytes.to_vec(),
    }
}

#[test]
fn key_identifier_namespace_matches_typescript_and_accepts_future_ids() {
    assert_eq!(ContactKeyId::X25519, "classic:x25519");
    assert_eq!(ContactKeyId::ED25519, "classic:ed25519");
    assert_eq!(ContactKeyId::ML_KEM_768, "pq:ml-kem-768");
    assert_eq!(ContactKeyId::ML_DSA_87, "pq:ml-dsa-87");
    assert_eq!(ContactKeyId::SLH_DSA_SHAKE_256F, "pq:slh-dsa-shake-256f");
    assert_eq!(ContactKeyId::FN_DSA_1024, "pq:fn-dsa-1024");
    assert_eq!(ContactKeyId::LMS, "pq:lms");
    assert_eq!(ContactKeyId::SOL, "web3:sol");

    assert!(is_valid_contact_key_id("future:algorithm-v9"));
    assert!(is_valid_contact_key_id("pq:vendor.key_1"));
    assert!(!is_valid_contact_key_id("Classic:x25519"));
    assert!(!is_valid_contact_key_id(":x25519"));
    assert!(!is_valid_contact_key_id("classic:"));
    assert!(!is_valid_contact_key_id("classic:x25519:extra"));
    assert!(!is_valid_contact_key_id("classic:x25519/extra"));
    assert!(!is_valid_contact_key_id(&format!(
        "custom:{}",
        "x".repeat(120)
    )));
    assert!(!is_valid_contact_key_id("custom:contains space"));
}

#[test]
fn v2_constructor_stores_keys_in_deterministic_identifier_order() {
    let contact = v2_contact(vec![
        key(ContactKeyId::ML_DSA_87, &[3, 4]),
        key(ContactKeyId::X25519, &[1, 2]),
        key("future:algorithm-v9", &[5, 6]),
    ]);

    let ids: Vec<_> = contact
        .get_public_keys()
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    assert_eq!(
        ids,
        vec![
            ContactKeyId::X25519,
            "future:algorithm-v9",
            ContactKeyId::ML_DSA_87
        ]
    );
    assert_eq!(
        contact.get_public_key_base64(ContactKeyId::X25519).unwrap(),
        Some(b64(&[1, 2]))
    );
}

#[test]
fn getters_return_defensive_copies() {
    let contact = v2_contact(vec![key(ContactKeyId::ED25519, &[1, 2, 3])]);

    let mut bytes = contact
        .get_public_key(ContactKeyId::ED25519)
        .unwrap()
        .unwrap();
    bytes[0] = 99;
    assert_eq!(
        contact.get_public_key(ContactKeyId::ED25519).unwrap(),
        Some(vec![1, 2, 3])
    );

    let mut entries = contact.get_public_keys();
    entries[0].public_key[0] = 88;
    entries[0].id.push_str("-changed");
    assert_eq!(contact.get_public_keys()[0].id, ContactKeyId::ED25519);
    assert_eq!(contact.get_public_keys()[0].public_key, vec![1, 2, 3]);
}

#[test]
fn set_and_remove_key_operations_keep_legacy_aliases_synchronized() {
    let mut contact = v2_contact(vec![key(ContactKeyId::X25519, &[1; 32])]);

    assert!(!contact.has_public_key(ContactKeyId::ED25519).unwrap());
    contact
        .set_public_key(ContactKeyId::ED25519, [7u8, 8, 9])
        .unwrap();
    assert!(contact.has_public_key(ContactKeyId::ED25519).unwrap());
    assert_eq!(contact.ed_public_key_base64(), b64(&[7, 8, 9]));

    contact
        .set_public_key_base64(ContactKeyId::ML_DSA_87, &b64(&[10, 11, 12]))
        .unwrap();
    assert_eq!(contact.ml_dsa_public_key_base64(), b64(&[10, 11, 12]));

    assert!(contact.remove_public_key(ContactKeyId::ED25519).unwrap());
    assert!(!contact.remove_public_key(ContactKeyId::ED25519).unwrap());
    assert_eq!(contact.ed_public_key_base64(), "");
    assert_eq!(contact.id(), "contact-001");
    assert_eq!(contact.fingerprint(), "fingerprint-001");
}

#[test]
fn malformed_identifiers_and_noncanonical_base64_are_rejected() {
    let mut contact = v2_contact(vec![key(ContactKeyId::X25519, &[1; 32])]);
    assert!(contact.get_public_key("not-a-namespaced-id").is_err());
    assert!(contact.set_public_key("bad id:key", [1u8]).is_err());
    assert!(contact.set_public_key(ContactKeyId::ED25519, []).is_err());
    assert!(contact
        .set_public_key_base64(ContactKeyId::ED25519, "AQI")
        .is_err());
    assert!(contact
        .set_public_key_base64(ContactKeyId::ED25519, "AQ ID")
        .is_err());
}

#[test]
fn constructor_rejects_duplicate_ids_and_resource_limit_violations() {
    let duplicate = MajikContact::new_v2(MajikContactDataV2 {
        id: "contact".into(),
        fingerprint: "fingerprint".into(),
        keys: vec![
            key(ContactKeyId::ED25519, &[1]),
            key(ContactKeyId::ED25519, &[2]),
        ],
        ..Default::default()
    });
    assert!(duplicate.unwrap_err().to_string().contains("Duplicate"));

    let too_many = (0..=SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT)
        .map(|n| key(&format!("custom:key-{n}"), &[1]))
        .collect();
    assert!(MajikContact::new_v2(MajikContactDataV2 {
        id: "contact".into(),
        fingerprint: "fingerprint".into(),
        keys: too_many,
        ..Default::default()
    })
    .unwrap_err()
    .to_string()
    .contains("more than"));

    assert!(MajikContact::new_v2(MajikContactDataV2 {
        id: "x".repeat(SecurityLimits::MAX_CONTACT_ID_LENGTH + 1),
        fingerprint: "fingerprint".into(),
        keys: vec![],
        ..Default::default()
    })
    .is_err());

    assert!(MajikContact::new_v2(MajikContactDataV2 {
        id: "contact".into(),
        fingerprint: "f".repeat(SecurityLimits::MAX_FINGERPRINT_LENGTH + 1),
        keys: vec![],
        ..Default::default()
    })
    .is_err());
}

#[test]
fn key_byte_and_aggregate_limits_are_enforced_without_partial_mutation() {
    let too_large = vec![0u8; SecurityLimits::MAX_PUBLIC_KEY_BYTES + 1];
    assert!(MajikContact::new_v2(MajikContactDataV2 {
        id: "contact".into(),
        fingerprint: "fingerprint".into(),
        keys: vec![key("custom:large", &too_large)],
        ..Default::default()
    })
    .is_err());

    let max_key = vec![1u8; SecurityLimits::MAX_PUBLIC_KEY_BYTES];
    let mut contact = v2_contact(vec![
        key("custom:one", &max_key),
        key("custom:two", &max_key),
        key("custom:three", &max_key),
        key("custom:four", &max_key),
    ]);
    let before = contact.get_public_keys();
    assert!(contact.set_public_key("custom:five", [5u8]).is_err());
    assert_eq!(contact.get_public_keys(), before);
}

#[test]
fn expected_signer_projection_uses_only_requested_keys_and_sorts_them() {
    let contact = v2_contact(vec![
        key(ContactKeyId::ML_KEM_768, &[4, 5]),
        key(ContactKeyId::ML_DSA_87, &[3, 4]),
        key(ContactKeyId::ED25519, &[1, 2]),
        key(ContactKeyId::X25519, &[9, 9]),
    ]);

    let projected = contact
        .to_expected_signer_v2(&[ContactKeyId::ML_DSA_87, ContactKeyId::ED25519])
        .unwrap();
    assert_eq!(projected.signer_id, "fingerprint-001");
    assert_eq!(
        projected
            .keys
            .iter()
            .map(|k| k.id.as_str())
            .collect::<Vec<_>>(),
        vec![ContactKeyId::ED25519, ContactKeyId::ML_DSA_87]
    );
    assert!(projected
        .keys
        .iter()
        .all(|entry| entry.id != ContactKeyId::ML_KEM_768 && entry.id != ContactKeyId::X25519));

    assert!(contact.to_expected_signer_v2::<&str>(&[]).is_err());
    assert!(contact
        .to_expected_signer_v2(&[ContactKeyId::ED25519, ContactKeyId::ED25519])
        .is_err());
    assert!(contact
        .to_expected_signer_v2(&["pq:missing-signature-key"])
        .is_err());
}

fn legacy_contact_data() -> MajikContactData {
    MajikContactData {
        id: "legacy-contact".into(),
        public_key: X25519RawKey { raw: vec![1, 2, 3] },
        fingerprint: "legacy-fingerprint".into(),
        ml_key: b64(&[4, 5, 6]),
        ..Default::default()
    }
}

#[test]
fn legacy_constructor_rejects_empty_x25519_public_key() {
    let mut data = legacy_contact_data();
    data.public_key.raw.clear();

    assert!(MajikContact::new(data).is_err());
}

#[test]
fn legacy_constructor_rejects_malformed_required_and_optional_base64_keys() {
    let mut malformed_ml = legacy_contact_data();
    malformed_ml.ml_key = "not-base64".into();
    assert!(MajikContact::new(malformed_ml).is_err());

    let mut malformed_ed25519 = legacy_contact_data();
    malformed_ed25519.ed_public_key_base64 = Some("not-base64".into());
    assert!(MajikContact::new(malformed_ed25519).is_err());

    let mut malformed_ml_dsa = legacy_contact_data();
    malformed_ml_dsa.ml_dsa_public_key_base64 = Some("AQI".into());
    assert!(MajikContact::new(malformed_ml_dsa).is_err());
}

#[test]
fn legacy_constructor_treats_empty_optional_aliases_as_absent() {
    let mut data = legacy_contact_data();
    data.ed_public_key_base64 = Some(String::new());
    data.ml_dsa_public_key_base64 = Some(String::new());

    let contact = MajikContact::new(data).unwrap();
    assert!(contact.has_public_key(ContactKeyId::X25519).unwrap());
    assert!(contact.has_public_key(ContactKeyId::ML_KEM_768).unwrap());
    assert!(!contact.has_public_key(ContactKeyId::ED25519).unwrap());
    assert!(!contact.has_public_key(ContactKeyId::ML_DSA_87).unwrap());
}

#[test]
fn every_declared_key_identifier_matches_the_typescript_registry_and_is_unique() {
    let identifiers = [
        ContactKeyId::X25519,
        ContactKeyId::ED25519,
        ContactKeyId::ML_KEM_512,
        ContactKeyId::ML_KEM_768,
        ContactKeyId::ML_KEM_1024,
        ContactKeyId::HQC_128,
        ContactKeyId::HQC_192,
        ContactKeyId::HQC_256,
        ContactKeyId::ML_DSA_44,
        ContactKeyId::ML_DSA_65,
        ContactKeyId::ML_DSA_87,
        ContactKeyId::SLH_DSA_SHA2_128S,
        ContactKeyId::SLH_DSA_SHA2_128F,
        ContactKeyId::SLH_DSA_SHA2_192S,
        ContactKeyId::SLH_DSA_SHA2_192F,
        ContactKeyId::SLH_DSA_SHA2_256S,
        ContactKeyId::SLH_DSA_SHA2_256F,
        ContactKeyId::SLH_DSA_SHAKE_128S,
        ContactKeyId::SLH_DSA_SHAKE_128F,
        ContactKeyId::SLH_DSA_SHAKE_192S,
        ContactKeyId::SLH_DSA_SHAKE_192F,
        ContactKeyId::SLH_DSA_SHAKE_256S,
        ContactKeyId::SLH_DSA_SHAKE_256F,
        ContactKeyId::FALCON_512,
        ContactKeyId::FALCON_1024,
        ContactKeyId::FN_DSA_512,
        ContactKeyId::FN_DSA_1024,
        ContactKeyId::LMS,
        ContactKeyId::BTC,
        ContactKeyId::ETH,
        ContactKeyId::SOL,
    ];

    let expected = [
        "classic:x25519",
        "classic:ed25519",
        "pq:ml-kem-512",
        "pq:ml-kem-768",
        "pq:ml-kem-1024",
        "pq:hqc-128",
        "pq:hqc-192",
        "pq:hqc-256",
        "pq:ml-dsa-44",
        "pq:ml-dsa-65",
        "pq:ml-dsa-87",
        "pq:slh-dsa-sha2-128s",
        "pq:slh-dsa-sha2-128f",
        "pq:slh-dsa-sha2-192s",
        "pq:slh-dsa-sha2-192f",
        "pq:slh-dsa-sha2-256s",
        "pq:slh-dsa-sha2-256f",
        "pq:slh-dsa-shake-128s",
        "pq:slh-dsa-shake-128f",
        "pq:slh-dsa-shake-192s",
        "pq:slh-dsa-shake-192f",
        "pq:slh-dsa-shake-256s",
        "pq:slh-dsa-shake-256f",
        "pq:falcon-512",
        "pq:falcon-1024",
        "pq:fn-dsa-512",
        "pq:fn-dsa-1024",
        "pq:lms",
        "web3:btc",
        "web3:eth",
        "web3:sol",
    ];

    assert_eq!(identifiers, expected);

    let mut unique = identifiers.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), identifiers.len(), "key IDs must be unique");

    for id in identifiers {
        assert!(
            is_valid_contact_key_id(id),
            "declared key ID {id} must satisfy the namespace grammar"
        );
    }
}
