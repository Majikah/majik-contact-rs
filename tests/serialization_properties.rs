//! Deterministic property-style and adversarial tests for V1/V2 serialization.

use majik_contact::*;
use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn next_value(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn generated_bytes(state: &mut u64) -> Vec<u8> {
    let length = (next_value(state) % 192 + 1) as usize;
    (0..length).map(|_| next_value(state) as u8).collect()
}

#[test]
fn generated_contacts_have_deterministic_v2_contact_and_card_round_trips() {
    for case in 0..128u64 {
        let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ (case + 1);
        let mut keys = vec![
            ContactPublicKeyEntry {
                id: ContactKeyId::X25519.into(),
                public_key: generated_bytes(&mut state),
            },
            ContactPublicKeyEntry {
                id: ContactKeyId::ML_KEM_768.into(),
                public_key: generated_bytes(&mut state),
            },
        ];

        let extension_count = (next_value(&mut state) % 8) as usize;
        for index in 0..extension_count {
            keys.push(ContactPublicKeyEntry {
                id: format!("future:algorithm-{case}-{index}"),
                public_key: generated_bytes(&mut state),
            });
        }

        // Deliberately reverse insertion order; the wire order must be canonical.
        keys.reverse();
        let contact = MajikContact::new_v2(MajikContactDataV2 {
            id: format!("generated-contact-{case}"),
            fingerprint: format!("generated-fingerprint-{case}"),
            keys,
            ..Default::default()
        })
        .unwrap();

        let serialized = contact.to_json().unwrap();
        let value = serde_json::to_value(&serialized).unwrap();
        let normalized = normalize_serialized_majik_contact(value.clone()).unwrap();
        assert_eq!(normalized, serialized, "contact case {case}");

        let restored = MajikContact::from_json(value).unwrap();
        assert_eq!(restored.get_public_keys(), contact.get_public_keys());
        assert_eq!(restored.to_json().unwrap(), serialized);

        let card = contact.to_contact_card().unwrap();
        let card_value = serde_json::to_value(&card).unwrap();
        assert_eq!(
            normalize_majik_contact_card(card_value).unwrap(),
            card,
            "card case {case}"
        );
    }
}

#[test]
fn malformed_serialization_corpus_returns_errors_without_panicking() {
    let contact = MajikContact::new_v2(MajikContactDataV2 {
        id: "property-contact".into(),
        fingerprint: "property-fingerprint".into(),
        keys: vec![
            ContactPublicKeyEntry {
                id: ContactKeyId::X25519.into(),
                public_key: vec![1, 2, 3],
            },
            ContactPublicKeyEntry {
                id: ContactKeyId::ML_KEM_768.into(),
                public_key: vec![4, 5, 6],
            },
        ],
        ..Default::default()
    })
    .unwrap();
    let valid = serde_json::to_value(contact.to_json().unwrap()).unwrap();

    let mut cases = vec![
        Value::Null,
        Value::Bool(false),
        json!(7),
        json!("not an object"),
        json!([]),
    ];

    let mut value = valid.clone();
    value["schemaVersion"] = json!(3);
    cases.push(value);

    let mut value = valid.clone();
    value["id"] = json!("");
    cases.push(value);

    let mut value = valid.clone();
    value["fingerprint"] = json!("f".repeat(SecurityLimits::MAX_FINGERPRINT_LENGTH + 1));
    cases.push(value);

    let mut value = valid.clone();
    value["keys"][0]["id"] = json!("not-namespaced");
    cases.push(value);

    let mut value = valid.clone();
    value["keys"][0]["publicKey"] = json!("AQI");
    cases.push(value);

    let mut value = valid.clone();
    value["keys"][0]["publicKey"] =
        json!("A".repeat(4 * SecurityLimits::MAX_PUBLIC_KEY_BYTES.div_ceil(3) + 1));
    cases.push(value);

    let mut value = valid.clone();
    value["keys"][0]["publicKey"] = json!("");
    cases.push(value);

    let mut value = valid.clone();
    let duplicate = value["keys"][0].clone();
    value["keys"].as_array_mut().unwrap().push(duplicate);
    cases.push(value);

    let mut value = valid.clone();
    value["publicKeyBase64"] = json!("BAUG");
    cases.push(value);

    let mut value = valid.clone();
    value["meta"] = json!({ "constructor": { "polluted": true } });
    cases.push(value);

    let too_many_keys = (0..=SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT)
        .map(|index| {
            json!({
                "id": format!("future:key-{index}"),
                "publicKey": "AQ=="
            })
        })
        .collect::<Vec<_>>();
    let mut value = valid.clone();
    value["keys"] = json!(too_many_keys);
    cases.push(value);

    // Additional bounded mutations exercise the parser over a repeatable corpus.
    for index in 0..64usize {
        let mut value = valid.clone();
        match index % 4 {
            0 => value["schemaVersion"] = json!(index + 3),
            1 => value["keys"][0]["id"] = json!(format!("bad id:{index}")),
            2 => value["keys"][0]["publicKey"] = json!(format!("not-base64-{index}")),
            _ => value["mlKey"] = json!(format!("conflicting-alias-{index}")),
        }
        cases.push(value);
    }

    for (index, payload) in cases.into_iter().enumerate() {
        let result = catch_unwind(AssertUnwindSafe(|| {
            normalize_serialized_majik_contact(payload)
        }));
        assert!(result.is_ok(), "parser panicked for malformed case {index}");
        assert!(
            result.unwrap().is_err(),
            "malformed case {index} was unexpectedly accepted"
        );
    }
}
