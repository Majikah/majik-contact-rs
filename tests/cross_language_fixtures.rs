//! Golden JSON parity cases copied from the TypeScript 1.0.0 serialization tests.
//!
//! Keep these fixtures in sync with:
//! `Majikah/majik-contact/test/contact-serialization-v2.test.ts`.

use majik_contact::{
    normalize_majik_contact_card, normalize_serialized_majik_contact, MajikContact,
    MajikContactCardV2, SerializedMajikContactV2,
};
use serde_json::Value;

#[test]
fn typescript_v1_and_v2_contact_fixtures_normalize_to_identical_v2() {
    let v1: Value =
        serde_json::from_str(include_str!("fixtures/typescript-v1-contact.json")).unwrap();
    let v2: Value =
        serde_json::from_str(include_str!("fixtures/typescript-v2-contact.json")).unwrap();
    let expected: SerializedMajikContactV2 =
        serde_json::from_str(include_str!("fixtures/typescript-v2-contact.json")).unwrap();

    let migrated = normalize_serialized_majik_contact(v1.clone()).unwrap();
    let normalized = normalize_serialized_majik_contact(v2).unwrap();

    assert_eq!(migrated, expected);
    assert_eq!(normalized, expected);

    let restored = MajikContact::from_json(v1).unwrap();
    assert_eq!(restored.to_json().unwrap(), expected);
}

#[test]
fn typescript_v1_and_v2_card_fixtures_normalize_to_identical_v2() {
    let v1: Value = serde_json::from_str(include_str!("fixtures/typescript-v1-card.json")).unwrap();
    let v2: Value = serde_json::from_str(include_str!("fixtures/typescript-v2-card.json")).unwrap();
    let expected: MajikContactCardV2 =
        serde_json::from_str(include_str!("fixtures/typescript-v2-card.json")).unwrap();

    let migrated = normalize_majik_contact_card(v1).unwrap();
    let normalized = normalize_majik_contact_card(v2).unwrap();

    assert_eq!(migrated, expected);
    assert_eq!(normalized, expected);
}
