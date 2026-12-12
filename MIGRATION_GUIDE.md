# Majik Contact Rust — V1 to V2 Migration Guide

This guide covers upgrading Rust integrations from the legacy fixed-field Contact API and unversioned JSON/card records to the algorithm-indexed V2 model shipped in `majik-contact` 1.0.0.

The migration is backward-readable: existing unversioned V1 contacts and cards remain accepted. New serialization emits V2. The same version-neutral `MajikContact` runtime type represents both versions.

## Requirements

Majik Contact 1.0.0 uses Rust 2021 and requires Rust 1.88 or newer (the declared MSRV). This minimum aligns with the maintained `time` dependency line, which includes the fix for [RUSTSEC-2026-0009](https://rustsec.org/advisories/RUSTSEC-2026-0009.html).

## Strict Rust JSON entrypoints

For untrusted JSON, prefer the byte/string parsing methods:

- `MajikContact::from_json_slice` / `from_json_str` for contacts.
- `normalize_serialized_majik_contact_slice` for normalized contact wire values.
- `normalize_majik_contact_card_slice` for contact cards.
- `MajikContactGroup::from_json_slice` / `from_json_str` for groups.

These methods reject duplicate object keys at every nesting level and enforce an input document limit before parsing: 8 MiB for contacts and cards, and 16 MiB for groups. The existing `serde_json::Value` methods remain available for callers that have already parsed their data, but cannot identify duplicate keys that the upstream parser has already collapsed.

Rust metadata also rejects extension-map keys that collide with its standard flattened fields (`label`, `notes`, `blocked`, `createdAt`, and `updatedAt`) because such entries cannot round-trip unambiguously.

## 1. What changes in V2

V1 represents a fixed set of fields: X25519, ML-KEM-768, Ed25519, and ML-DSA-87. V2 makes an ordered, algorithm-indexed `keys` collection canonical:

```json
{
  "schemaVersion": 2,
  "id": "alice",
  "fingerprint": "existing-fingerprint",
  "keys": [
    { "id": "classic:ed25519", "publicKey": "..." },
    { "id": "classic:x25519", "publicKey": "..." },
    { "id": "pq:ml-dsa-87", "publicKey": "..." },
    { "id": "pq:ml-kem-768", "publicKey": "..." }
  ],
  "publicKeyBase64": "...",
  "mlKey": "...",
  "edPublicKeyBase64": "...",
  "mlDsaPublicKeyBase64": "..."
}
```

The four flat fields remain as compatibility aliases in V2. They are derived from the indexed key map and must agree with it. They are not the source of truth.

V2 can represent a contact without X25519. In that case, `publicKeyBase64` (and the card's `publicKey`) is an empty string. The older address helper still requires X25519.

## 2. Construct contacts with raw bytes

For new code, use `MajikContactDataV2` and provide raw public-key bytes:

```rust
use majik_contact::{
    ContactKeyId, ContactPublicKeyEntry, MajikContact, MajikContactDataV2,
};

let mut contact = MajikContact::new_v2(MajikContactDataV2 {
    id: "alice".into(),
    fingerprint: "existing-fingerprint".into(),
    keys: vec![
        ContactPublicKeyEntry {
            id: ContactKeyId::X25519.into(),
            public_key: x25519_public_key_bytes,
        },
        ContactPublicKeyEntry {
            id: ContactKeyId::ML_KEM_768.into(),
            public_key: ml_kem_768_public_key_bytes,
        },
        ContactPublicKeyEntry {
            id: ContactKeyId::ED25519.into(),
            public_key: ed25519_public_key_bytes,
        },
        ContactPublicKeyEntry {
            id: ContactKeyId::ML_DSA_87.into(),
            public_key: ml_dsa_87_public_key_bytes,
        },
    ],
    ..Default::default()
})?;
# Ok::<(), majik_contact::MajikContactError>(())
```

The identifiers are stable, namespaced strings. The crate validates identifier syntax, rejects duplicates, owns each byte buffer, and returns defensive copies. It does not check whether the bytes are a valid public key for the named algorithm.

Use explicit Base64 helpers only when crossing a string or wire boundary:

- `get_public_key(id)` returns `Result<Option<Vec<u8>>>`.
- `get_public_keys()` returns an owned, deterministically ordered collection.
- `get_public_key_base64(id)` and `get_public_keys_base64()` return Base64 string representations.
- `set_public_key(id, bytes)` adds or replaces raw key bytes.
- `set_public_key_base64(id, value)` validates and decodes canonical Base64.
- `has_public_key(id)` and `remove_public_key(id)` inspect or remove a key.

## 3. Mapping from legacy APIs

| Legacy Rust API or field | V2 replacement |
| --- | --- |
| `MajikContactData` fixed fields | `MajikContactDataV2 { keys, .. }` |
| `public_key: X25519RawKey` | `ContactPublicKeyEntry { id: ContactKeyId::X25519, public_key: Vec<u8> }` |
| `ml_key` Base64 field | `ContactKeyId::ML_KEM_768` key entry |
| `ed_public_key_base64` | `ContactKeyId::ED25519` key entry |
| `ml_dsa_public_key_base64` | `ContactKeyId::ML_DSA_87` key entry |
| `public_key()`, `ml_key()`, and legacy accessors | `get_public_key()` / explicit Base64 helpers |
| `SerializedMajikContact` | `SerializedMajikContactV2` for new output |
| `MajikContactCard` | `MajikContactCardV2` for new output |

The old `MajikContactData`, `SerializedMajikContact`, and `MajikContactCard` names remain for source compatibility with V1. The old `MajikContact::create(...)` constructor is still available. The new V2 constructor is `MajikContact::new_v2(...)` (or `create_v2(...)`).

## 4. Read old records and migrate them

To load either supported wire format:

```rust
let value: serde_json::Value = serde_json::from_str(input_json)?;
let contact = MajikContact::from_json(value)?;
let upgraded = contact.to_json()?; // always emits schemaVersion: 2
# Ok::<(), Box<dyn std::error::Error>>(())
```

For code that wants to make migration explicit, use the typed or untyped helpers:

```rust
use majik_contact::{
    migrate_majik_contact_v1_to_v2,
    normalize_serialized_majik_contact,
    SerializedMajikContact,
};

let legacy: SerializedMajikContact = serde_json::from_str(input_json)?;
let v2 = migrate_majik_contact_v1_to_v2(legacy)?;

let any_version: serde_json::Value = serde_json::from_str(other_json)?;
let normalized = normalize_serialized_majik_contact(any_version)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

For contact cards, use `migrate_majik_contact_card_v1_to_v2` or `normalize_majik_contact_card`.

Migration validates identity fields, canonical Base64, duplicate IDs, key-count and byte limits, metadata limits, supported schema versions, and compatibility aliases. A malformed or conflicting alias is an error; the library does not silently choose one representation over another.

## 5. Expected-signer integration

The Contact crate is deliberately independent of Majik Key and Majik Signature at runtime. It can build a structural expected-signer descriptor from an explicit set of key IDs:

```rust
let expected_signer = contact.to_expected_signer_v2(&[
    ContactKeyId::ED25519,
    ContactKeyId::ML_DSA_87,
])?;
# Ok::<(), majik_contact::MajikContactError>(())
```

The caller selects the exact signature algorithms. KEM and agreement keys are not selected implicitly. The projection is not authentication: resolve the contact from a trusted source and authenticate its key binding before using it in a verification policy.

## 6. Group and photo compatibility

Contact groups remain a separate model. Membership is an insertion-ordered set and batch or set operations are bounded and atomic. Their JSON structure is not versioned by the Contact V2 key migration.

Photo handling has an intentional security boundary change: remote HTTP(S) URLs are no longer fetched automatically. Supply local bytes, Base64, or an allowed raster data URL. If an application needs a remote photo, it must retrieve and validate it under its own network and redirect policy before passing the bytes to Contact.

`PhotoInput::Bytes` assumes JPEG. Use `PhotoInput::Blob { data, mime_type }` when the MIME type is known. Supported formats are JPEG, PNG, WebP, GIF, AVIF, and BMP; SVG is rejected.

## 7. Rollout recommendations

1. Upgrade the Rust dependency to `majik-contact = "1.0.0"` after the release is published.
2. Keep parsing unversioned V1 records during the migration window; persist newly serialized V2 records.
3. Update consumers to use `keys` and stable identifier strings rather than the deprecated flat aliases.
4. Select signature algorithms explicitly when building expected-signer descriptors.
5. Keep the V1 aliases until every downstream reader has migrated. Removing them requires a future breaking release.
6. Apply an application-level request-body limit before deserializing untrusted JSON into `serde_json::Value`.

For security limits and the trust model, see [SECURITY.md](./SECURITY.md). The release history is in [CHANGELOG.md](./CHANGELOG.md).
