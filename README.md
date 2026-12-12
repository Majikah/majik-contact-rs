# Majik Contact (Rust)

[![Crates.io](https://img.shields.io/crates/v/majik-contact.svg?logo=rust&color=D34516)](https://crates.io/crates/majik-contact)
[![Documentation](https://docs.rs/majik-contact/badge.svg)](https://docs.rs/majik-contact)
[![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](https://opensource.org/licenses/Apache-2.0)
[![CI](https://github.com/Majikah/majik-contact-rs/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Majikah/majik-contact-rs/actions/workflows/ci.yml)

**Majik Contact 1.0.0** is the Rust implementation of the versioned contact and public-identity model established by [`@majikah/majik-contact`](https://github.com/Majikah/majik-contact) 1.0.0.

It represents an identity using an application ID, fingerprint, metadata, and an extensible collection of public keys indexed by namespaced algorithm identifiers. The canonical V2 model stores owned raw key bytes in memory and serializes them as canonical Base64 strings.

> **Trust boundary:** Majik Contact is a data model, not a cryptographic implementation or identity authority. It does not generate keys, sign, verify, encapsulate, derive secrets, authenticate contact sources, or decide whether a key is trusted. Applications must establish identity and key-binding trust independently.

## Features

- **Algorithm-indexed keys:** one ordered key collection supports classical, post-quantum, hybrid, Web3, and future namespaced identifiers.
- **Byte-native in-memory API:** raw public-key bytes are used in memory; Base64 conversion happens at explicit serialization boundaries.
- **Versioned wire formats:** V2 contact and contact-card output, with automatic reading and explicit migration of legacy unversioned V1 records.
- **Deterministic output:** keys are sorted by identifier, and normalized records are stable and idempotent.
- **Compatibility adapters:** the legacy fixed-field constructor, V1 types, accessors, and serialized aliases remain available during the compatibility window.
- **Bounded untrusted input:** raw JSON entrypoints enforce document-size caps and reject duplicate object keys before constructing parsed values; identity fields, keys, metadata, groups, and photos have additional limits.
- **Atomic group operations:** batch membership and set operations validate the full result before changing state.
- **No implicit network access:** group photo URLs are rejected; the application owns any remote retrieval policy.

## Installation

Add the crate to your project:

```toml
[dependencies]
majik-contact = "1.0.0"
```

The crate uses Rust 2021 and declares Rust 1.88 as its minimum supported version (MSRV).

## Create a V2 contact

Use `MajikContactDataV2` and `ContactPublicKeyEntry` for new integrations. The byte arrays below are illustrative placeholders, not valid cryptographic test vectors; supply public keys produced by the corresponding cryptographic implementation.

```rust
use majik_contact::{
    ContactKeyId, ContactPublicKeyEntry, MajikContact, MajikContactDataV2,
};

let mut contact = MajikContact::new_v2(MajikContactDataV2 {
    id: "alice".into(),
    fingerprint: "authenticated-contact-fingerprint".into(),
    keys: vec![
        ContactPublicKeyEntry {
            id: ContactKeyId::X25519.into(),
            public_key: vec![0x11; 32],
        },
        ContactPublicKeyEntry {
            id: ContactKeyId::ML_KEM_768.into(),
            public_key: vec![0x22; 32],
        },
        ContactPublicKeyEntry {
            id: ContactKeyId::ED25519.into(),
            public_key: vec![0x33; 32],
        },
        ContactPublicKeyEntry {
            id: ContactKeyId::ML_DSA_87.into(),
            public_key: vec![0x44; 64],
        },
    ],
    ..Default::default()
})?;

let ed25519 = contact
    .get_public_key(ContactKeyId::ED25519)?
    .expect("key was added during construction");

// Mutations validate and copy the supplied bytes.
contact.set_public_key("future:vendor-signature", [0x55, 0x66, 0x77])?;
# Ok::<(), majik_contact::MajikContactError>(())
```

The constructor validates the identifier grammar, duplicate identifiers, non-empty key bytes, and generic resource limits. It deliberately does not enforce algorithm-specific key sizes or verify cryptographic material.

## Manage public keys

The key map is the canonical source of truth. Its deterministic ordering is based on the identifier string.

```rust
use majik_contact::{ContactKeyId, MajikContact};

// Read a detached copy of one raw public key.
let bytes: Option<Vec<u8>> = contact.get_public_key(ContactKeyId::ED25519)?;

// Get every key as owned raw bytes, or use explicit Base64 wire helpers.
let raw_entries = contact.get_public_keys();
let encoded_one = contact.get_public_key_base64(ContactKeyId::ED25519)?;
let encoded_all = contact.get_public_keys_base64();

let has_x25519 = contact.has_public_key(ContactKeyId::X25519)?;
contact.set_public_key(ContactKeyId::ML_DSA_65, [0x01, 0x02, 0x03])?;
let removed = contact.remove_public_key(ContactKeyId::ML_DSA_65)?;
# Ok::<(), majik_contact::MajikContactError>(())
```

Getters return owned copies, so modifying a returned `Vec<u8>` or collection does not mutate the contact. `set_public_key` adds or replaces an entry after validation. Removing a key does not change the contact ID or fingerprint.

The local `ContactKeyId` constants cover the identifier set shared with the TypeScript package, including X25519, Ed25519, ML-KEM, ML-DSA, SLH-DSA, Falcon/FN-DSA, LMS, and selected Web3 identifiers. Well-formed future namespaced IDs are preserved. An identifier is metadata; it does not mean the crate implements that algorithm.

## Serialize, restore, and migrate

`to_json()` and `to_contact_card()` emit V2 and return `Result`, because mutable metadata is revalidated at the serialization boundary.

```rust
let serialized = contact.to_json()?;
let json_text = serde_json::to_string_pretty(&serialized)?;

let value: serde_json::Value = serde_json::from_str(&json_text)?;
let restored = MajikContact::from_json(value)?;

// The next serialization is canonical V2, even when the input was V1.
let normalized_v2 = restored.to_json()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

V2 uses the algorithm-indexed `keys` array as its canonical key representation. It also writes the historical X25519, ML-KEM-768, Ed25519, and ML-DSA-87 fields as compatibility aliases. The aliases are derived from `keys`; mismatches are rejected rather than silently repaired. A V2 contact may omit X25519; its legacy X25519 alias is then an empty string.

Unversioned V1 contact JSON and contact cards remain readable. Use these helpers when migration should be explicit:

- `normalize_serialized_majik_contact(Value)` validates V1 or V2 contact JSON and returns V2.
- `migrate_majik_contact_v1_to_v2(SerializedMajikContact)` migrates a typed V1 contact record.
- `normalize_majik_contact_card(Value)` validates V1 or V2 contact-card JSON and returns V2.
- `migrate_majik_contact_card_v1_to_v2(MajikContactCard)` migrates a typed V1 card.
- `MajikContact::from_json(Value)` automatically accepts either supported contact version.

V1 contact records and cards require their historical X25519 and ML-KEM-768 fields. V2 can represent a different key set. See [MIGRATION_GUIDE.md](./MIGRATION_GUIDE.md) for migration examples and compatibility details.

## Build a Majik Signature V2 expected signer

A contact can produce a structural `ContactExpectedSignerV2` projection:

```rust
let expected_signer = contact.to_expected_signer_v2(&[
    ContactKeyId::ED25519,
    ContactKeyId::ML_DSA_87,
])?;
# Ok::<(), majik_contact::MajikContactError>(())
```

Only the exact identifiers selected by the caller are included. The method rejects an empty or duplicate selection, invalid identifiers, and missing keys. It does not infer that every contact key is a signature key; KEM keys and X25519 are not implicitly included. The caller must authenticate the contact and choose the verification policy before using the projection.

## Contact groups

`MajikContactGroup` manages an insertion-ordered set of contact IDs. Batch additions, removals, merge, and intersection operations are bounded; operations that return an error do not partially apply their changes.

```rust
use majik_contact::MajikContactGroup;

let mut engineering =
    MajikContactGroup::create("engineering", "Engineering", None, None)?;
engineering.add_member(contact.id())?;
let serialized_group = engineering.to_json()?;
# Ok::<(), majik_contact::MajikContactGroupError>(())
```

Group photo input accepts caller-supplied local bytes, Base64, or raster data URLs. The photo normalizer is asynchronous for API compatibility, but it never fetches a remote URL. For an image with a known MIME type, pass `PhotoInput::Blob`:

```rust
use majik_contact::PhotoInput;

engineering
    .set_photo(PhotoInput::Blob {
        data: image_bytes,
        mime_type: Some("image/png".into()),
    })
    .await?;
```

Remote photo retrieval, redirects, and network egress are the application's responsibility. See [SECURITY.md](./SECURITY.md).

## Security and resource limits

The crate enforces limits for raw contact/card/group JSON documents (16 MiB/16 MiB/16 MiB), contact IDs, fingerprints, key counts and sizes, metadata traversal, group membership, group set-operation fan-in, group text fields, and photo payloads. Photos are restricted to JPEG, PNG, WebP, GIF, AVIF, and BMP; SVG and other active or unsupported formats are rejected.

These are input/resource controls, not cryptographic guarantees. The crate stores public information and does not provide private-key zeroization, identity authentication, secure storage, or output escaping. For untrusted data, use the strict byte/string parser entrypoints; the `serde_json::Value` APIs remain available for already-parsed inputs but cannot detect duplicate keys lost by an upstream parser. Applications must still authenticate contact provenance, apply algorithm-specific validation in the crypto layer, and safely render metadata.

Read [SECURITY.md](./SECURITY.md) for the complete limits and integration responsibilities.

## Rust and TypeScript API differences

This is a Rust port, not a source-compatible TypeScript wrapper:

- Method and field names use Rust `snake_case`.
- Operations that can fail validation return `Result`; callers should handle errors rather than assuming mutation or serialization always succeeds.
- Rust key values are owned `Vec<u8>` buffers. Key getters return owned copies.
- `MajikContact::from_json` accepts a `serde_json::Value`. For untrusted input, prefer `from_json_slice(&[u8])` or `from_json_str(&str)`; both enforce the 16 MiB contact document cap and reject duplicate object keys before parsing.
- `normalize_serialized_majik_contact_slice` and `normalize_majik_contact_card_slice` provide the same strict boundary for wire values. `MajikContactGroup::from_json_slice` and `from_json_str` enforce a 16 MiB cap.
- Value-based APIs cannot detect duplicate keys already collapsed by an upstream JSON parser.
- Photo normalization and group photo mutation remain async; photo URLs are rejected and are never fetched automatically.
- The crate has no runtime dependency on Majik Key or Majik Signature. Its expected-signer type is structural.

## Documentation

- [V1 to V2 migration guide](./MIGRATION_GUIDE.md)
- [Security policy and resource limits](./SECURITY.md)
- [Changelog](./CHANGELOG.md)
- [Rust API documentation](https://docs.rs/majik-contact)
- [Migration and release checklist](./MIGRATION_PLAN.md)

## Related Majikah projects

- [Majik Contact — TypeScript](https://github.com/Majikah/majik-contact)
- [Majik Key](https://github.com/Majikah/majik-key)
- [Majik Signature](https://github.com/Majikah/majik-signature)
- [Majik Contact — Rust](https://github.com/Majikah/majik-contact-rs)


## Contributing

Issues and contributions are welcome. See the repository's issue tracker and pull-request history for the active migration work.

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-contact-rs](https://github.com/Majikah/majik-contact-rs)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)