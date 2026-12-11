# Majik Contact

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

[![Crates.io](https://img.shields.io/crates/v/majik-contact.svg?logo=rust&color=D34516)](https://crates.io/crates/majik-contact) [![Documentation](https://docs.rs/majik-contact/badge.svg)](https://docs.rs/majik-contact) ![crates downloads](https://img.shields.io/crates/d/majik-contact?logo=rust&color=D34516) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](https://opensource.org/licenses/Apache-2.0) ![Rust](https://img.shields.io/badge/Rust-Ready-D34516) 

Pure-Rust port of `@majikah/majik-contact`: a cryptographically secure contact and identity
model for Majikah (X25519 + ML-KEM / Ed25519 + ML-DSA public key material, metadata, and contact groups).

A lightweight, cryptographically secure contact model for building zero-trust, end-to-end encrypted systems.

Majik Contact provides a structured way to represent identities using public keys, fingerprints, and post-quantum–ready cryptography (ML-KEM, ML-DSA). It is designed for use within the Majikah ecosystem and other decentralized messaging applications.

## Layout (mirrors the TypeScript package)

| TypeScript                      | Rust                                 |
|---------------------------------|--------------------------------------|
| `src/index.ts`                  | `src/mod.rs` (crate root, see below) |
| `src/types.ts`                  | `src/types.rs` (interfaces → structs)|
| `src/constants.ts`              | `src/constants.rs`                   |
| `src/errors.ts`                 | `src/errors.rs`                      |
| `src/utils.ts`                  | `src/utils.rs`                       |
| `src/contacts/majik-contact.ts` | `src/contacts/majik_contact.rs`      |
| `src/contacts/majik-contact-group.ts` | `src/contacts/majik_contact_group.rs` |
| *(folder)*                      | `src/contacts/mod.rs`                |
| `test/majik-contact.test.ts`    | `tests/majik_contact.rs`             |
| `test/helpers/crypto.ts`        | `tests/helpers/mod.rs`               |

The crate root is `src/mod.rs` via `[lib] path = "src/mod.rs"` in `Cargo.toml`. To use the
conventional name instead, rename it to `lib.rs` and delete the `path` line.

## Algorithm-indexed byte-native Contact API

The Rust 1.0.0 parity migration is in progress. The implementation introduces algorithm-indexed
public keys, versioned serialization, and bounded metadata and group operations while retaining
the legacy fixed-field API and V1 wire records as compatibility adapters.

```rust
use majik_contact::{
    ContactKeyId, ContactPublicKeyEntry, MajikContact, MajikContactDataV2,
};

let contact = MajikContact::new_v2(MajikContactDataV2 {
    id: "alice".into(),
    fingerprint: "authenticated-contact-fingerprint".into(),
    keys: vec![
        ContactPublicKeyEntry {
            id: ContactKeyId::ED25519.into(),
            public_key: ed25519_public_key_bytes,
        },
        ContactPublicKeyEntry {
            id: ContactKeyId::ML_DSA_87.into(),
            public_key: ml_dsa_public_key_bytes,
        },
    ],
    ..Default::default()
})?;

let ed25519 = contact.get_public_key(ContactKeyId::ED25519)?;
let signer = contact.to_expected_signer_v2(&[
    ContactKeyId::ED25519,
    ContactKeyId::ML_DSA_87,
])?;
# Ok::<(), majik_contact::MajikContactError>(())
```

The key store uses deterministic identifier ordering and owns its byte buffers. Key getters return
detached copies; JSON/Base64 conversion is explicit through `get_public_key_base64()` and
`get_public_keys_base64()`. Future, well-formed namespaced identifiers are preserved.

`to_expected_signer_v2()` includes only the algorithms explicitly selected by the caller. It does
not infer signer keys, include KEM keys, authenticate a contact, or establish trust in a fingerprint.
Applications must authenticate the source of a Contact and its key binding before using it for
verification.

## Versioned serialization and migration

`MajikContact::to_json()` and `to_contact_card()` now emit schemaVersion 2 and return `Result`,
so invalid public metadata is rejected instead of silently serialized. The algorithm-indexed `keys`
array is canonical; the historical X25519, ML-KEM-768, Ed25519, and ML-DSA-87 fields remain as
required compatibility aliases and are validated against the indexed entries.

Unversioned V1 JSON and V1 contact cards are accepted through migration helpers:

- `normalize_serialized_majik_contact(Value)` validates either V1 or V2 input and returns V2.
- `migrate_majik_contact_v1_to_v2(SerializedMajikContact)` explicitly migrates a typed V1 record.
- `normalize_majik_contact_card(Value)` and `migrate_majik_contact_card_v1_to_v2(...)` do the
  equivalent for contact cards.
- `MajikContact::from_json(Value)` accepts either wire version; `from_json_v1(...)` is available
  when a typed legacy V1 struct is more convenient.

Migration rejects non-canonical Base64, duplicate or malformed key identifiers, unsupported schema
versions, oversized keys, and compatibility aliases that conflict with the canonical `keys` array.
V2 normalization sorts entries deterministically and preserves unknown but well-formed namespaced IDs.

Contact metadata is deep-cloned and validated at construction, update, and export boundaries.
`update_meta`, `update_label`, and `update_notes` return `Result` and commit changes only after the
aggregate metadata budget passes. The same checks run again during V2 JSON and card export because
`meta` remains publicly accessible for compatibility. See [`MIGRATION_PLAN.md`](./MIGRATION_PLAN.md)
for the complete Rust 1.0.0 parity roadmap.

## Crates

`serde` / `serde_json` (wire-compatible JSON), `base64`, `indexmap` (insertion-ordered member set,
like JS `Set`), `thiserror` (errors with `cause`), and `time` (ISO-8601 timestamps). The crate has
no HTTP client dependency and never fetches remote photo URLs.

## Porting notes

- **Wire format is unchanged.** Field names are identical to the TS JSON (`publicKeyBase64`,
  `majikah_registered`, `memberIds`, `isSystem`, …), so records persisted by the TS package load as-is.
- **Naming.** `camelCase` → `snake_case`; `getAddress()`/`getDisplayName()` → `address()`/`display_name()`.
  `MajikContact.isBlocked(contact)` (static) → `MajikContact::is_contact_blocked`.
  `MAJIK_API_RESPONSE` → `MajikApiResponse`. `SYSTEM_GROUP_IDS`/`SYSTEM_GROUP_NAMES` → `SystemGroupId` enum
  (`as_str()`, `name()`) plus `SYSTEM_GROUP_ID_FAVORITES` / `SYSTEM_GROUP_ID_BLOCKED`.
- **Sync API.** The TS methods that were `async` only for legacy WebCrypto support
  (`toJSON`, `toContactCard`, `getAddress`, `fromIdentityJSON`) are plain functions. The Rust
  `set_photo` / `normalize_photo_to_base64` methods remain async for API compatibility, but only
  normalize caller-supplied local data; remote HTTP(S) URLs are rejected and never fetched.
- **`TMeta` generic → `MajikContactMeta.extra`.** App-specific metadata fields are kept in a flattened
  JSON map and survive round-trips. `Partial<MajikContactMeta>` is `MajikContactMeta` itself (all fields optional).
- **Read-only fields** (`id`, `fingerprint`, keys) are private with accessors; `meta` stays public.
- **Dropped checks.** Runtime `typeof`/`null`/`instanceof` validation and `Object.freeze` are enforced by Rust's types.
  Behavioural validation (non-empty IDs, 64-char names, reserved names, duplicates, …) is unchanged, including
  JS-compatible `trim()` and UTF-16 length counting.
- **Photos.** `PhotoInput::{Text, Bytes, Blob}` replaces the `unknown` parameter. JPEG, PNG, WebP, GIF,
  AVIF, and BMP are accepted; SVG and other MIME types are rejected. Inputs are bounded to 5 MiB,
  Base64 is canonicalized, and remote URLs are left to an application-controlled fetch policy.



---

## Contributing

If you want to contribute or help extend support, reach out via email. All contributions are welcome!

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: Josef Elijah Fabian  
**GitHub**: [https://github.com/jedlsf](https://github.com/jedlsf)  
**Project Repository**: [https://github.com/Majikah/majik-contact-rs](https://github.com/Majikah/majik-contact-rs)

---

## Contact

- **Business Email**: [business@thezelijah.world](mailto:business@thezelijah.world)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)