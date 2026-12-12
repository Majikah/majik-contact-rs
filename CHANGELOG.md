# Changelog

All notable changes to Majik Contact Rust are documented here.

This crate's version follows the stable Contact data and wire-format contract established by `@majikah/majik-contact` 1.0.0. The Rust API remains idiomatic and is not source-compatible with TypeScript.

## [1.0.0] - 2026-12-12

First stable Rust release aligned with the TypeScript Contact 1.0.0 V2 contract.

### Added

- Algorithm-indexed public-key storage with owned raw-byte buffers and deterministic identifier ordering.
- The complete local namespaced Contact key-ID constants and validation grammar, including forward-compatible unknown identifiers.
- V2 serialized contact and contact-card representations with `schemaVersion: 2`.
- V1 normalization and explicit V1-to-V2 migration helpers for contacts and cards.
- A structural expected-signer V2 projection with caller-selected signature key IDs.
- Bounded metadata validation, defensive metadata copying, and validation at serialization boundaries.
- Bounded contact-group membership and atomic batch/set operations.
- Local-only bounded raster photo normalization with no implicit HTTP(S) fetching.
- Cross-language golden fixtures derived from the TypeScript 1.0.0 serialization contract.
- Deterministic property-style serialization tests covering generated key sets, round trips, malformed records, and resource-limit boundaries.
- Security policy, Rust migration guide, API-focused README, and release checklist.
- Strict raw JSON parsing entrypoints that reject duplicate object keys and enforce byte-size limits before Serde allocation.
- A private duplicate-key rejecting JSON visitor, a crate-level `forbid(unsafe_code)` invariant, and Send + Sync regression assertions for public contact/group models.

### Security

- Enforce contact ID, fingerprint, per-key, aggregate-key, metadata, group, and photo limits.
- Reject empty public-key bytes, malformed or non-canonical serialized Base64, duplicate key IDs, unsupported schema versions, and V2 alias conflicts.
- Reject unsafe and ambiguous metadata extension keys, traverse metadata directly before cloning, and revalidate mutable metadata before serialization.
- Enforce strict duplicate-key rejection and bounded raw JSON document sizes at Rust byte/string parser entrypoints.
- Validate group operations atomically and reject remote photo URLs and unsupported/active photo formats.
- Remove the implicit HTTP client and network-fetch behavior from the crate.

### Compatibility

- Continue to accept unversioned V1 contact and contact-card records.
- Preserve the legacy fixed-field constructor and accessors as compatibility adapters.
- Continue dual-writing the four historical V2 aliases while the compatibility window remains in effect.
- Preserve unknown, well-formed namespaced key identifiers across V2 normalization and serialization.
- Keep contact-group serialization independent of the Contact key schema migration.

### Notes

- Minimum supported Rust version is 1.88.0. This matches the patched `time` dependency line (0.3.47 or newer) and is tested in CI.
- This is a data model; it does not implement cryptographic primitives, authenticate contact sources, or establish trust in key material.
- The V2 `keys` array is canonical. Historical aliases must match their corresponding indexed entries.
- Remote group photo retrieval is the application's responsibility.
- Release publication to crates.io is a separate maintainer action after the release-preparation changes are merged and verified.

