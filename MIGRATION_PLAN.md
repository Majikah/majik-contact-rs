# Majik Contact Rust 1.0.0 Release Plan

**Reference:** [`@majikah/majik-contact` 1.0.0](https://github.com/Majikah/majik-contact)  
**Rust crate:** [`majik-contact`](https://github.com/Majikah/majik-contact-rs)  
**Last updated:** 2026-12-12

This plan records the migration of the Rust port to the stable Contact 1.0.0 data and wire-format contract. The TypeScript package is the behavioral reference; Rust preserves its schemas, validation limits, normalization rules, and trust boundaries while keeping idiomatic Rust APIs.

## Release target and decisions

- Crate version: `1.0.0`, matching TypeScript.
- Canonical in-memory and wire format: algorithm-indexed V2.
- Compatibility: continue reading unversioned V1 contacts/cards and keep the historical fixed-field API and V2 aliases during the compatibility window.
- In-memory keys: owned raw `Vec<u8>`; Base64 is used at serialization/string boundaries only.
- Ordering: deterministic identifier ordering; unknown but well-formed namespaced IDs are preserved.
- Dependencies: no runtime Majik Key or Majik Signature dependency; no HTTP client or implicit remote photo fetching.
- Trust: a Contact or expected-signer projection does not authenticate identity, key binding, or signer trust.
- Public-key buffers contain public data; the crate does not promise secret-key zeroization.
- MSRV: Rust 1.88; the `time` dependency must remain at 0.3.47 or newer to include the RustSec stack-exhaustion fix.

## Phase 0 — Audit and architecture

- [x] Inspect TypeScript 1.0.0 and record its stable schema/validation contract.
- [x] Inspect the Rust API, serialization, photo handling, security boundaries, tests, and CI.
- [x] Record compatibility, dependency, and trust-boundary decisions.

## Phase 1 — Algorithm-indexed, byte-native contact model

- [x] Add the local key-identifier namespace covering classical, PQ KEM, PQ signatures, hash-based signatures, Falcon/FN-DSA, LMS, and Web3 IDs.
- [x] Validate the bounded namespaced-ID grammar while preserving unknown well-formed future IDs.
- [x] Add V2 key-entry and initialization types.
- [x] Store owned raw key bytes in a deterministic ordered map.
- [x] Add defensive-copy getters, listing, presence, mutation, removal, and explicit Base64 helpers.
- [x] Retain the legacy constructor, accessors, and fixed-field types as compatibility adapters.
- [x] Enforce contact ID, fingerprint, key-count, per-key, and aggregate-key limits.
- [x] Add regression tests for ordering, duplicates, unknown IDs, defensive copies, limits, and legacy adapters.
- [x] Assert every exported key-ID constant matches the TypeScript 1.0.0 identifier string, is unique, and satisfies the shared namespace grammar.

## Phase 2 — V2 schemas and V1 migration

- [x] Add explicit V1/V2 serialized contact and contact-card types.
- [x] Emit V2 from contact/card serialization with sorted canonical `keys` and four legacy aliases.
- [x] Read unversioned V1 and explicit V2 records through normalization helpers.
- [x] Add explicit V1-to-V2 migration helpers for contacts and cards.
- [x] Reject unsupported versions, duplicate IDs, malformed/non-canonical Base64, oversized keys, and alias conflicts.
- [x] Preserve unknown namespaced IDs through V2 parse/serialize cycles.
- [x] Add the structural expected-signer V2 projection with caller-selected algorithms.
- [x] Preserve contacts without X25519 in V2; do not invent a replacement key or identity fingerprint.
- [x] Add TypeScript-aligned V1/V2 contact and card golden fixtures with exact Rust round-trip assertions.

## Phase 3 — Contact and metadata security

- [x] Enforce contact ID 256, fingerprint 512, 64 keys/contact, 1 MiB/key, and 4 MiB aggregate key bytes.
- [x] Bound metadata depth (8), nodes (4,096), properties (1,024), array length (256), string length (16 KiB), and total string bytes (256 KiB).
- [x] Reject non-JSON metadata and forbidden property names (`__proto__`, `prototype`, `constructor`).
- [x] Deep-copy and validate metadata at construction/update boundaries.
- [x] Revalidate mutable metadata at V1/V2 parse and serialization boundaries.
- [x] Bound encoded legacy key strings before Base64 decoding.
- [x] Ensure failed metadata updates leave state unchanged.

## Phase 4 — Contact-group parity and atomic operations

- [x] Preserve group membership, system groups, and batch/set operation APIs.
- [x] Enforce group ID 256, membership 10,000, set-operation fan-in 64, description 4,096, and color 64 limits.
- [x] Revalidate mutable group metadata/photos when serializing.
- [x] Validate and compute batch/set-operation results before mutating group membership.
- [x] Add adversarial tests for oversized membership, fan-in, invalid IDs, duplicate inputs, and atomicity.

## Phase 5 — Photo and network boundary

- [x] Remove implicit HTTP(S) photo fetching and the HTTP client dependency/feature.
- [x] Accept only caller-provided local bytes, Base64, or data URLs.
- [x] Enforce the decoded 5 MiB limit and JPEG/PNG/WebP/GIF/AVIF/BMP allowlist.
- [x] Reject SVG, unsupported MIME types, malformed and non-canonical Base64, and oversized payloads.
- [x] Preserve exact byte-slice boundaries and leave failed mutations unchanged.

## Phase 6 — Regression tests, docs, and CI

- [x] Port the TypeScript security regression coverage applicable to Rust.
- [x] Add deterministic property-style generated V2 contact/card round-trip tests.
- [x] Add a repeatable malformed JSON corpus covering unsupported versions, malformed IDs/Base64, duplicates, alias conflicts, forbidden metadata, and oversized fields.
- [x] Add shared golden JSON fixtures based on the TypeScript 1.0.0 V1/V2 serialization tests.
- [x] Add `SECURITY.md`, `CHANGELOG.md`, and this Rust-specific V1-to-V2 migration guide.
- [x] Rewrite README examples and trust-boundary/API guidance for the actual Rust API.
- [x] Add crate-level rustdoc and docs.rs metadata.
- [x] Add CI jobs for stable Rust, the declared Rust 1.88 MSRV, formatting, Clippy, tests, docs, and a package publish dry-run.
- [x] Add a dependency advisory audit using `cargo audit`.
- [x] Audit runtime dependencies: no implicit network client or Majik Key/Majik Signature runtime dependency.

## Phase 7 — Release readiness

- [x] Set crate version and release metadata to 1.0.0 to match the TypeScript package.
- [x] Set the repository and docs.rs links to the Rust repository, omit redundant homepage metadata, and align README/changelog metadata.
- [x] Confirm `Cargo.toml` release metadata and packaged file allowlist.
- [x] Keep `Cargo.lock` untracked, as this is a library crate; CI resolves a lock for advisory checks and validates locked build/package commands.
- [x] Verify frozen V1 contact/card fixtures still normalize to V2.
- [x] Verify canonical V2 golden fixtures, aliases, metadata, and key bytes round-trip.
- [x] Verify Rust output against golden fixtures copied from the TypeScript 1.0.0 serialization contract.
- [x] Confirm the release-preparation PR passes every stable, Rust 1.88 MSRV, package dry-run, and dependency-audit CI job.
- [ ] Complete final maintainer/security review of the release candidate.
- [ ] Publish to crates.io only after explicit release approval and merge.
- [ ] Create/push the `v1.0.0` tag only after the release PR is merged and verified.
- [ ] Verify the published crates.io artifact and docs.rs page after publication.

## Phase 8 — Rust-native parsing and memory hardening

- [x] Add a duplicate-key rejecting JSON visitor for raw byte input, including escaped-equivalent keys and nested objects.
- [x] Enforce raw JSON document limits before Serde allocates contact, contact-card, and group (16 MiB each) values.
- [x] Add strict byte/string entrypoints for contacts, contact cards, and groups while retaining the existing Value-based APIs.
- [x] Remove temporary full-metadata serialization/deserialization from metadata validation and defensive copying.
- [x] Reject custom metadata keys that collide with standard flattened metadata fields.
- [x] Forbid unsafe code at the crate root.
- [x] Assert that public contact, group, and metadata models remain Send + Sync.
- [x] Confirm the Rust-native hardening PR passes stable Rust and Rust 1.88 CI, docs, package dry-run, and dependency audit.

## Release notes

- The TypeScript package version is the compatibility reference; the Rust crate is its idiomatic Rust port, not a source-compatible API.
- V1 parsing and compatibility aliases are intentionally retained. Removing them requires a later breaking release and an explicit downstream migration plan.
- No Cargo.lock is committed because the repository is a library crate and ignores it. The audit workflow generates a lock file transiently; CI also runs locked validation and a publish dry-run.
- The publish workflow is tag-triggered and must validate that the `vX.Y.Z` tag matches the version in `Cargo.toml`.
- Publication is not part of this PR. Do not create the tag or publish automatically from a release-preparation change.

