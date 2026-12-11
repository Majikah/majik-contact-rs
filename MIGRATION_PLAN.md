# Majik Contact Rust 1.0.0 Parity Plan

This document tracks the Rust port's migration to the stable contract and security posture established by `@majikah/majik-contact` 1.0.0.

The TypeScript repository is the behavioral and wire-format reference. Rust should preserve the same schemas, validation rules, limits, ordering, migration behavior, and trust boundaries while retaining idiomatic Rust APIs.

## Release target

- TypeScript reference: `Majikah/majik-contact` 1.0.0.
- Rust target: prepare `majik-contact` 1.0.0 for crates.io only after all implementation, documentation, CI, and security gates below pass.
- The Rust crate must not be published as 1.0.0 until the final release-readiness review is complete.

## Compatibility and architecture decisions

- Keep one version-neutral `MajikContact` Rust type; do not introduce separate V1/V2 runtime classes or versioned module paths.
- V2 is the canonical in-memory and serialized contact/card model. Continue accepting legacy V1 records and provide explicit V1-to-V2 migration/normalization helpers.
- Store public-key material as owned raw `Vec<u8>` values in memory. Base64 is used only at JSON/card and explicitly encoded API boundaries.
- Use a deterministic, ordered key map and preserve unknown, well-formed namespaced key identifiers.
- Keep the Rust crate independent of Majik Key and Majik Signature at runtime. Mirror the stable key-identifier strings locally and provide a structural expected-signer projection.
- Public keys remain public data. Do not claim deterministic zeroization of public-key buffers.
- Do not add algorithm-specific public-key sizes. Apply only documented generic resource bounds.
- A Contact or expected-signer projection does not authenticate identity or establish trust. Integrators must authenticate the source and key binding.

## Parity checklist

### Phase 0 — Baseline audit and migration plan
- [x] Inspect the TypeScript 1.0.0 repository and its final security-hardening scope.
- [x] Inspect the current Rust crate, public API, serialization, photo handling, tests, and CI.
- [x] Record the contract decisions, security gaps, and implementation phases in this file.

### Phase 1 — Algorithm-indexed, byte-native contact model
- [ ] Add the complete local `ContactKeyId` namespace from TypeScript, including classic, PQ KEM, PQ signatures, hash-based signatures, Falcon/FN-DSA, LMS, and Web3 IDs.
- [ ] Validate namespaced IDs while allowing unknown future IDs that satisfy the namespace grammar.
- [ ] Add V2 key-entry and initialization types.
- [ ] Replace fixed-field runtime key storage with a canonical ordered map of raw bytes.
- [ ] Add defensive-copy getters, deterministic key listing, `has/set/remove` operations, and explicit Base64 helpers.
- [ ] Retain the legacy constructor/factory/accessors as compatibility adapters.
- [ ] Enforce contact ID, fingerprint, key-count, individual-key, and aggregate-key limits.
- [ ] Add tests for unknown IDs, deterministic ordering, duplicate IDs, defensive copies, limits, and legacy adapters.

### Phase 2 — V2 schemas, V1 migration, and Signature V2 adapter
- [ ] Add explicit V1/V2 serialized contact and contact-card types.
- [ ] Emit V2 from all current serialization methods with sorted `keys` and the four required legacy aliases.
- [ ] Accept V1 and V2 input; reject unsupported versions, duplicate IDs, malformed entries, non-canonical Base64, and alias/key conflicts.
- [ ] Add idempotent normalize helpers and explicit V1-to-V2 migration helpers for contacts and cards.
- [ ] Preserve unknown namespaced IDs through parse/serialize and migration.
- [ ] Add a structural `ContactExpectedSignerV2` projection that requires a non-empty, unique caller-selected set of signer algorithms; never select KEM or wallet keys implicitly.
- [ ] Add cross-language JSON fixtures and exact wire-shape/round-trip tests.

### Phase 3 — Contact and metadata security hardening
- [ ] Add the TypeScript resource limits: contact ID 256, fingerprint 512, 64 keys/contact, 1 MiB/key, 4 MiB aggregate key bytes.
- [ ] Bound metadata depth (8), nodes (4,096), properties (1,024), array length (256), string length (16 KiB), and aggregate string bytes (256 KiB).
- [ ] Reject non-JSON metadata, non-finite numbers, excessive nesting/size, and forbidden property names (`__proto__`, `prototype`, `constructor`).
- [ ] Deep-copy metadata at construction/update boundaries and revalidate mutable metadata before serialization.
- [ ] Bound legacy encoded key strings before Base64 decoding.
- [ ] Ensure failed validation never partially mutates contact state.

### Phase 4 — Contact-group parity and atomic operations
- [ ] Preserve the existing group batch operations and static/instance merge/intersection APIs.
- [ ] Add group ID 256, contact/member ID 256, group membership 10,000, and set-operation fan-in 64 limits.
- [ ] Bound descriptions (4,096), colors (64), names, timestamps, and serialized metadata.
- [ ] Revalidate mutable group metadata and photos at serialization boundaries.
- [ ] Ensure batch add/remove and set operations validate and compute the complete result before mutating state.
- [ ] Add adversarial tests for oversized membership, fan-in, invalid IDs, duplicate inputs, and atomicity.

### Phase 5 — Photo processing and network boundary hardening
- [ ] Remove implicit HTTP(S) photo fetching and remove the default `fetch` feature/dependency.
- [ ] Require application-controlled fetching; accept only local bytes, Base64, or data URLs.
- [ ] Enforce the 5 MiB photo limit and the TypeScript raster MIME allowlist (JPEG, PNG, WebP, GIF, AVIF, BMP).
- [ ] Reject SVG and unsupported/active document formats.
- [ ] Strictly validate and canonicalize Base64 data URLs; preserve exact byte-slice boundaries.
- [ ] Add tests for URL rejection, MIME rejection, SVG, malformed/non-canonical Base64, empty/oversized bytes, and unchanged state after failure.

### Phase 6 — Adversarial regression suite, docs, and CI
- [ ] Port the TypeScript security regression cases to Rust where applicable.
- [ ] Add serialization fuzz/property-style tests for malformed and oversized payloads.
- [ ] Add `SECURITY.md`, `CHANGELOG.md`, a TypeScript-to-Rust migration guide, and a developer-friendly README/API reference.
- [ ] Align CI with supported stable Rust and run formatting, Clippy, tests, docs, and dependency/security audits.
- [ ] Audit Cargo features and dependencies; no implicit network or unnecessary runtime dependency.
- [ ] Document all cross-language behavior differences and compatibility boundaries.

### Phase 7 — Release readiness
- [ ] Set crate/package metadata to 1.0.0 only after the parity implementation is complete.
- [ ] Confirm README, changelog, Cargo metadata, lockfile, docs.rs, and CI agree on the release version.
- [ ] Verify V1 fixtures still deserialize and V2 fixtures round-trip.
- [ ] Verify the TypeScript and Rust implementations produce equivalent canonical JSON for shared fixtures.
- [ ] Complete a final code/security review and verify crates.io publication readiness.
- [ ] Publish only after explicit release approval.

## Progress update rules

- Update this checklist in every implementation PR.
- Mark an item complete only when code and relevant tests are present.
- Record actual CI results and commit SHAs in the corresponding PR; do not mark a validation gate complete based only on local inspection.
- Keep release/publication steps unchecked until separately verified.
