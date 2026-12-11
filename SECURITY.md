# Security Policy

## Scope and trust model

Majik Contact is a passive representation of public contact and identity data. It stores public-key bytes, an application ID, a caller-provided fingerprint, metadata, and contact-group information.

The crate does **not** generate keys, perform signing or verification, run a KEM, derive secrets, authenticate identity, validate cryptographic key material for a named algorithm, or establish trust in a fingerprint. A syntactically valid identifier such as `pq:ml-dsa-87` is a label, not proof that the bytes are a valid ML-DSA key.

Applications are responsible for authenticating where a contact came from, authenticating the binding between the identity and its public keys, selecting algorithms suitable for a protocol, securely storing their own secrets, and safely rendering user-controlled metadata.

## Reporting a vulnerability

Please do not publish an exploitable vulnerability in a public issue. Send a private report to **business@thezelijah.world** with the subject **Confidential security report — majik-contact-rs**. Include the affected crate version, Rust toolchain, a minimal reproduction, expected and observed behavior, and any known impact. Do not include private keys or real user contact data.

We will acknowledge reports and coordinate a fix and disclosure with the reporter. Please allow maintainers a reasonable opportunity to investigate before public disclosure.

## Enforced resource limits

The following limits are enforced by the 1.0.0 model and parsing/mutation boundaries:

| Input | Limit |
| --- | ---: |
| Contact ID | 256 characters |
| Fingerprint | 512 characters |
| Public keys per contact | 64 |
| Bytes per public key | 1 MiB |
| Aggregate public-key bytes per contact | 4 MiB |
| Metadata nesting depth | 8 |
| Metadata JSON values/nodes | 4,096 |
| Metadata properties | 1,024 |
| Metadata array length | 256 |
| Metadata string length | 16 KiB |
| Aggregate metadata string length | 256 KiB |
| Group ID | 256 characters |
| Group members | 10,000 |
| Groups in one set operation | 64 |
| Group description | 4,096 characters |
| Group color | 64 characters |
| Group photo | 5 MiB decoded bytes |

These are generic resource limits. The crate intentionally does not impose algorithm-specific public-key lengths because it is an algorithm-agnostic data model.

## Input validation

- Namespaced key IDs are ASCII, bounded, and syntax-checked. Unknown but well-formed identifiers are retained for forward compatibility.
- Duplicate IDs, empty key byte arrays, malformed Base64, non-canonical Base64 at wire boundaries, oversized encoded input, unsupported schema versions, and conflicting V2 compatibility aliases are rejected.
- Metadata is restricted to JSON-compatible values and checked against aggregate depth, node, property, array, and string budgets.
- Metadata keys named `__proto__`, `prototype`, and `constructor` are rejected.
- Publicly mutable contact/group metadata is revalidated before serialization.
- Group batch and set operations validate the complete proposed state before applying it, so failed operations do not partially mutate membership.
- Supplied public-key byte buffers are copied into the owned model, and getters return detached copies; no caller-owned mutable buffer is retained as internal state.

## Photo and network boundary

Group photos are limited to JPEG, PNG, WebP, GIF, AVIF, and BMP, with a 5 MiB decoded-byte cap. SVG and unsupported MIME types are rejected.

The library never fetches remote photo URLs. Callers that need remote images must fetch them outside this crate using an explicit egress policy, validate redirects and content type, enforce response-size and timeout limits, and pass only the accepted local bytes to Contact. This avoids hidden network access and prevents this library from becoming an SSRF fetch primitive.

## Important integration responsibilities

1. **Bound the raw document before parsing.** The normalizers accept `serde_json::Value`; by the time they are called, the input JSON has already been allocated and parsed. Enforce an HTTP/message/file size limit before parsing untrusted JSON.
2. **Authenticate identities and key bindings.** A contact ID or fingerprint is caller-supplied data. Do not treat it as proof of identity.
3. **Validate keys in the crypto layer.** The crate validates non-empty byte buffers and generic size limits, not algorithm-specific public-key encodings or mathematical validity.
4. **Choose signer keys explicitly.** `to_expected_signer_v2` includes only the algorithm IDs selected by the caller. Authenticate the contact before using the projection.
5. **Escape metadata at output boundaries.** Metadata may contain attacker-controlled text. Apply context-appropriate escaping for HTML, terminal output, SQL, shell commands, logs, and other interpreters.
6. **Protect private data elsewhere.** Contact stores public material only. It does not provide secure storage, encryption-at-rest, private-key handling, or zeroization guarantees for secret material.
7. **Apply application lifecycle controls.** The crate bounds contact-specific structures, but applications remain responsible for concurrency, total process memory, request rates, persistence quotas, and retention policy.

## Dependencies and network behavior

The crate has no HTTP client dependency and does not perform network requests. Runtime dependencies are used for Base64, ordered collections, serialization, error types, and timestamp generation. Dependency advisories are checked in CI with `cargo audit`.

The `time` dependency requirement is `0.3.47` or newer, which includes the fix for [RUSTSEC-2026-0009](https://rustsec.org/advisories/RUSTSEC-2026-0009.html). The crate declares Rust 1.88 as its MSRV to match the maintained dependency line.

## Supported releases

Security fixes are applied to the latest supported release line. Upgrade to the latest compatible crate version when a security update is available.
