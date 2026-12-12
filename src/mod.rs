//! # Majik Contact
//!
//! A versioned Rust contact and public-identity data model aligned with the
//! `@majikah/majik-contact` 1.0.0 wire contract.
//!
//! The canonical V2 model stores algorithm-indexed public keys as owned bytes,
//! validates untrusted contact and group data against bounded resource limits,
//! and continues to read legacy unversioned V1 contact and contact-card records.
//!
//! # Security model
//!
//! This crate stores public identity data. It does not generate keys, perform
//! cryptographic operations, authenticate contact sources, or establish trust
//! in a fingerprint or key binding. Applications must perform those checks in
//! their own cryptographic and trust layers. See the repository's
//! `SECURITY.md` for limits and integration responsibilities.
//!
//! # Modules
//!
//! - [`contacts`] — contact and contact-group models.
//! - [`key_id`] — stable namespaced public-key identifiers.
//! - [`serialization`] — V1/V2 parsing, normalization, and migration.
//! - [`security`] and [`security_limits`] — bounded metadata validation.
//! - `strict_json` — duplicate-key rejecting, byte-bounded JSON parsing.
//! - [`types`] — public data types and wire schemas.

#![forbid(unsafe_code)]

pub mod constants;
pub mod contacts;
pub mod errors;
pub mod key_id;
pub mod security;
pub mod security_limits;
pub mod serialization;
mod strict_json;
pub mod types;
mod utils;

pub use constants::*;
pub use contacts::majik_contact::MajikContact;
pub use contacts::majik_contact_group::MajikContactGroup;
pub use errors::*;
pub use key_id::{is_valid_contact_key_id, ContactKeyId, ContactKeyIdentifier};
pub use security::{clone_contact_metadata, validate_contact_metadata};
pub use security_limits::SecurityLimits;
pub use serialization::*;
pub use types::*;
pub use utils::{is_system_group_id, normalize_photo_to_base64};
