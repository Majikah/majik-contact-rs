//! `majik-contact`: a cryptographically secure contact and identity model for Majikah.
//!
//! Crate root, the Rust counterpart of `index.ts` (wired up via `[lib] path` in `Cargo.toml`).

pub mod constants;
pub mod contacts;
pub mod errors;
pub mod key_id;
pub mod security;
pub mod security_limits;
pub mod serialization;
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
