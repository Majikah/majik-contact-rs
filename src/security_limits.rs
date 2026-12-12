//! Bounded resource limits shared with the TypeScript 1.0.0 implementation.

/// Maximum sizes and fan-in values enforced at untrusted-data boundaries.
pub struct SecurityLimits;

impl SecurityLimits {
    pub const MAX_CONTACT_ID_LENGTH: usize = 256;
    pub const MAX_FINGERPRINT_LENGTH: usize = 512;
    pub const MAX_PUBLIC_KEYS_PER_CONTACT: usize = 64;
    pub const MAX_PUBLIC_KEY_BYTES: usize = 1_048_576;
    pub const MAX_TOTAL_PUBLIC_KEY_BYTES: usize = 4_194_304;

    // Rust byte-entrypoint caps are applied before JSON parsing/allocation.
    pub const MAX_CONTACT_JSON_BYTES: usize = 16 * 1_024 * 1_024;
    pub const MAX_CONTACT_CARD_JSON_BYTES: usize = 16 * 1_024 * 1_024;
    pub const MAX_GROUP_JSON_BYTES: usize = 16 * 1_024 * 1_024;

    pub const MAX_METADATA_DEPTH: usize = 8;
    pub const MAX_METADATA_PROPERTIES: usize = 1_024;
    pub const MAX_METADATA_NODES: usize = 4_096;
    pub const MAX_METADATA_ARRAY_LENGTH: usize = 256;
    pub const MAX_METADATA_STRING_LENGTH: usize = 16_384;
    pub const MAX_METADATA_TOTAL_STRING_LENGTH: usize = 262_144;

    pub const MAX_GROUP_ID_LENGTH: usize = 256;
    pub const MAX_GROUP_MEMBERS: usize = 10_000;
    pub const MAX_GROUPS_PER_SET_OPERATION: usize = 64;
    pub const MAX_GROUP_DESCRIPTION_LENGTH: usize = 4_096;
    pub const MAX_GROUP_COLOR_LENGTH: usize = 64;
    pub const MAX_GROUP_PHOTO_BYTES: usize = 5 * 1_024 * 1_024;
}
