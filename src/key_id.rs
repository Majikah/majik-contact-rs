//! Stable namespaced public-key identifiers shared with Majik Key.
 //!
 //! This module intentionally contains identifiers only. Storing an identifier
 //! does not imply that Contact implements or validates the named algorithm.

/// Namespaced identifiers used by the TypeScript Contact 1.0.0 contract.
pub struct ContactKeyId;

impl ContactKeyId {
    // Classical algorithms.
    pub const X25519: &'static str = "classic:x25519";
    pub const ED25519: &'static str = "classic:ed25519";

    // Post-quantum KEMs.
    pub const ML_KEM_512: &'static str = "pq:ml-kem-512";
    pub const ML_KEM_768: &'static str = "pq:ml-kem-768";
    pub const ML_KEM_1024: &'static str = "pq:ml-kem-1024";
    pub const HQC_128: &'static str = "pq:hqc-128";
    pub const HQC_192: &'static str = "pq:hqc-192";
    pub const HQC_256: &'static str = "pq:hqc-256";

    // Post-quantum signatures.
    pub const ML_DSA_44: &'static str = "pq:ml-dsa-44";
    pub const ML_DSA_65: &'static str = "pq:ml-dsa-65";
    pub const ML_DSA_87: &'static str = "pq:ml-dsa-87";

    // Stateless hash-based signatures.
    pub const SLH_DSA_SHA2_128S: &'static str = "pq:slh-dsa-sha2-128s";
    pub const SLH_DSA_SHA2_128F: &'static str = "pq:slh-dsa-sha2-128f";
    pub const SLH_DSA_SHA2_192S: &'static str = "pq:slh-dsa-sha2-192s";
    pub const SLH_DSA_SHA2_192F: &'static str = "pq:slh-dsa-sha2-192f";
    pub const SLH_DSA_SHA2_256S: &'static str = "pq:slh-dsa-sha2-256s";
    pub const SLH_DSA_SHA2_256F: &'static str = "pq:slh-dsa-sha2-256f";
    pub const SLH_DSA_SHAKE_128S: &'static str = "pq:slh-dsa-shake-128s";
    pub const SLH_DSA_SHAKE_128F: &'static str = "pq:slh-dsa-shake-128f";
    pub const SLH_DSA_SHAKE_192S: &'static str = "pq:slh-dsa-shake-192s";
    pub const SLH_DSA_SHAKE_192F: &'static str = "pq:slh-dsa-shake-192f";
    pub const SLH_DSA_SHAKE_256S: &'static str = "pq:slh-dsa-shake-256s";
    pub const SLH_DSA_SHAKE_256F: &'static str = "pq:slh-dsa-shake-256f";

    // Falcon and reserved FN-DSA identifiers.
    pub const FALCON_512: &'static str = "pq:falcon-512";
    pub const FALCON_1024: &'static str = "pq:falcon-1024";
    pub const FN_DSA_512: &'static str = "pq:fn-dsa-512";
    pub const FN_DSA_1024: &'static str = "pq:fn-dsa-1024";

    // Stateful hash-based signature.
    pub const LMS: &'static str = "pq:lms";

    // Web3 identity identifiers.
    pub const BTC: &'static str = "web3:btc";
    pub const ETH: &'static str = "web3:eth";
    pub const SOL: &'static str = "web3:sol";
}

/// Extensible identifier string. Unknown future namespaced IDs are preserved.
pub type ContactKeyIdentifier = String;

/// Validates the same bounded namespace grammar as TypeScript Contact 1.0.0.
///
/// Grammar: `^[a-z][a-z0-9-]{0,31}:[a-z0-9][a-z0-9._-]{0,95}$`,
/// with a maximum total length of 128 ASCII bytes.
pub fn is_valid_contact_key_id(value: &str) -> bool {
    if value.len() > 128 || !value.is_ascii() {
        return false;
    }
    let Some((namespace, identifier)) = value.split_once(':') else {
        return false;
    };
    if identifier.contains(':') {
        return false;
    }

    let mut namespace_chars = namespace.bytes();
    match namespace_chars.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    let namespace_tail: Vec<u8> = namespace_chars.collect();
    if namespace_tail.len() > 31
        || !namespace_tail
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return false;
    }

    let mut identifier_chars = identifier.bytes();
    match identifier_chars.next() {
        Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit() => {}
        _ => return false,
    }
    let identifier_tail: Vec<u8> = identifier_chars.collect();
    identifier_tail.len() <= 95
        && identifier_tail.iter().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(*b, b'.' | b'_' | b'-')
        })
}
