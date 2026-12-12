//! `MajikContact`: a cryptographic contact identity (port of `contacts/majik-contact.ts`).

use std::collections::BTreeMap;

use crate::errors::MajikContactError;
use crate::key_id::{is_valid_contact_key_id, ContactKeyId};
use crate::security::clone_contact_metadata;
use crate::security_limits::SecurityLimits;
use crate::serialization::normalize_serialized_majik_contact;
use crate::strict_json;
use crate::types::{
    ContactExpectedSignerV2, ContactPublicKeyEntry, MajikContactCardV2, MajikContactData,
    MajikContactDataV2, MajikContactMeta, MajikKeyAddress, MajikMessageIdentityJSON,
    SerializedContactPublicKeyEntry, SerializedMajikContactV2, X25519RawKey,
};
use crate::utils::{array_to_base64, base64_to_bytes, js_len, now_iso};

type Result<T> = std::result::Result<T, MajikContactError>;

/// Represents a cryptographic contact identity.
///
/// Stores the public identity material required to identify and communicate with a peer,
/// together with user-defined metadata and contact status, including post-quantum key material
/// (`ml_key`, `ml_dsa_public_key_base64`).
///
/// Identity fields are read-only (private with accessors); `meta` is public and mutable, and
/// Metadata mutators return `Result<&mut Self>` so invalid updates fail atomically. Status mutators
/// such as `block` return `&mut Self` for chaining.
///
/// ```
/// use majik_contact::{MajikContact, MajikContactMeta, X25519RawKey};
///
/// let mut contact = MajikContact::create(
///     "user-uuid",
///     X25519RawKey::new(vec![1u8; 32]),
///     "bWw=",
///     "fingerprint",
///     Some(MajikContactMeta { label: Some("Alice".into()), ..Default::default() }),
///     None,
///     None,
/// )?;
/// contact.update_label("Alice (Lead Engineer)")?.block();
/// assert!(contact.is_blocked());
/// # Ok::<(), majik_contact::MajikContactError>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct MajikContact {
    id: String,
    public_key: X25519RawKey,
    fingerprint: String,
    ml_key: String,
    ed_public_key_base64: String,
    ml_dsa_public_key_base64: String,
    /// Canonical algorithm-indexed public-key store. BTreeMap guarantees stable ordering.
    public_keys: BTreeMap<String, Vec<u8>>,
    /// Mutable metadata attached to the contact (defaults applied at construction).
    pub meta: MajikContactMeta,
    majikah_registered: Option<bool>,
}

/// `{ ...target, ...patch }`: fields present in `patch` replace those in `target`.
fn merge_meta(target: &mut MajikContactMeta, patch: MajikContactMeta) {
    if patch.label.is_some() {
        target.label = patch.label;
    }
    if patch.notes.is_some() {
        target.notes = patch.notes;
    }
    if patch.blocked.is_some() {
        target.blocked = patch.blocked;
    }
    if patch.created_at.is_some() {
        target.created_at = patch.created_at;
    }
    if patch.updated_at.is_some() {
        target.updated_at = patch.updated_at;
    }
    target.extra.extend(patch.extra);
}

impl MajikContact {
    /// Creates a new contact from validated contact data. Metadata defaults are applied
    /// for omitted fields.
    ///
    /// # Errors
    /// [`MajikContactError`] when the contact ID, public key, ML key or fingerprint is empty.
    pub fn new(data: MajikContactData) -> Result<Self> {
        Self::assert_id(&data.id)?;
        Self::assert_public_key(&data.public_key)?;
        Self::assert_ml_key(&data.ml_key)?;
        Self::assert_fingerprint(&data.fingerprint)?;
        for encoded in [
            data.ed_public_key_base64.as_deref(),
            data.ml_dsa_public_key_base64.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if encoded.len() > 4 * SecurityLimits::MAX_PUBLIC_KEY_BYTES.div_ceil(3) {
                return Err(MajikContactError::new(
                    "Optional public key exceeds the Base64 size limit",
                ));
            }
        }

        let now = now_iso();
        let mut meta = MajikContactMeta {
            label: Some(String::new()),
            notes: Some(String::new()),
            blocked: Some(false),
            created_at: Some(now.clone()),
            updated_at: Some(now),
            extra: Default::default(),
        };
        if let Some(patch) = data.meta {
            merge_meta(&mut meta, patch);
        }
        let meta = clone_contact_metadata(&meta)?;

        // The legacy fixed fields are serialized Base64 boundaries. Decode them strictly
        // before constructing the canonical raw-byte map; never silently drop malformed keys.
        let ml_key_bytes = Self::decode_legacy_public_key(ContactKeyId::ML_KEM_768, &data.ml_key)?
            .ok_or_else(|| {
                MajikContactError::new("Required legacy ML-KEM public key is missing")
            })?;
        let ed_key_bytes = data
            .ed_public_key_base64
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| Self::decode_legacy_public_key(ContactKeyId::ED25519, value))
            .transpose()?
            .flatten();
        let ml_dsa_key_bytes = data
            .ml_dsa_public_key_base64
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| Self::decode_legacy_public_key(ContactKeyId::ML_DSA_87, value))
            .transpose()?
            .flatten();

        let mut public_keys = BTreeMap::new();
        public_keys.insert(ContactKeyId::X25519.to_owned(), data.public_key.raw.clone());
        public_keys.insert(ContactKeyId::ML_KEM_768.to_owned(), ml_key_bytes);
        if let Some(bytes) = ed_key_bytes {
            public_keys.insert(ContactKeyId::ED25519.to_owned(), bytes);
        }
        if let Some(bytes) = ml_dsa_key_bytes {
            public_keys.insert(ContactKeyId::ML_DSA_87.to_owned(), bytes);
        }

        Ok(Self {
            id: data.id,
            public_key: data.public_key,
            fingerprint: data.fingerprint,
            ml_key: data.ml_key,
            ed_public_key_base64: data.ed_public_key_base64.unwrap_or_default(),
            ml_dsa_public_key_base64: data.ml_dsa_public_key_base64.unwrap_or_default(),
            public_keys,
            meta,
            majikah_registered: data.majikah_registered,
        })
    }

    /// Creates a contact from the canonical algorithm-indexed, byte-native model.
    ///
    /// Every supplied key is validated and copied as raw bytes. Duplicate identifiers and
    /// resource-limit violations are rejected before the contact is created.
    pub fn new_v2(data: MajikContactDataV2) -> Result<Self> {
        Self::assert_id(&data.id)?;
        Self::assert_fingerprint(&data.fingerprint)?;

        if data.keys.len() > SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT {
            return Err(MajikContactError::new(format!(
                "Contact cannot contain more than {} public keys",
                SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT
            )));
        }

        let mut public_keys = BTreeMap::new();
        let mut total_bytes = 0usize;
        for entry in data.keys {
            Self::assert_key_id(&entry.id)?;
            if entry.public_key.is_empty() {
                return Err(MajikContactError::new(format!(
                    "Public key for {} must contain non-empty bytes",
                    entry.id
                )));
            }
            if entry.public_key.len() > SecurityLimits::MAX_PUBLIC_KEY_BYTES {
                return Err(MajikContactError::new(format!(
                    "Public key for {} exceeds the {}-byte limit",
                    entry.id,
                    SecurityLimits::MAX_PUBLIC_KEY_BYTES
                )));
            }
            total_bytes = total_bytes.saturating_add(entry.public_key.len());
            if total_bytes > SecurityLimits::MAX_TOTAL_PUBLIC_KEY_BYTES {
                return Err(MajikContactError::new(
                    "Contact exceeds the aggregate public-key byte limit",
                ));
            }
            if public_keys.contains_key(&entry.id) {
                return Err(MajikContactError::new(format!(
                    "Duplicate public-key identifier: {}",
                    entry.id
                )));
            }
            public_keys.insert(entry.id, entry.public_key);
        }

        let now = now_iso();
        let mut meta = MajikContactMeta {
            label: Some(String::new()),
            notes: Some(String::new()),
            blocked: Some(false),
            created_at: Some(now.clone()),
            updated_at: Some(now),
            extra: Default::default(),
        };
        if let Some(patch) = data.meta {
            merge_meta(&mut meta, patch);
        }
        let meta = clone_contact_metadata(&meta)?;

        let mut contact = Self {
            id: data.id,
            public_key: X25519RawKey::default(),
            fingerprint: data.fingerprint,
            ml_key: String::new(),
            ed_public_key_base64: String::new(),
            ml_dsa_public_key_base64: String::new(),
            public_keys,
            meta,
            majikah_registered: data.majikah_registered,
        };
        contact.sync_legacy_aliases();
        Ok(contact)
    }

    /// Preferred convenience factory for constructing an algorithm-indexed contact.
    pub fn create_v2(data: MajikContactDataV2) -> Result<Self> {
        Self::new_v2(data)
    }

    /// Creates a legacy-compatible contact using the original fixed-field inputs.
    pub fn create(
        id: impl Into<String>,
        public_key: X25519RawKey,
        ml_key: impl Into<String>,
        fingerprint: impl Into<String>,
        meta: Option<MajikContactMeta>,
        ed_public_key_base64: Option<String>,
        ml_dsa_public_key_base64: Option<String>,
    ) -> Result<Self> {
        Self::new(MajikContactData {
            id: id.into(),
            public_key,
            fingerprint: fingerprint.into(),
            ml_key: ml_key.into(),
            meta,
            majikah_registered: None,
            ed_public_key_base64,
            ml_dsa_public_key_base64,
        })
    }

    /* ---------------- Accessors (TS `readonly` fields) ---------------- */

    /// Application-level identifier (independent of the key material).
    pub fn id(&self) -> &str {
        &self.id
    }
    /// X25519 public key material.
    pub fn public_key(&self) -> &X25519RawKey {
        &self.public_key
    }
    /// Cryptographic identity fingerprint.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    /// Serialized ML-KEM public-key material.
    pub fn ml_key(&self) -> &str {
        &self.ml_key
    }
    /// Base64 Ed25519 public key (empty string when none was supplied).
    pub fn ed_public_key_base64(&self) -> &str {
        &self.ed_public_key_base64
    }
    /// Base64 ML-DSA public key (empty string when none was supplied).
    pub fn ml_dsa_public_key_base64(&self) -> &str {
        &self.ml_dsa_public_key_base64
    }

    /* ---------------- Algorithm-indexed public keys ---------------- */

    fn assert_key_id(id: &str) -> Result<()> {
        if !is_valid_contact_key_id(id) {
            return Err(MajikContactError::new(
                "Public-key identifier must be a valid namespaced string",
            ));
        }
        Ok(())
    }

    /// Returns a defensive copy of raw public-key bytes for a namespaced ID.
    pub fn get_public_key(&self, id: &str) -> Result<Option<Vec<u8>>> {
        Self::assert_key_id(id)?;
        Ok(self.public_keys.get(id).cloned())
    }

    /// Returns canonical Base64 for a key, or None when the key is absent.
    pub fn get_public_key_base64(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .get_public_key(id)?
            .map(|bytes| array_to_base64(&bytes)))
    }

    /// Returns all public keys in deterministic identifier order.
    pub fn get_public_keys(&self) -> Vec<ContactPublicKeyEntry> {
        self.public_keys
            .iter()
            .map(|(id, public_key)| ContactPublicKeyEntry {
                id: id.clone(),
                public_key: public_key.clone(),
            })
            .collect()
    }

    /// Returns all public keys as canonical Base64 wire entries.
    pub fn get_public_keys_base64(&self) -> Vec<SerializedContactPublicKeyEntry> {
        self.public_keys
            .iter()
            .map(|(id, public_key)| SerializedContactPublicKeyEntry {
                id: id.clone(),
                public_key: array_to_base64(public_key),
            })
            .collect()
    }

    /// Whether the contact contains the specified namespaced public-key ID.
    pub fn has_public_key(&self, id: &str) -> Result<bool> {
        Self::assert_key_id(id)?;
        Ok(self.public_keys.contains_key(id))
    }

    /// Adds or replaces a public key using raw bytes.
    ///
    /// The bytes are copied. Existing entries are replaced atomically and the
    /// legacy aliases are refreshed from the canonical key map.
    pub fn set_public_key(&mut self, id: &str, public_key: impl AsRef<[u8]>) -> Result<&mut Self> {
        Self::assert_key_id(id)?;
        let bytes = public_key.as_ref();
        if bytes.is_empty() {
            return Err(MajikContactError::new(
                "Public key must contain non-empty bytes",
            ));
        }
        if bytes.len() > SecurityLimits::MAX_PUBLIC_KEY_BYTES {
            return Err(MajikContactError::new(format!(
                "Public key exceeds the {}-byte limit",
                SecurityLimits::MAX_PUBLIC_KEY_BYTES
            )));
        }
        if !self.public_keys.contains_key(id)
            && self.public_keys.len() >= SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT
        {
            return Err(MajikContactError::new(format!(
                "Contact cannot contain more than {} public keys",
                SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT
            )));
        }

        let previous_bytes = self.public_keys.get(id).map_or(0, Vec::len);
        let total_bytes = self
            .public_keys
            .values()
            .map(Vec::len)
            .sum::<usize>()
            .saturating_sub(previous_bytes)
            .saturating_add(bytes.len());
        if total_bytes > SecurityLimits::MAX_TOTAL_PUBLIC_KEY_BYTES {
            return Err(MajikContactError::new(
                "Contact exceeds the aggregate public-key byte limit",
            ));
        }

        self.public_keys.insert(id.to_owned(), bytes.to_vec());
        self.sync_legacy_aliases();
        Ok(self)
    }

    /// Adds or replaces a public key supplied as canonical Base64.
    pub fn set_public_key_base64(&mut self, id: &str, encoded: &str) -> Result<&mut Self> {
        Self::assert_key_id(id)?;
        if encoded.is_empty()
            || encoded.len() > 4 * SecurityLimits::MAX_PUBLIC_KEY_BYTES.div_ceil(3)
        {
            return Err(MajikContactError::new(
                "Public key must be a non-empty Base64 string within the size limit",
            ));
        }
        let bytes = base64_to_bytes(encoded)
            .map_err(|e| MajikContactError::with_cause("Public key Base64 is invalid", e))?;
        if bytes.is_empty() || array_to_base64(&bytes) != encoded {
            return Err(MajikContactError::new(
                "Public key must be canonical Base64",
            ));
        }
        self.set_public_key(id, bytes)
    }

    /// Removes a public key without changing the contact ID or fingerprint.
    pub fn remove_public_key(&mut self, id: &str) -> Result<bool> {
        Self::assert_key_id(id)?;
        let removed = self.public_keys.remove(id).is_some();
        if removed {
            self.sync_legacy_aliases();
        }
        Ok(removed)
    }

    /// Projects caller-selected keys into Majik Signature V2's expected-signer shape.
    ///
    /// The caller must pass unique namespaced identifiers. No KEM, key-agreement, or wallet
    /// key is selected implicitly. This does not authenticate the Contact or establish trust.
    pub fn to_expected_signer_v2<S: AsRef<str>>(
        &self,
        algorithms: &[S],
    ) -> Result<ContactExpectedSignerV2> {
        if algorithms.is_empty() || algorithms.len() > SecurityLimits::MAX_PUBLIC_KEYS_PER_CONTACT {
            return Err(MajikContactError::new(
                "At least one expected-signer algorithm identifier is required",
            ));
        }

        let mut seen = std::collections::BTreeSet::new();
        let mut keys = Vec::with_capacity(algorithms.len());
        for algorithm in algorithms {
            let id = algorithm.as_ref();
            Self::assert_key_id(id)?;
            if !seen.insert(id.to_owned()) {
                return Err(MajikContactError::new(format!(
                    "Duplicate expected-signer algorithm identifier: {id}"
                )));
            }
            let public_key = self.get_public_key_base64(id)?.ok_or_else(|| {
                MajikContactError::new(format!(
                    "Contact does not contain the requested signer public key: {id}"
                ))
            })?;
            keys.push(SerializedContactPublicKeyEntry {
                id: id.to_owned(),
                public_key,
            });
        }
        keys.sort_by(|left, right| left.id.cmp(&right.id));

        Ok(ContactExpectedSignerV2 {
            signer_id: self.fingerprint.clone(),
            keys,
        })
    }

    /// Refreshes deprecated fixed-field API views from the indexed map.
    fn sync_legacy_aliases(&mut self) {
        self.public_key.raw = self
            .public_keys
            .get(ContactKeyId::X25519)
            .cloned()
            .unwrap_or_default();
        self.ml_key = self
            .public_keys
            .get(ContactKeyId::ML_KEM_768)
            .map(|bytes| array_to_base64(bytes))
            .unwrap_or_default();
        self.ed_public_key_base64 = self
            .public_keys
            .get(ContactKeyId::ED25519)
            .map(|bytes| array_to_base64(bytes))
            .unwrap_or_default();
        self.ml_dsa_public_key_base64 = self
            .public_keys
            .get(ContactKeyId::ML_DSA_87)
            .map(|bytes| array_to_base64(bytes))
            .unwrap_or_default();
    }

    /* ---------------- Validation ---------------- */

    fn assert_id(id: &str) -> Result<()> {
        if id.is_empty()
            || js_len(id) > SecurityLimits::MAX_CONTACT_ID_LENGTH
            || id.chars().any(|c| c.is_control())
        {
            return Err(MajikContactError::new(format!(
                "Contact ID must be a non-empty string of at most {} characters without control characters",
                SecurityLimits::MAX_CONTACT_ID_LENGTH
            )));
        }
        Ok(())
    }

    fn assert_ml_key(key: &str) -> Result<()> {
        if key.is_empty() || key.len() > 4 * SecurityLimits::MAX_PUBLIC_KEY_BYTES.div_ceil(3) {
            return Err(MajikContactError::new(
                "ML Key must be a non-empty string within the Base64 size limit",
            ));
        }
        Ok(())
    }

    /// Strictly decodes one legacy Base64 key into the canonical raw-byte map.
    fn decode_legacy_public_key(id: &str, encoded: &str) -> Result<Option<Vec<u8>>> {
        if encoded.is_empty() {
            return Ok(None);
        }
        if encoded.len() > 4 * SecurityLimits::MAX_PUBLIC_KEY_BYTES.div_ceil(3) {
            return Err(MajikContactError::new(format!(
                "Public key for {id} exceeds the encoded size limit"
            )));
        }

        let bytes = base64_to_bytes(encoded).map_err(|error| {
            MajikContactError::with_cause(format!("Public key for {id} is invalid Base64"), error)
        })?;
        if bytes.is_empty()
            || bytes.len() > SecurityLimits::MAX_PUBLIC_KEY_BYTES
            || array_to_base64(&bytes) != encoded
        {
            return Err(MajikContactError::new(format!(
                "Public key for {id} must be non-empty canonical Base64 within the size limit"
            )));
        }
        Ok(Some(bytes))
    }

    // The TS check also accepted WebCrypto `CryptoKey` objects; in Rust the only
    // representation is raw bytes, so this is always valid (kept for structural parity).
    fn assert_public_key(key: &X25519RawKey) -> Result<()> {
        if key.raw.is_empty() {
            return Err(MajikContactError::new(
                "Invalid public key: expected non-empty raw X25519 bytes",
            ));
        }
        if key.raw.len() > SecurityLimits::MAX_PUBLIC_KEY_BYTES {
            return Err(MajikContactError::new(format!(
                "X25519 public key exceeds the {}-byte limit",
                SecurityLimits::MAX_PUBLIC_KEY_BYTES
            )));
        }
        Ok(())
    }

    fn assert_fingerprint(fingerprint: &str) -> Result<()> {
        if fingerprint.is_empty()
            || js_len(fingerprint) > SecurityLimits::MAX_FINGERPRINT_LENGTH
            || fingerprint.chars().any(|c| c.is_control())
        {
            return Err(MajikContactError::new(format!(
                "Fingerprint must be a non-empty string of at most {} characters without control characters",
                SecurityLimits::MAX_FINGERPRINT_LENGTH
            )));
        }
        Ok(())
    }

    fn update_timestamp(&mut self) {
        self.meta.updated_at = Some(now_iso());
    }

    /* ---------------- Metadata ---------------- */

    /// Partially updates the metadata: only fields present in `updates` are replaced
    /// (including custom fields in `extra`). Always refreshes `updated_at`.
    pub fn update_meta(&mut self, updates: MajikContactMeta) -> Result<&mut Self> {
        let mut candidate = self.meta.clone();
        merge_meta(&mut candidate, updates);
        self.meta = clone_contact_metadata(&candidate)?;
        self.update_timestamp();
        Ok(self)
    }

    /// Updates the contact's display label after validating the aggregate metadata budget.
    pub fn update_label(&mut self, label: impl Into<String>) -> Result<&mut Self> {
        let mut candidate = self.meta.clone();
        candidate.label = Some(label.into());
        self.meta = clone_contact_metadata(&candidate)?;
        self.update_timestamp();
        Ok(self)
    }

    /// Updates the contact's notes after validating the aggregate metadata budget.
    pub fn update_notes(&mut self, notes: impl Into<String>) -> Result<&mut Self> {
        let mut candidate = self.meta.clone();
        candidate.notes = Some(notes.into());
        self.meta = clone_contact_metadata(&candidate)?;
        self.update_timestamp();
        Ok(self)
    }

    /// Whether the contact is currently blocked.
    pub fn is_blocked(&self) -> bool {
        self.meta.blocked.unwrap_or(false)
    }

    /// Sets the blocked state.
    pub fn set_blocked(&mut self, blocked: bool) -> &mut Self {
        self.meta.blocked = Some(blocked);
        self.update_timestamp();
        self
    }

    /// Blocks the contact (idempotent: no timestamp change when already blocked).
    pub fn block(&mut self) -> &mut Self {
        if !self.is_blocked() {
            self.set_blocked(true);
        }
        self
    }

    /// Unblocks the contact (idempotent).
    pub fn unblock(&mut self) -> &mut Self {
        if self.is_blocked() {
            self.set_blocked(false);
        }
        self
    }

    /// Static form of [`is_blocked`](Self::is_blocked).
    pub fn is_contact_blocked(contact: &MajikContact) -> bool {
        contact.meta.blocked.unwrap_or(false)
    }

    /* ---------------- Majikah registration ---------------- */

    /// Whether a registration state has been explicitly recorded
    /// (distinguishes "unknown" from "known unregistered").
    pub fn is_majikah_identity_checked(&self) -> bool {
        self.majikah_registered.is_some()
    }

    /// Known registration state; an unchecked contact reports `false`.
    pub fn is_majikah_registered(&self) -> bool {
        self.majikah_registered.unwrap_or(false)
    }

    /// Sets the cached Majikah registration state.
    pub fn set_majikah_status(&mut self, status: bool) -> &mut Self {
        self.majikah_registered = Some(status);
        self
    }

    /* ---------------- Display / export ---------------- */

    /// Base64 address of the contact's public key.
    pub fn address(&self) -> MajikKeyAddress {
        array_to_base64(&self.public_key.raw)
    }

    /// The metadata label when non-empty, otherwise the address.
    pub fn display_name(&self) -> String {
        match self.meta.label.as_deref() {
            Some(label) if !label.is_empty() => label.to_owned(),
            _ => self.address(),
        }
    }

    /// Returns the canonical Base64 representation of a key, or an empty compatibility alias.
    fn public_key_base64_or_empty(&self, id: &str) -> String {
        self.public_keys
            .get(id)
            .map(|bytes| array_to_base64(bytes))
            .unwrap_or_default()
    }

    /// Converts the contact into a shareable card (no notes/timestamps).
    pub fn to_contact_card(&self) -> Result<MajikContactCardV2> {
        let meta = clone_contact_metadata(&self.meta)?;
        let keys = self.get_public_keys_base64();
        Ok(MajikContactCardV2 {
            schema_version: 2,
            id: self.id.clone(),
            label: meta.label.clone().unwrap_or_default(),
            fingerprint: self.fingerprint.clone(),
            keys,
            public_key: self.public_key_base64_or_empty(ContactKeyId::X25519),
            ml_key: self.public_key_base64_or_empty(ContactKeyId::ML_KEM_768),
            ed_public_key_base64: self.public_key_base64_or_empty(ContactKeyId::ED25519),
            ml_dsa_public_key_base64: self.public_key_base64_or_empty(ContactKeyId::ML_DSA_87),
        })
    }

    /// Serializes the contact into canonical schemaVersion 2 JSON form.
    ///
    /// Keys are sorted by namespaced ID and legacy flat fields are derived aliases.
    pub fn to_json(&self) -> Result<SerializedMajikContactV2> {
        let meta = clone_contact_metadata(&self.meta)?;
        Ok(SerializedMajikContactV2 {
            schema_version: 2,
            id: self.id.clone(),
            fingerprint: self.fingerprint.clone(),
            keys: self.get_public_keys_base64(),
            meta: Some(meta),
            majikah_registered: self.majikah_registered,
            public_key_base64: self.public_key_base64_or_empty(ContactKeyId::X25519),
            ml_key: self.public_key_base64_or_empty(ContactKeyId::ML_KEM_768),
            ed_public_key_base64: self.public_key_base64_or_empty(ContactKeyId::ED25519),
            ml_dsa_public_key_base64: self.public_key_base64_or_empty(ContactKeyId::ML_DSA_87),
        })
    }

    /// Reconstructs a version-neutral contact from either V1 or V2 JSON data.
    ///
    /// Unversioned V1 records are migrated. Explicit V2 records are validated,
    /// sorted, and checked for alias consistency before the runtime Contact is built.
    /// An unknown explicit schema version is reported directly.
    pub fn from_json(serialized: serde_json::Value) -> Result<Self> {
        const FAIL: &str = "Failed to deserialize MajikContact";
        let has_explicit_version = serialized.get("schemaVersion").is_some();
        let normalized = normalize_serialized_majik_contact(serialized).map_err(|e| {
            if has_explicit_version {
                e
            } else {
                MajikContactError::with_cause(FAIL, e)
            }
        })?;

        let keys = normalized
            .keys
            .into_iter()
            .map(|entry| {
                let public_key = base64_to_bytes(&entry.public_key)
                    .map_err(|e| MajikContactError::with_cause(FAIL, e))?;
                Ok(ContactPublicKeyEntry {
                    id: entry.id,
                    public_key,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Self::new_v2(MajikContactDataV2 {
            id: normalized.id,
            fingerprint: normalized.fingerprint,
            keys,
            meta: normalized.meta,
            majikah_registered: normalized.majikah_registered,
        })
        .map_err(|e| {
            if has_explicit_version {
                e
            } else {
                MajikContactError::with_cause(FAIL, e)
            }
        })
    }

    /// Parses a contact from a bounded JSON byte slice.
    ///
    /// This is the preferred entrypoint for untrusted bytes: it rejects documents
    /// over 8 MiB and duplicate object keys at every depth before building a value.
    pub fn from_json_slice(json: &[u8]) -> Result<Self> {
        if json.len() > SecurityLimits::MAX_CONTACT_JSON_BYTES {
            return Err(MajikContactError::new(format!(
                "Contact JSON document exceeds the {}-byte limit",
                SecurityLimits::MAX_CONTACT_JSON_BYTES
            )));
        }
        let value = strict_json::from_slice(json).map_err(|error| {
            MajikContactError::with_cause(
                format!("Invalid serialized contact JSON: {error}"),
                error,
            )
        })?;
        Self::from_json(value)
    }

    /// Parses a contact from a bounded JSON string using the strict byte parser.
    pub fn from_json_str(json: &str) -> Result<Self> {
        Self::from_json_slice(json.as_bytes())
    }

    /// Reconstructs a contact directly from the legacy V1 struct.
    pub fn from_json_v1(serialized: crate::types::SerializedMajikContact) -> Result<Self> {
        let value = serde_json::to_value(serialized)
            .map_err(|e| MajikContactError::with_cause("Failed to deserialize MajikContact", e))?;
        Self::from_json(value)
    }

    /// Creates a contact from a Majik Message-style identity payload.
    ///
    /// The identity `id` doubles as the fingerprint and the contact is marked as
    /// Majikah-registered; `restricted` maps to `blocked`.
    pub fn from_identity_json(identity: &MajikMessageIdentityJSON) -> Result<Self> {
        const FAIL: &str = "Failed to create MajikContact from MajikMessageIdentityJSON";
        let max_encoded_length = 4 * SecurityLimits::MAX_PUBLIC_KEY_BYTES.div_ceil(3);
        if identity.public_key.is_empty() || identity.public_key.len() > max_encoded_length {
            return Err(MajikContactError::with_cause(
                FAIL,
                MajikContactError::new("Identity X25519 key exceeds the encoded size limit"),
            ));
        }
        let raw = base64_to_bytes(&identity.public_key)
            .map_err(|e| MajikContactError::with_cause(FAIL, e))?;
        if raw.is_empty()
            || raw.len() > SecurityLimits::MAX_PUBLIC_KEY_BYTES
            || array_to_base64(&raw) != identity.public_key
        {
            return Err(MajikContactError::with_cause(
                FAIL,
                MajikContactError::new("Identity X25519 key must be non-empty canonical Base64"),
            ));
        }
        Self::new(MajikContactData {
            id: identity.id.clone(),
            public_key: X25519RawKey { raw },
            fingerprint: identity.id.clone(),
            meta: Some(MajikContactMeta {
                label: Some(identity.label.clone()),
                created_at: Some(identity.timestamp.clone()),
                updated_at: Some(identity.timestamp.clone()),
                blocked: Some(identity.restricted),
                ..Default::default()
            }),
            majikah_registered: Some(true),
            ml_key: identity.ml_key.clone(),
            ed_public_key_base64: None,
            ml_dsa_public_key_base64: None,
        })
        .map_err(|e| MajikContactError::with_cause(FAIL, e))
    }
}
