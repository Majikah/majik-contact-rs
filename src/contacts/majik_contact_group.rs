//! `MajikContactGroup`: a named collection of contact IDs
//! (port of `contacts/majik-contact-group.ts`).

use indexmap::IndexSet;

use crate::constants::SystemGroupId;
use crate::errors::MajikContactGroupError;
use crate::security_limits::SecurityLimits;
use crate::strict_json;
use crate::types::{
    MajikContactGroupData, MajikContactGroupMeta, MajikContactGroupSetOptions,
    PartialMajikContactGroupMeta, PhotoInput, SerializedMajikContactGroup,
};
use crate::utils::{js_len, js_trim, normalize_photo_to_base64, now_iso, validate_photo_data_url};

type Result<T> = std::result::Result<T, MajikContactGroupError>;

fn err(msg: impl Into<String>) -> MajikContactGroupError {
    MajikContactGroupError::new(msg)
}

/// Represents a collection of contact identities.
///
/// Groups are either **custom** (editable name/metadata) or **system** groups (Favorites,
/// Blocked) whose names are locked. Membership is an insertion-ordered set, so each contact ID
/// occurs at most once and [`list_member_ids`](Self::list_member_ids) is stable.
///
/// Mutators return `&mut Self` or `Result<&mut Self>` when validating input. Static
/// [`merge`](Self::merge) /
/// [`intersect`](Self::intersect) create a **new** group; [`merge_with`](Self::merge_with) /
/// [`intersect_with`](Self::intersect_with) mutate the current one.
///
/// ```
/// use majik_contact::MajikContactGroup;
///
/// let mut team = MajikContactGroup::create("engineering", "Engineering", None, None)?;
/// team.update_description("Engineering contacts")?
///     .add_member("alice")?
///     .set_color(Some("#002968"))?;
/// assert_eq!(team.member_count(), 1);
/// # Ok::<(), majik_contact::MajikContactGroupError>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct MajikContactGroup {
    id: String,
    is_system: bool,
    /// Mutable group metadata (name, description, photo, timestamps, color).
    pub meta: MajikContactGroupMeta,
    member_ids: IndexSet<String>,
}

impl MajikContactGroup {
    /// Creates a group from its data structure. Defaults are applied for omitted fields and
    /// recognised system groups always receive their reserved name.
    ///
    /// # Errors
    /// [`MajikContactGroupError`] for an invalid ID, name (custom groups only) or member IDs.
    pub fn new(data: MajikContactGroupData) -> Result<Self> {
        Self::assert_id(&data.id)?;

        let is_system = data.is_system.unwrap_or(false);
        let m = data.meta.unwrap_or_default();
        let mut meta = MajikContactGroupMeta {
            name: m.name.unwrap_or_default(),
            description: m.description.unwrap_or_default(),
            photo_base64: m.photo_base64,
            created_at: m.created_at.unwrap_or_else(now_iso),
            updated_at: m.updated_at.unwrap_or_else(now_iso),
            color: m.color,
        };

        // System groups always get their locked names; user-supplied names are ignored.
        if is_system {
            if let Some(sys) = SystemGroupId::from_id(&data.id) {
                meta.name = sys.name().to_owned();
            }
        } else {
            Self::assert_name(&meta.name)?;
        }

        let raw_ids = data.member_ids.unwrap_or_default();
        Self::assert_member_ids(&raw_ids)?;

        let group = Self {
            id: data.id,
            is_system,
            meta,
            member_ids: raw_ids.into_iter().collect(),
        };
        group.validate_meta()?;
        Ok(group)
    }

    /* ================================
     * Static Factories
     * ================================ */

    /// Creates a new custom (non-system) group. `meta.name`, if set, is overridden by `name`.
    pub fn create(
        id: impl Into<String>,
        name: impl Into<String>,
        meta: Option<PartialMajikContactGroupMeta>,
        member_ids: Option<Vec<String>>,
    ) -> Result<Self> {
        let mut meta = meta.unwrap_or_default();
        meta.name = Some(name.into());
        Self::new(MajikContactGroupData {
            id: id.into(),
            meta: Some(meta),
            member_ids,
            is_system: Some(false),
        })
    }

    /// Creates the system **Favorites** group.
    pub fn create_favorites() -> Self {
        Self::create_system(SystemGroupId::Favorites)
    }

    /// Creates the system **Blocked** group.
    pub fn create_blocked() -> Self {
        Self::create_system(SystemGroupId::Blocked)
    }

    fn create_system(id: SystemGroupId) -> Self {
        Self {
            id: id.as_str().to_owned(),
            is_system: true,
            meta: MajikContactGroupMeta {
                name: id.name().to_owned(),
                description: String::new(),
                photo_base64: None,
                created_at: now_iso(),
                updated_at: now_iso(),
                color: None,
            },
            member_ids: IndexSet::new(),
        }
    }

    /* ---------------- Accessors ---------------- */

    /// Application-level group identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether this is a system-managed group.
    pub fn is_system(&self) -> bool {
        self.is_system
    }

    /* ================================
     * Metadata Mutation
     * ================================ */

    /// Renames the group (trimmed). System groups cannot be renamed.
    ///
    /// # Errors
    /// System group, empty name, name over 64 characters, or a reserved system-group name.
    pub fn update_name(&mut self, name: &str) -> Result<&mut Self> {
        if self.is_system {
            return Err(err(format!(
                "System group \"{}\" cannot be renamed",
                self.meta.name
            )));
        }
        Self::assert_name(name)?;
        self.meta.name = js_trim(name).to_owned();
        self.update_timestamp();
        Ok(self)
    }

    /// Updates the description (trimmed).
    pub fn update_description(&mut self, description: &str) -> Result<&mut Self> {
        if js_len(description) > SecurityLimits::MAX_GROUP_DESCRIPTION_LENGTH {
            return Err(err(format!(
                "Description must not exceed {} characters",
                SecurityLimits::MAX_GROUP_DESCRIPTION_LENGTH
            )));
        }
        self.meta.description = js_trim(description).to_owned();
        self.update_timestamp();
        Ok(self)
    }

    /// Sets the color (trimmed); `None` clears it.
    pub fn set_color(&mut self, color: Option<&str>) -> Result<&mut Self> {
        if color.is_some_and(|value| js_len(value) > SecurityLimits::MAX_GROUP_COLOR_LENGTH) {
            return Err(err(format!(
                "Color must not exceed {} characters",
                SecurityLimits::MAX_GROUP_COLOR_LENGTH
            )));
        }
        self.meta.color = color.map(|value| js_trim(value).to_owned());
        self.update_timestamp();
        Ok(self)
    }

    /// Clears the color.
    pub fn clear_color(&mut self) -> Result<&mut Self> {
        self.set_color(None)
    }

    /// Normalizes `input` into a base64 data URL and stores it as the group photo.
    ///
    /// Async for API compatibility; remote URLs are rejected and never fetched automatically.
    pub async fn set_photo(&mut self, input: impl Into<PhotoInput>) -> Result<&mut Self> {
        self.meta.photo_base64 = Some(normalize_photo_to_base64(input).await?);
        self.update_timestamp();
        Ok(self)
    }

    /// Removes the group photo.
    pub fn clear_photo(&mut self) -> &mut Self {
        self.meta.photo_base64 = None;
        self.update_timestamp();
        self
    }

    /// Whether a non-empty photo is stored.
    pub fn has_photo(&self) -> bool {
        self.meta
            .photo_base64
            .as_deref()
            .is_some_and(|p| !p.is_empty())
    }

    /* ================================
     * Membership Management
     * ================================ */

    /// Adds a contact. Strict: errors when the contact is already a member.
    pub fn add_member(&mut self, contact_id: &str) -> Result<&mut Self> {
        Self::assert_contact_id(contact_id)?;
        if self.member_ids.contains(contact_id) {
            return Err(err(format!(
                "Contact \"{contact_id}\" is already a member of group \"{}\"",
                self.meta.name
            )));
        }
        if self.member_ids.len() >= SecurityLimits::MAX_GROUP_MEMBERS {
            return Err(err(format!(
                "Group cannot contain more than {} members",
                SecurityLimits::MAX_GROUP_MEMBERS
            )));
        }
        self.member_ids.insert(contact_id.to_owned());
        self.update_timestamp();
        Ok(self)
    }

    /// Adds a contact only when absent (idempotent; timestamp unchanged when already present).
    pub fn add_member_if_absent(&mut self, contact_id: &str) -> Result<&mut Self> {
        Self::assert_contact_id(contact_id)?;
        if !self.member_ids.contains(contact_id)
            && self.member_ids.len() >= SecurityLimits::MAX_GROUP_MEMBERS
        {
            return Err(err(format!(
                "Group cannot contain more than {} members",
                SecurityLimits::MAX_GROUP_MEMBERS
            )));
        }
        if self.member_ids.insert(contact_id.to_owned()) {
            self.update_timestamp();
        }
        Ok(self)
    }

    /// Adds several contacts. Strict batch: errors, adding nothing, if any is already a member.
    pub fn add_members<S: AsRef<str>>(&mut self, contact_ids: &[S]) -> Result<&mut Self> {
        let ids: Vec<String> = contact_ids.iter().map(|s| s.as_ref().to_owned()).collect();
        Self::assert_member_ids(&ids)?;
        if self.member_ids.len().saturating_add(ids.len()) > SecurityLimits::MAX_GROUP_MEMBERS {
            return Err(err(format!(
                "Group cannot contain more than {} members",
                SecurityLimits::MAX_GROUP_MEMBERS
            )));
        }
        let duplicates: Vec<&str> = ids
            .iter()
            .filter(|id| self.member_ids.contains(*id))
            .map(String::as_str)
            .collect();
        if !duplicates.is_empty() {
            return Err(err(format!(
                "The following contacts are already members: {}",
                duplicates.join(", ")
            )));
        }
        self.member_ids.extend(ids);
        self.update_timestamp();
        Ok(self)
    }

    /// Removes a contact. Strict: errors when the contact is not a member.
    pub fn remove_member(&mut self, contact_id: &str) -> Result<&mut Self> {
        Self::assert_contact_id(contact_id)?;
        if !self.member_ids.shift_remove(contact_id) {
            return Err(err(format!(
                "Contact \"{contact_id}\" is not a member of group \"{}\"",
                self.meta.name
            )));
        }
        self.update_timestamp();
        Ok(self)
    }

    /// Removes a contact when present (idempotent).
    pub fn remove_member_if_present(&mut self, contact_id: &str) -> Result<&mut Self> {
        Self::assert_contact_id(contact_id)?;
        if self.member_ids.shift_remove(contact_id) {
            self.update_timestamp();
        }
        Ok(self)
    }

    /// Whether a contact belongs to the group.
    pub fn has_member(&self, contact_id: &str) -> Result<bool> {
        Self::assert_contact_id(contact_id)?;
        Ok(self.member_ids.contains(contact_id))
    }

    /// Member IDs in insertion order (a copy).
    pub fn list_member_ids(&self) -> Vec<String> {
        self.member_ids.iter().cloned().collect()
    }

    /// Number of members.
    pub fn member_count(&self) -> usize {
        self.member_ids.len()
    }

    /// Whether the group has no members.
    pub fn is_empty(&self) -> bool {
        self.member_ids.is_empty()
    }

    /// Removes all members.
    pub fn clear_members(&mut self) -> &mut Self {
        self.member_ids.clear();
        self.update_timestamp();
        self
    }

    /* ================================
     * System Group Helpers
     * ================================ */

    /// Whether this is the system Favorites group.
    pub fn is_favorites(&self) -> bool {
        self.id == SystemGroupId::Favorites.as_str()
    }

    /// Whether this is the system Blocked group.
    pub fn is_blocked(&self) -> bool {
        self.id == SystemGroupId::Blocked.as_str()
    }

    /* ================================
     * Set Operations: Static
     * ================================ */

    /// New non-system group holding the union of all groups' members.
    ///
    /// ID, name, description and photo come from the first group unless overridden through
    /// `options`.
    ///
    /// # Errors
    /// Fewer than two groups, an invalid override, or an invalid resulting group
    /// (e.g. the first group is a system group and no name override is given).
    pub fn merge(
        groups: &[&MajikContactGroup],
        options: Option<&MajikContactGroupSetOptions>,
    ) -> Result<Self> {
        Self::assert_group_slice(groups, "merge")?;
        let mut union = IndexSet::new();
        for group in groups {
            for id in &group.member_ids {
                union.insert(id.clone());
                if union.len() > SecurityLimits::MAX_GROUP_MEMBERS {
                    return Err(err(format!(
                        "Merged group cannot contain more than {} members",
                        SecurityLimits::MAX_GROUP_MEMBERS
                    )));
                }
            }
        }
        Self::build_set_result(groups[0], options, union)
    }

    /// New non-system group holding only members shared by every group.
    ///
    /// Same ID/name/description/photo rules as [`merge`](Self::merge).
    pub fn intersect(
        groups: &[&MajikContactGroup],
        options: Option<&MajikContactGroupSetOptions>,
    ) -> Result<Self> {
        Self::assert_group_slice(groups, "intersect")?;
        let mut shared = groups[0].member_ids.clone();
        for g in &groups[1..] {
            shared.retain(|id| g.member_ids.contains(id));
        }
        Self::build_set_result(groups[0], options, shared)
    }

    fn build_set_result(
        source: &MajikContactGroup,
        options: Option<&MajikContactGroupSetOptions>,
        member_ids: IndexSet<String>,
    ) -> Result<Self> {
        let opt_id = options.and_then(|o| o.id.as_deref());
        let opt_name = options.and_then(|o| o.name.as_deref());
        if let Some(id) = opt_id {
            Self::assert_static_id(id, "overrideId")?;
        }
        if let Some(name) = opt_name {
            Self::assert_static_name(name, "overrideName")?;
        }
        let id = opt_id.map_or_else(|| source.id.clone(), |i| js_trim(i).to_owned());
        let name = opt_name.map_or_else(|| source.meta.name.clone(), |n| js_trim(n).to_owned());

        Self::new(MajikContactGroupData {
            id,
            is_system: Some(false),
            meta: Some(PartialMajikContactGroupMeta {
                name: Some(name),
                description: Some(source.meta.description.clone()),
                photo_base64: source.meta.photo_base64.clone(),
                ..Default::default()
            }),
            member_ids: Some(member_ids.into_iter().collect()),
        })
    }

    /* ================================
     * Set Operations: Instance
     * ================================ */

    /// In-place union: adds every member of `others` to this group.
    pub fn merge_with(&mut self, others: &[&MajikContactGroup]) -> Result<&mut Self> {
        Self::assert_set_operation_others(others, "mergeWith")?;
        let mut merged = self.member_ids.clone();
        for other in others {
            for id in &other.member_ids {
                merged.insert(id.clone());
                if merged.len() > SecurityLimits::MAX_GROUP_MEMBERS {
                    return Err(err(format!(
                        "Group cannot contain more than {} members",
                        SecurityLimits::MAX_GROUP_MEMBERS
                    )));
                }
            }
        }
        self.member_ids = merged;
        self.update_timestamp();
        Ok(self)
    }

    /// In-place intersection: keeps only members present in every group of `others`.
    pub fn intersect_with(&mut self, others: &[&MajikContactGroup]) -> Result<&mut Self> {
        Self::assert_set_operation_others(others, "intersectWith")?;
        let mut intersection = self.member_ids.clone();
        for other in others {
            intersection.retain(|id| other.member_ids.contains(id));
        }
        self.member_ids = intersection;
        self.update_timestamp();
        Ok(self)
    }

    /* ================================
     * Serialization
     * ================================ */

    /// Serializes the group (membership as an ordered array).
    pub fn to_json(&self) -> Result<SerializedMajikContactGroup> {
        self.validate_meta()?;
        Ok(SerializedMajikContactGroup {
            id: self.id.clone(),
            meta: self.meta.clone(),
            member_ids: self.list_member_ids(),
            is_system: self.is_system,
        })
    }

    /// Reconstructs a group through the normal constructor, so deserialized groups obey the
    /// same rules as new ones.
    pub fn from_json(serialized: SerializedMajikContactGroup) -> Result<Self> {
        Self::new(MajikContactGroupData {
            id: serialized.id,
            meta: Some(PartialMajikContactGroupMeta {
                name: Some(serialized.meta.name),
                description: Some(serialized.meta.description),
                photo_base64: serialized.meta.photo_base64,
                created_at: Some(serialized.meta.created_at),
                updated_at: Some(serialized.meta.updated_at),
                color: serialized.meta.color,
            }),
            member_ids: Some(serialized.member_ids),
            is_system: Some(serialized.is_system),
        })
    }

    /// Parses an untrusted JSON string through the bounded strict parser.
    ///
    /// Documents over 16 MiB and duplicate object keys at any depth are rejected
    /// before the group value is constructed.
    pub fn from_json_str(json: &str) -> Result<Self> {
        Self::from_json_slice(json.as_bytes())
    }

    /// Parses a group from a bounded JSON byte slice.
    pub fn from_json_slice(json: &[u8]) -> Result<Self> {
        if json.len() > SecurityLimits::MAX_GROUP_JSON_BYTES {
            return Err(err(format!(
                "Contact-group JSON document exceeds the {}-byte limit",
                SecurityLimits::MAX_GROUP_JSON_BYTES
            )));
        }
        let value = strict_json::from_slice(json).map_err(|error| {
            let message = if error.to_string().contains("duplicate JSON object key") {
                format!("Invalid serialized group JSON: {error}")
            } else {
                "Invalid serialized group data".to_owned()
            };
            MajikContactGroupError::with_cause(message, error)
        })?;
        let serialized: SerializedMajikContactGroup =
            serde_json::from_value(value).map_err(|error| {
                MajikContactGroupError::with_cause("Invalid serialized group data", error)
            })?;
        Self::from_json(serialized)
    }

    /// Serializes the group to a JSON string.
    pub fn to_json_string(&self) -> Result<String> {
        let serialized = self.to_json()?;
        serde_json::to_string(&serialized)
            .map_err(|error| MajikContactGroupError::with_cause("Failed to serialize group", error))
    }

    /* ================================
     * Assertions / Validation
     * ================================ */

    fn update_timestamp(&mut self) {
        self.meta.updated_at = now_iso();
    }

    fn assert_id(id: &str) -> Result<()> {
        if js_trim(id).is_empty() {
            return Err(err("Group ID must be a non-empty string"));
        }
        if js_len(id) > SecurityLimits::MAX_GROUP_ID_LENGTH {
            return Err(err(format!(
                "Group ID must not exceed {} characters",
                SecurityLimits::MAX_GROUP_ID_LENGTH
            )));
        }
        if id.chars().any(char::is_control) {
            return Err(err("Group ID must not contain control characters"));
        }
        Ok(())
    }

    fn is_reserved_name(name: &str) -> bool {
        let lowered = js_trim(name).to_lowercase();
        SystemGroupId::ALL
            .iter()
            .any(|g| g.name().to_lowercase() == lowered)
    }

    fn assert_name(name: &str) -> Result<()> {
        if js_trim(name).is_empty() {
            return Err(err("Group name must be a non-empty string"));
        }
        if js_len(name) > 1_024 {
            return Err(err("Group name input is too large"));
        }
        if js_len(js_trim(name)) > 64 {
            return Err(err("Group name must not exceed 64 characters"));
        }
        if Self::is_reserved_name(name) {
            return Err(err(format!(
                "\"{}\" is a reserved system group name and cannot be used",
                js_trim(name)
            )));
        }
        Ok(())
    }

    fn assert_contact_id(id: &str) -> Result<()> {
        if js_trim(id).is_empty() {
            return Err(err("Contact ID must be a non-empty string"));
        }
        if js_len(id) > SecurityLimits::MAX_CONTACT_ID_LENGTH {
            return Err(err(format!(
                "Contact ID must not exceed {} characters",
                SecurityLimits::MAX_CONTACT_ID_LENGTH
            )));
        }
        if id.chars().any(char::is_control) {
            return Err(err("Contact ID must not contain control characters"));
        }
        Ok(())
    }

    fn assert_member_ids(ids: &[String]) -> Result<()> {
        if ids.len() > SecurityLimits::MAX_GROUP_MEMBERS {
            return Err(err(format!(
                "A group cannot contain more than {} members",
                SecurityLimits::MAX_GROUP_MEMBERS
            )));
        }
        for (index, id) in ids.iter().enumerate() {
            if let Err(error) = Self::assert_contact_id(id) {
                return Err(err(format!("Invalid member ID at index {index}: {error}")));
            }
        }
        let unique: std::collections::HashSet<&String> = ids.iter().collect();
        if unique.len() != ids.len() {
            return Err(err("Member IDs must not contain duplicates"));
        }
        Ok(())
    }

    fn assert_group_slice(groups: &[&MajikContactGroup], op: &str) -> Result<()> {
        if groups.len() > SecurityLimits::MAX_GROUPS_PER_SET_OPERATION {
            return Err(err(format!(
                "{op}: accepts at most {} groups",
                SecurityLimits::MAX_GROUPS_PER_SET_OPERATION
            )));
        }
        if groups.len() < 2 {
            return Err(err(format!(
                "{op}: requires at least two groups, but received {}",
                groups.len()
            )));
        }
        Ok(())
    }

    fn assert_static_id(id: &str, field: &str) -> Result<()> {
        if js_trim(id).is_empty() {
            return Err(err(format!("{field} must be a non-empty string")));
        }
        if js_len(id) > SecurityLimits::MAX_GROUP_ID_LENGTH {
            return Err(err(format!(
                "{field} must not exceed {} characters",
                SecurityLimits::MAX_GROUP_ID_LENGTH
            )));
        }
        if id.chars().any(char::is_control) {
            return Err(err(format!("{field} must not contain control characters")));
        }
        Ok(())
    }

    fn assert_set_operation_others(others: &[&MajikContactGroup], operation: &str) -> Result<()> {
        if others.is_empty() {
            return Err(err(format!(
                "{operation} requires at least one other group"
            )));
        }
        if others.len() > SecurityLimits::MAX_GROUPS_PER_SET_OPERATION {
            return Err(err(format!(
                "{operation} accepts at most {} groups",
                SecurityLimits::MAX_GROUPS_PER_SET_OPERATION
            )));
        }
        Ok(())
    }

    fn validate_meta(&self) -> Result<()> {
        if self.is_system {
            if let Some(system_id) = SystemGroupId::from_id(&self.id) {
                if self.meta.name != system_id.name() {
                    return Err(err("System group name integrity check failed"));
                }
            } else if js_len(&self.meta.name) > 64 {
                return Err(err("System group name must be a bounded string"));
            }
        } else {
            Self::assert_name(&self.meta.name)?;
        }

        if js_len(&self.meta.description) > SecurityLimits::MAX_GROUP_DESCRIPTION_LENGTH {
            return Err(err("Group description exceeds the permitted length"));
        }
        if js_len(&self.meta.created_at) > 128 || js_len(&self.meta.updated_at) > 128 {
            return Err(err("Group timestamps must be bounded strings"));
        }
        if self
            .meta
            .color
            .as_deref()
            .is_some_and(|value| js_len(value) > SecurityLimits::MAX_GROUP_COLOR_LENGTH)
        {
            return Err(err("Group color exceeds the permitted length"));
        }
        if let Some(photo) = self.meta.photo_base64.as_deref() {
            validate_photo_data_url(photo)?;
        }
        Self::assert_member_ids(&self.list_member_ids())?;
        Ok(())
    }

    fn assert_static_name(name: &str, field: &str) -> Result<()> {
        if js_trim(name).is_empty() {
            return Err(err(format!("{field} must be a non-empty string")));
        }
        if js_len(name) > 1_024 {
            return Err(err(format!("{field} input is too large")));
        }
        if js_len(js_trim(name)) > 64 {
            return Err(err(format!("{field} must not exceed 64 characters")));
        }
        if Self::is_reserved_name(name) {
            return Err(err(format!(
                "{field}: \"{}\" is a reserved system group name and cannot be used",
                js_trim(name)
            )));
        }
        Ok(())
    }
}
