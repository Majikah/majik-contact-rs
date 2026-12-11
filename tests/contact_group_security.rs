//! Adversarial tests for bounded and atomic ContactGroup operations.

mod helpers;

use helpers::block_on;
use majik_contact::*;

fn group(id: &str, name: &str, members: Vec<String>) -> MajikContactGroup {
    MajikContactGroup::create(id, name, None, Some(members)).unwrap()
}

fn ids(prefix: &str, start: usize, count: usize) -> Vec<String> {
    (start..start + count)
        .map(|index| format!("{prefix}-{index}"))
        .collect()
}

#[test]
fn group_and_contact_ids_are_bounded_and_reject_control_characters() {
    assert!(MajikContactGroup::create(
        "g".repeat(SecurityLimits::MAX_GROUP_ID_LENGTH + 1),
        "Group",
        None,
        None
    )
    .is_err());
    assert!(MajikContactGroup::create("bad\nkey", "Group", None, None).is_err());

    let mut g = group("group", "Group", vec![]);
    assert!(g
        .add_member(
            "c".repeat(SecurityLimits::MAX_CONTACT_ID_LENGTH + 1)
                .as_str()
        )
        .is_err());
    assert!(g.add_member("bad\0id").is_err());
}

#[test]
fn initial_and_mutated_memberships_obey_the_ten_thousand_limit() {
    let oversized = ids("member", 0, SecurityLimits::MAX_GROUP_MEMBERS + 1);
    assert!(MajikContactGroup::create("large", "Large", None, Some(oversized)).is_err());

    let mut g = group(
        "near-capacity",
        "Near Capacity",
        ids("member", 0, SecurityLimits::MAX_GROUP_MEMBERS - 1),
    );
    let before = g.list_member_ids();
    assert!(g.add_members(&["overflow"]).is_err());
    assert_eq!(g.list_member_ids(), before);
    assert!(g.add_member("overflow").is_ok());
    assert!(g.add_member("overflow-2").is_err());
}

#[test]
fn strict_and_idempotent_batch_membership_preserve_atomicity() {
    let mut g = group("batch", "Batch", vec!["existing".into()]);
    let before = g.list_member_ids();

    assert!(g.add_members(&["new-1", "existing", "new-2"]).is_err());
    assert_eq!(g.list_member_ids(), before);

    assert!(g.add_members(&["new-1", "new-2"]).is_ok());
    assert_eq!(g.list_member_ids(), ["existing", "new-1", "new-2"]);
    assert!(g.remove_member_if_present("missing").is_ok());
}

#[test]
fn static_set_operations_enforce_fan_in_and_output_bounds() {
    let groups: Vec<_> = (0..=SecurityLimits::MAX_GROUPS_PER_SET_OPERATION)
        .map(|index| group(&format!("g-{index}"), &format!("Group {index}"), vec![]))
        .collect();
    let refs: Vec<_> = groups.iter().collect();
    assert!(MajikContactGroup::merge(&refs, None).is_err());
    assert!(MajikContactGroup::intersect(&refs, None).is_err());

    let left = group("left", "Left", ids("left", 0, 6_000));
    let right = group("right", "Right", ids("right", 0, 6_000));
    assert!(MajikContactGroup::merge(&[&left, &right], None).is_err());
}

#[test]
fn instance_merge_is_bounded_and_does_not_partially_mutate() {
    let mut target = group("target", "Target", ids("target", 0, 6_000));
    let other_a = group("other-a", "Other A", ids("other-a", 0, 2_000));
    let other_b = group("other-b", "Other B", ids("other-b", 0, 2_001));
    let before = target.list_member_ids();

    assert!(target.merge_with(&[&other_a, &other_b]).is_err());
    assert_eq!(target.list_member_ids(), before);

    let many: Vec<_> = (0..=SecurityLimits::MAX_GROUPS_PER_SET_OPERATION)
        .map(|index| group(&format!("g-{index}"), &format!("Group {index}"), vec![]))
        .collect();
    let refs: Vec<_> = many.iter().collect();
    assert!(target.merge_with(&refs).is_err());
    assert_eq!(target.list_member_ids(), before);
}

#[test]
fn instance_intersection_checks_fan_in_before_mutating() {
    let mut target = group("target", "Target", vec!["a".into(), "b".into()]);
    let before = target.list_member_ids();
    let many: Vec<_> = (0..=SecurityLimits::MAX_GROUPS_PER_SET_OPERATION)
        .map(|index| group(&format!("g-{index}"), &format!("Group {index}"), vec![]))
        .collect();
    let refs: Vec<_> = many.iter().collect();

    assert!(target.intersect_with(&refs).is_err());
    assert_eq!(target.list_member_ids(), before);
}

#[test]
fn group_metadata_limits_are_enforced_on_construction_and_mutation() {
    let mut g = group("metadata", "Metadata", vec![]);
    let before = g.meta.clone();
    assert!(g
        .update_description(
            "x".repeat(SecurityLimits::MAX_GROUP_DESCRIPTION_LENGTH + 1)
                .as_str()
        )
        .is_err());
    assert_eq!(g.meta, before);

    assert!(g
        .set_color(Some(
            "x".repeat(SecurityLimits::MAX_GROUP_COLOR_LENGTH + 1)
                .as_str()
        ))
        .is_err());
    assert_eq!(g.meta, before);

    assert!(MajikContactGroup::new(MajikContactGroupData {
        id: "bad-description".into(),
        is_system: Some(false),
        meta: Some(PartialMajikContactGroupMeta {
            name: Some("Group".into()),
            description: Some("x".repeat(SecurityLimits::MAX_GROUP_DESCRIPTION_LENGTH + 1)),
            ..Default::default()
        }),
        ..Default::default()
    })
    .is_err());

    assert!(MajikContactGroup::new(MajikContactGroupData {
        id: "bad-color".into(),
        is_system: Some(false),
        meta: Some(PartialMajikContactGroupMeta {
            name: Some("Group".into()),
            color: Some("x".repeat(SecurityLimits::MAX_GROUP_COLOR_LENGTH + 1)),
            ..Default::default()
        }),
        ..Default::default()
    })
    .is_err());

    assert!(MajikContactGroup::new(MajikContactGroupData {
        id: "bad-timestamp".into(),
        is_system: Some(false),
        meta: Some(PartialMajikContactGroupMeta {
            name: Some("Group".into()),
            created_at: Some("x".repeat(129)),
            ..Default::default()
        }),
        ..Default::default()
    })
    .is_err());
}

#[test]
fn serialization_revalidates_publicly_mutable_group_metadata() {
    let mut g = group("serialized", "Serialized", vec!["member".into()]);
    g.meta.description = "x".repeat(SecurityLimits::MAX_GROUP_DESCRIPTION_LENGTH + 1);
    assert!(g.to_json().is_err());
    assert!(g.to_json_string().is_err());

    g.meta.description = "valid".into();
    g.meta.photo_base64 = Some("data:image/svg+xml;base64,PHN2Zz4=".into());
    assert!(g.to_json().is_err());
}

#[test]
fn photo_handling_rejects_remote_urls_and_unsupported_mime_types() {
    let mut g = group("photo", "Photo", vec![]);
    let before = g.meta.clone();

    for remote in [
        "https://example.invalid/photo.png",
        "HTTP://example.invalid/photo.png",
    ] {
        assert!(block_on(g.set_photo(remote)).is_err());
        assert_eq!(g.meta, before);
    }

    for unsupported in [
        "data:image/svg+xml;base64,PHN2Zz4=",
        "data:text/plain;base64,SGVsbG8=",
        "data:application/octet-stream;base64,AA==",
    ] {
        assert!(block_on(g.set_photo(unsupported)).is_err());
        assert_eq!(g.meta, before);
    }

    assert!(block_on(g.set_photo(PhotoInput::Blob {
        data: vec![1, 2, 3],
        mime_type: Some("image/svg+xml".into()),
    }))
    .is_err());
    assert_eq!(g.meta, before);
}

#[test]
fn photo_handling_enforces_decoded_byte_and_encoded_string_limits() {
    let mut g = group("photo-limit", "Photo Limit", vec![]);
    let oversized = vec![7u8; SecurityLimits::MAX_GROUP_PHOTO_BYTES + 1];
    assert!(block_on(g.set_photo(oversized)).is_err());
    assert!(block_on(
        g.set_photo("A".repeat(4 * SecurityLimits::MAX_GROUP_PHOTO_BYTES.div_ceil(3) + 1))
    )
    .is_err());
    assert!(!g.has_photo());
}

#[test]
fn photo_data_urls_normalize_url_safe_base64_and_mime_case() {
    let normalized = block_on(normalize_photo_to_base64("data:IMAGE/PNG;base64,AA-_")).unwrap();
    assert_eq!(normalized, "data:image/png;base64,AA+/");

    let raw = block_on(normalize_photo_to_base64("ab-_cd==")).unwrap();
    assert_eq!(raw, "data:image/jpeg;base64,ab+/cd==");
}
