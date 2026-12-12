//! Integration test for the same PNG contact-card import path used by the TypeScript client.
//!
//! The TypeScript flow is:
//! 1. MajikBytes.fromPNG(file)
//! 2. Decode the returned raw bytes as the invite string.
//! 3. Base64-decode the invite and gunzip the contact-card JSON.
//! 4. Parse and normalize the contact card.
//!
//! This test performs the MajikBytes PNG envelope validation directly so the
//! Rust test suite can exercise the real checked-in card without depending on
//! a JavaScript runtime or another MajikBytes package.

use std::io::{Cursor, Read};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::read::GzDecoder;
use majik_contact::{normalize_majik_contact_card_slice, SecurityLimits};
use sha3::{Digest, Sha3_512};

const SAMPLE_CONTACT_CARD_PNG: &[u8] = include_bytes!("fixtures/sample-contact-card.png");
const MAJIK_BYTES_STRING_TAG: u8 = 0x00;
const MAJIK_BYTES_PREFIX_VERSION: u8 = 1;
const MAJIK_BYTES_HASH_LENGTH: usize = 64;

/// Decode a PNG into RGBA bytes, matching the pixel layout consumed by MajikBytes.
fn decode_png_rgba(png_bytes: &[u8]) -> (Vec<u8>, usize, usize) {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);

    let mut reader = decoder
        .read_info()
        .expect("sample contact-card PNG header must be readable");
    let output_buffer_size = reader
        .output_buffer_size()
        .expect("PNG output buffer size must be computable");
    let mut decoded = vec![0; output_buffer_size];
    let info = reader
        .next_frame(&mut decoded)
        .expect("sample contact-card PNG pixels must be decodable");

    assert_eq!(
        info.bit_depth,
        png::BitDepth::Eight,
        "MajikBytes pixel data must be normalized to 8-bit channels"
    );

    let width = info.width as usize;
    let height = info.height as usize;
    let pixel_count = width
        .checked_mul(height)
        .expect("PNG dimensions must not overflow");
    let source = &decoded[..info.buffer_size()];

    let rgba = match info.color_type {
        png::ColorType::Rgba => source.to_vec(),
        png::ColorType::Rgb => {
            assert_eq!(
                source.len(),
                pixel_count * 3,
                "RGB PNG buffer must contain three channels per pixel"
            );
            source
                .chunks(3)
                .flat_map(|pixel| [pixel[0], pixel[1], pixel[2], 255])
                .collect()
        },
        png::ColorType::Grayscale => source
            .iter()
            .flat_map(|value| [*value, *value, *value, 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => {
            assert_eq!(
                source.len(),
                pixel_count * 2,
                "grayscale-alpha PNG buffer must contain two channels per pixel"
            );
            source
                .chunks(2)
                .flat_map(|pixel| [pixel[0], pixel[0], pixel[0], pixel[1]])
                .collect()
        },
        png::ColorType::Indexed => {
            panic!("PNG palette should be expanded before RGBA conversion")
        }
    };

    assert_eq!(
        rgba.len(),
        pixel_count * 4,
        "decoded PNG must contain exactly four channels per pixel"
    );

    (rgba, width, height)
}

/// Read RGB-channel bytes starting at a pixel offset (alpha is deliberately skipped).
fn read_rgb_bytes(rgba: &[u8], pixel_offset: usize, byte_count: usize) -> Vec<u8> {
    assert_eq!(rgba.len() % 4, 0, "RGBA input must be pixel-aligned");
    let pixel_count = rgba.len() / 4;
    let required_pixels = byte_count.div_ceil(3);
    let end_pixel = pixel_offset
        .checked_add(required_pixels)
        .expect("MajikBytes pixel range must not overflow");
    assert!(
        end_pixel <= pixel_count,
        "MajikBytes payload must fit within the decoded PNG"
    );

    (0..byte_count)
        .map(|index| {
            let pixel = pixel_offset + index / 3;
            let channel = index % 3;
            rgba[pixel * 4 + channel]
        })
        .collect()
}

/// Restore the original MajikBytes payload and verify its sentinel and SHA3-512 row.
fn decode_majikbytes_png(png_bytes: &[u8]) -> Vec<u8> {
    let (rgba, width, height) = decode_png_rgba(png_bytes);
    assert!(width > 0, "MajikBytes PNG width must be non-zero");
    assert!(
        height >= 3,
        "MajikBytes PNG must include data, sentinel, and hash rows"
    );

    let row_bytes = width * 4;
    let mut sentinel = None;

    // Match MajikBytes.fromPNG: scan from the last possible data row upward.
    for y in (0..height - 1).rev() {
        let row_start = y * row_bytes;
        let original_length = ((rgba[row_start] as usize) << 16)
            | ((rgba[row_start + 1] as usize) << 8)
            | rgba[row_start + 2] as usize;

        if original_length == 0 {
            continue;
        }

        let is_sentinel = (1..width).all(|pixel| {
            let pixel_start = row_start + pixel * 4;
            rgba[pixel_start] == 0 && rgba[pixel_start + 1] == 0 && rgba[pixel_start + 2] == 0
        });

        if is_sentinel {
            sentinel = Some((y, original_length));
            break;
        }
    }

    let (sentinel_row, original_length) =
        sentinel.expect("MajikBytes sentinel row must be present");
    let hash_row = sentinel_row + 1;
    assert!(
        hash_row < height,
        "MajikBytes hash row must follow its sentinel"
    );

    let data_capacity = sentinel_row
        .checked_mul(width)
        .and_then(|pixels| pixels.checked_mul(3))
        .expect("MajikBytes data capacity must not overflow");
    assert!(
        original_length <= data_capacity,
        "MajikBytes payload length must end before the sentinel row"
    );

    let stored_hash = read_rgb_bytes(&rgba, hash_row * width, MAJIK_BYTES_HASH_LENGTH);
    let prefixed_payload = read_rgb_bytes(&rgba, 0, original_length);
    let computed_hash = Sha3_512::digest(&prefixed_payload);

    assert_eq!(
        stored_hash.as_slice(),
        &computed_hash[..],
        "MajikBytes SHA3-512 integrity check must pass"
    );

    assert!(
        prefixed_payload.len() >= 2,
        "MajikBytes prefix must contain a type tag and version"
    );
    assert_eq!(
        prefixed_payload[0], MAJIK_BYTES_STRING_TAG,
        "contact card invite must be stored as a MajikBytes string"
    );
    assert_eq!(
        prefixed_payload[1], MAJIK_BYTES_PREFIX_VERSION,
        "contact card fixture must use the supported MajikBytes prefix version"
    );

    prefixed_payload[2..].to_vec()
}

#[test]
fn sample_contact_card_png_follows_the_typescript_import_pipeline() {
    assert!(
        SAMPLE_CONTACT_CARD_PNG.len() <= SecurityLimits::MAX_CONTACT_CARD_JSON_BYTES,
        "the checked-in PNG fixture must remain bounded"
    );

    // Equivalent to MajikBytes.fromPNG(file).bytes followed by TextDecoder().
    let invite_bytes = decode_majikbytes_png(SAMPLE_CONTACT_CARD_PNG);
    let invite = std::str::from_utf8(&invite_bytes)
        .expect("MajikBytes contact invite must be valid UTF-8")
        .trim();
    assert!(
        !invite.is_empty(),
        "contact invite string must not be empty"
    );

    // The TypeScript contact manager stores a gzip-compressed JSON card as Base64.
    let compressed = STANDARD
        .decode(invite)
        .expect("contact invite must be valid standard Base64");
    assert!(
        compressed.starts_with(&[0x1f, 0x8b]),
        "decoded invite must contain a gzip stream"
    );

    // Bound decompression before passing the JSON to the strict Rust parser.
    let decompressed_limit = (SecurityLimits::MAX_CONTACT_CARD_JSON_BYTES + 1) as u64;
    let mut card_json = Vec::new();
    GzDecoder::new(compressed.as_slice())
        .take(decompressed_limit)
        .read_to_end(&mut card_json)
        .expect("contact invite gzip stream must decompress");
    assert!(
        !card_json.is_empty(),
        "decompressed card JSON must not be empty"
    );
    assert!(
        card_json.len() <= SecurityLimits::MAX_CONTACT_CARD_JSON_BYTES,
        "decompressed contact card must stay within the strict parser limit"
    );

    let card = normalize_majik_contact_card_slice(&card_json)
        .expect("decompressed contact card must normalize as a valid V1 or V2 card");
    assert_eq!(card.schema_version, 2);
    assert!(!card.id.is_empty());
    assert!(!card.fingerprint.is_empty());
    assert!(
        card.keys.iter().any(|entry| entry.id == "classic:x25519"),
        "exported contact card must contain its X25519 public key"
    );
    assert!(
        card.keys.iter().any(|entry| entry.id == "pq:ml-kem-768"),
        "exported contact card must contain its ML-KEM-768 public key"
    );

    // Canonical V2 output should remain stable after a strict JSON round-trip.
    let canonical_json = serde_json::to_vec(&card).expect("normalized card must serialize");
    let restored = normalize_majik_contact_card_slice(&canonical_json)
        .expect("canonical V2 card must parse through the strict entrypoint");
    assert_eq!(restored, card);
}
