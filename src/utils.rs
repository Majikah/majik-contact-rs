//! Utilities (port of `utils.ts`).

use base64::{
    alphabet,
    engine::{general_purpose, DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    Engine as _,
};
use time::OffsetDateTime;

use crate::constants::SystemGroupId;
use crate::errors::MajikContactGroupError;
use crate::types::PhotoInput;
use crate::security_limits::SecurityLimits;

/* ---------------------------------
 * Time
 * --------------------------------- */

/// Current time as an ISO 8601 string with millisecond precision and `Z` suffix,
/// identical in shape to JavaScript's `new Date().toISOString()`.
pub(crate) fn now_iso() -> String {
    let t = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

/* ---------------------------------
 * JS-compatible string helpers
 * --------------------------------- */

/// ECMAScript `WhiteSpace` + `LineTerminator` (differs from Rust's `char::is_whitespace`:
/// includes U+FEFF, excludes U+0085).
fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

/// Equivalent of JavaScript's `String.prototype.trim`.
pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_whitespace)
}

/// Equivalent of JavaScript's `String.prototype.length` (UTF-16 code units), so length limits
/// agree with the TypeScript implementation for emoji and other astral characters.
pub(crate) fn js_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/* ---------------------------------
 * Base64 helpers
 * --------------------------------- */

/// Decoder that behaves like `atob`: standard alphabet, optional padding, ignores trailing bits.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// `arrayToBase64` / `arrayBufferToBase64`.
pub(crate) fn array_to_base64(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

/// `base64ToUint8Array` / `base64ToArrayBuffer` (ASCII whitespace is ignored, like `atob`).
pub(crate) fn base64_to_bytes(base64: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let cleaned: String = base64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    LENIENT.decode(cleaned)
}

/// `base64ToUtf8` (lossy, like `TextDecoder`).
#[allow(dead_code)]
pub(crate) fn base64_to_utf8(base64: &str) -> Result<String, base64::DecodeError> {
    Ok(String::from_utf8_lossy(&base64_to_bytes(base64)?).into_owned())
}

/// `utf8ToBase64`.
#[allow(dead_code)]
pub(crate) fn utf8_to_base64(s: &str) -> String {
    array_to_base64(s.as_bytes())
}

/// `concatUint8Arrays` / `concatArrayBuffers`.
#[allow(dead_code)]
pub(crate) fn concat_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    [a, b].concat()
}

/* ---------------------------------
 * Photo normalization
 * --------------------------------- */

const MAX_PHOTO_BASE64_LENGTH: usize =
    4 * SecurityLimits::MAX_GROUP_PHOTO_BYTES.div_ceil(3);

fn group_err(msg: impl Into<String>) -> MajikContactGroupError {
    MajikContactGroupError::new(msg)
}

fn safe_image_mime_type(value: &str) -> Result<&'static str, MajikContactGroupError> {
    match value.to_ascii_lowercase().as_str() {
        "image/jpeg" => Ok("image/jpeg"),
        "image/png" => Ok("image/png"),
        "image/webp" => Ok("image/webp"),
        "image/gif" => Ok("image/gif"),
        "image/avif" => Ok("image/avif"),
        "image/bmp" => Ok("image/bmp"),
        _ => Err(group_err(
            "Photo MIME type must be a supported raster image type",
        )),
    }
}

/// Decodes a bounded Base64 value, accepting URL-safe or unpadded input but
/// returning bytes only when the resulting encoding is canonical.
fn decode_photo_base64(value: &str) -> Result<Vec<u8>, MajikContactGroupError> {
    if value.is_empty()
        || value.len() > MAX_PHOTO_BASE64_LENGTH
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        return Err(group_err(
            "Photo Base64 is malformed or exceeds the photo-size limit",
        ));
    }

    let unpadded = value.trim_end_matches('=');
    let padding_len = value.len() - unpadded.len();
    if padding_len > 2 || unpadded.contains('=') {
        return Err(group_err("Photo Base64 padding is invalid"));
    }

    let normalized = unpadded.replace('-', "+").replace('_', "/");
    let padded = format!(
        "{}{}",
        normalized,
        "=".repeat((4 - normalized.len() % 4) % 4)
    );
    let bytes = general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|error| {
            MajikContactGroupError::with_cause("Photo Base64 is invalid", error)
        })?;

    if bytes.is_empty()
        || bytes.len() > SecurityLimits::MAX_GROUP_PHOTO_BYTES
        || array_to_base64(&bytes) != padded
    {
        return Err(group_err(
            "Photo is empty, non-canonical, or exceeds the photo-size limit",
        ));
    }
    Ok(bytes)
}

/// Validates a serialized raster-image data URL and enforces the 5 MiB byte cap.
/// SVG is deliberately excluded because it is an active document format.
pub(crate) fn validate_photo_data_url(
    data_url: &str,
) -> Result<(), MajikContactGroupError> {
    if data_url.len() > MAX_PHOTO_BASE64_LENGTH + 64 {
        return Err(group_err("Photo data URL is invalid or too large"));
    }
    let rest = data_url
        .strip_prefix("data:")
        .ok_or_else(|| group_err("Invalid photo data URL"))?;
    let (header, payload) = rest
        .split_once(',')
        .ok_or_else(|| group_err("Invalid photo data URL"))?;
    let (mime, encoding) = header
        .split_once(';')
        .ok_or_else(|| group_err("Invalid photo data URL"))?;
    if !encoding.eq_ignore_ascii_case("base64") {
        return Err(group_err("Photo data URL must use Base64 encoding"));
    }
    let mime = safe_image_mime_type(mime)?;
    decode_photo_base64(payload)?;
    // MIME canonicalization is performed by the normalizer; validation only
    // establishes that the source value is an accepted data URL.
    let _ = mime;
    Ok(())
}

fn data_url_from_bytes(
    bytes: &[u8],
    mime: &str,
) -> Result<String, MajikContactGroupError> {
    if bytes.is_empty() || bytes.len() > SecurityLimits::MAX_GROUP_PHOTO_BYTES {
        return Err(group_err("Photo bytes are empty or exceed the 5 MiB size limit"));
    }
    let mime = safe_image_mime_type(mime)?;
    Ok(format!("data:{mime};base64,{}", array_to_base64(bytes)))
}

/// Accepts local photo input formats and returns a bounded raster-image data URL.
///
/// Remote URLs are never fetched by this library. Callers must apply their own
/// network egress policy and provide the downloaded bytes explicitly.
pub async fn normalize_photo_to_base64(
    input: impl Into<PhotoInput>,
) -> Result<String, MajikContactGroupError> {
    match input.into() {
        PhotoInput::Text(value) => {
            if has_http_scheme(&value) {
                return Err(group_err(
                    "Remote photo URLs are not fetched automatically; retrieve the image using an application-controlled network policy and pass its bytes",
                ));
            }
            if let Some(rest) = value.strip_prefix("data:") {
                let (header, payload) = rest
                    .split_once(',')
                    .ok_or_else(|| group_err("Invalid photo data URL"))?;
                let (mime, encoding) = header
                    .split_once(';')
                    .ok_or_else(|| group_err("Invalid photo data URL"))?;
                if !encoding.eq_ignore_ascii_case("base64") {
                    return Err(group_err("Photo data URL must use Base64 encoding"));
                }
                let mime = safe_image_mime_type(mime)?;
                let bytes = decode_photo_base64(payload)?;
                return data_url_from_bytes(&bytes, mime);
            }
            let bytes = decode_photo_base64(&value)?;
            data_url_from_bytes(&bytes, "image/jpeg")
        }
        PhotoInput::Bytes(bytes) => data_url_from_bytes(&bytes, "image/jpeg"),
        PhotoInput::Blob { data, mime_type } => {
            let mime = mime_type
                .as_deref()
                .filter(|value| !value.is_empty())
                .unwrap_or("image/jpeg");
            data_url_from_bytes(&data, mime)
        }
    }
}

fn has_http_scheme(value: &str) -> bool {
    value
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || value
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

/// `isSystemGroupId`.
pub fn is_system_group_id(id: &str) -> bool {
    SystemGroupId::from_id(id).is_some()
}
