//! Customer-uploaded image evidence attachment models and binary validation.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;

/// Maximum accepted image evidence attachment size (5 MiB).
pub const MAX_ATTACHMENT_BYTES: usize = 5 * 1024 * 1024;

/// Metadata record for a customer-uploaded evidence attachment linked to a workflow/case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseAttachment {
    pub id: Uuid,
    pub case_id: Option<Uuid>,
    pub workflow_id: String,
    pub customer_line_id: String,
    pub line_message_id: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_key: String,
    pub created_at: DateTime<Utc>,
}

/// Input parameters for creating a [`CaseAttachment`] metadata record.
#[derive(Debug, Clone)]
pub struct CreateCaseAttachment {
    pub case_id: Option<Uuid>,
    pub workflow_id: String,
    pub customer_line_id: String,
    pub line_message_id: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_key: String,
}

/// Binary content downloaded from the LINE Messaging API content endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedLineContent {
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// Validates image attachment bytes against size limits, magic bytes, and declared MIME type.
///
/// Returns `(canonical_mime_type, file_extension)`.
pub fn validate_image_attachment(
    declared_content_type: &str,
    bytes: &[u8],
) -> Result<(&'static str, &'static str), DomainError> {
    if bytes.is_empty() {
        return Err(DomainError::Validation(
            "image attachment must not be empty".to_owned(),
        ));
    }
    if bytes.len() > MAX_ATTACHMENT_BYTES {
        return Err(DomainError::Validation(format!(
            "image attachment exceeds maximum size of {MAX_ATTACHMENT_BYTES} bytes"
        )));
    }

    let (detected_mime, ext) = detect_image_magic(bytes).ok_or_else(|| {
        DomainError::Validation("unsupported or invalid image binary format".to_owned())
    })?;

    let normalized_declared = declared_content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if !normalized_declared.is_empty() && normalized_declared != "application/octet-stream" {
        let canonical_declared = if normalized_declared == "image/jpg" {
            "image/jpeg"
        } else {
            normalized_declared.as_str()
        };
        if canonical_declared != detected_mime {
            return Err(DomainError::Validation(format!(
                "declared content type '{normalized_declared}' does not match detected '{detected_mime}'"
            )));
        }
    }

    Ok((detected_mime, ext))
}

fn detect_image_magic(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
        return Some(("image/jpeg", "jpg"));
    }
    if bytes.len() >= 8 && &bytes[0..8] == b"\x89PNG\r\n\x1A\n" {
        return Some(("image/png", "png"));
    }
    if bytes.len() >= 6 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        return Some(("image/gif", "gif"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("image/webp", "webp"));
    }
    None
}
