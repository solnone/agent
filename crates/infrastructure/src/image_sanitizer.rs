//! Pure-Rust lossless metadata sanitizer stripping PII-bearing EXIF/GPS, XMP, IPTC,
//! comment, and text/time chunks from validated JPEG, PNG, and WebP images.

use domain::DomainError;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1A\n";
const SAFE_PNG_ANCILLARY: [[u8; 4]; 11] = [
    *b"tRNS", *b"gAMA", *b"cHRM", *b"sRGB", *b"iCCP", *b"pHYs", *b"bKGD", *b"sBIT", *b"acTL",
    *b"fcTL", *b"fdAT",
];
const ICC_PROFILE_PREFIX: &[u8] = b"ICC_PROFILE\0";
const WEBP_VP8X_METADATA_FLAGS: u8 = 0x0C; // bit 3 = EXIF (0x08), bit 2 = XMP (0x04)

/// Result of lossless image metadata sanitization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedImage {
    pub bytes: Vec<u8>,
    pub metadata_stripped: bool,
}

/// Losslessly strips PII-bearing metadata (EXIF/GPS, XMP, IPTC, comments, text/time chunks)
/// from validated JPEG, PNG, and WebP containers; passes validated GIFs through intact.
pub fn sanitize_image_metadata(
    canonical_mime: &str,
    bytes: Vec<u8>,
) -> Result<SanitizedImage, DomainError> {
    match canonical_mime {
        "image/jpeg" => sanitize_jpeg(&bytes),
        "image/png" => sanitize_png(&bytes),
        "image/webp" => sanitize_webp(&bytes),
        "image/gif" => Ok(SanitizedImage {
            bytes,
            metadata_stripped: false,
        }),
        other => Err(DomainError::Validation(format!(
            "unsupported image MIME type for metadata sanitization: '{other}'"
        ))),
    }
}

fn should_strip_jpeg_marker(marker: u8, payload: &[u8]) -> bool {
    match marker {
        0xE1 | 0xE3..=0xED | 0xEF | 0xFE => true,
        0xE2 => !payload.starts_with(ICC_PROFILE_PREFIX),
        _ => false,
    }
}

fn is_standalone_jpeg_marker(marker: u8) -> bool {
    marker == 0x01 || (0xD0..=0xD9).contains(&marker)
}

fn sanitize_jpeg(bytes: &[u8]) -> Result<SanitizedImage, DomainError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(DomainError::Validation("malformed JPEG header".to_owned()));
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..2]);
    let mut pos = 2usize;
    let mut metadata_stripped = false;

    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            return Err(DomainError::Validation(
                "malformed JPEG marker alignment".to_owned(),
            ));
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(DomainError::Validation("truncated JPEG marker".to_owned()));
        }
        let marker = bytes[pos];
        pos += 1;

        if is_standalone_jpeg_marker(marker) {
            out.push(0xFF);
            out.push(marker);
            if marker == 0xD9 {
                return Ok(SanitizedImage {
                    bytes: out,
                    metadata_stripped,
                });
            }
            continue;
        }

        if pos + 2 > bytes.len() {
            return Err(DomainError::Validation(
                "truncated JPEG segment length".to_owned(),
            ));
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        if seg_len < 2 {
            return Err(DomainError::Validation(
                "malformed JPEG segment length".to_owned(),
            ));
        }
        let seg_end = pos
            .checked_add(seg_len)
            .ok_or_else(|| DomainError::Validation("JPEG segment length overflow".to_owned()))?;
        if seg_end > bytes.len() {
            return Err(DomainError::Validation("malformed JPEG segment".to_owned()));
        }

        if marker == 0xDA {
            // Start of Scan: copy SOS header and compressed scan data verbatim through end.
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&bytes[pos..]);
            return Ok(SanitizedImage {
                bytes: out,
                metadata_stripped,
            });
        }

        let payload = &bytes[pos + 2..seg_end];
        if should_strip_jpeg_marker(marker, payload) {
            metadata_stripped = true;
        } else {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&bytes[pos..seg_end]);
        }
        pos = seg_end;
    }

    Ok(SanitizedImage {
        bytes: out,
        metadata_stripped,
    })
}

fn is_kept_png_chunk(chunk_type: [u8; 4]) -> bool {
    // Critical chunks always start with an uppercase ASCII letter (IHDR, PLTE, IDAT, IEND).
    chunk_type[0].is_ascii_uppercase() || SAFE_PNG_ANCILLARY.contains(&chunk_type)
}

fn sanitize_png(bytes: &[u8]) -> Result<SanitizedImage, DomainError> {
    if bytes.len() < PNG_SIGNATURE.len() || &bytes[..8] != PNG_SIGNATURE {
        return Err(DomainError::Validation("malformed PNG header".to_owned()));
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIGNATURE);
    let mut pos = PNG_SIGNATURE.len();
    let mut chunk_index = 0usize;
    let mut saw_iend = false;
    let mut metadata_stripped = false;

    while pos < bytes.len() {
        let header_end = pos
            .checked_add(8)
            .ok_or_else(|| DomainError::Validation("PNG offset overflow".to_owned()))?;
        if header_end > bytes.len() {
            return Err(DomainError::Validation(
                "malformed PNG chunk structure".to_owned(),
            ));
        }

        let data_len = usize::try_from(u32::from_be_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]))
        .map_err(|_| DomainError::Validation("PNG chunk length overflow".to_owned()))?;
        let chunk_type: [u8; 4] = [
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ];
        let chunk_end = header_end
            .checked_add(data_len)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| DomainError::Validation("PNG chunk length overflow".to_owned()))?;
        if chunk_end > bytes.len() {
            return Err(DomainError::Validation(
                "malformed PNG chunk structure".to_owned(),
            ));
        }

        if chunk_index == 0 && &chunk_type != b"IHDR" {
            return Err(DomainError::Validation(
                "malformed PNG chunk structure".to_owned(),
            ));
        }
        chunk_index += 1;

        if is_kept_png_chunk(chunk_type) {
            out.extend_from_slice(&bytes[pos..chunk_end]);
        } else {
            metadata_stripped = true;
        }
        pos = chunk_end;

        if &chunk_type == b"IEND" {
            saw_iend = true;
            break;
        }
    }

    if !saw_iend {
        return Err(DomainError::Validation(
            "malformed PNG chunk structure".to_owned(),
        ));
    }

    Ok(SanitizedImage {
        bytes: out,
        metadata_stripped,
    })
}

fn sanitize_webp(bytes: &[u8]) -> Result<SanitizedImage, DomainError> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(DomainError::Validation("malformed WebP header".to_owned()));
    }
    let riff_size = usize::try_from(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]))
        .map_err(|_| DomainError::Validation("WebP RIFF size overflow".to_owned()))?;
    let riff_end = riff_size
        .checked_add(8)
        .ok_or_else(|| DomainError::Validation("WebP RIFF size overflow".to_owned()))?;
    if riff_size < 4 || riff_end > bytes.len() {
        return Err(DomainError::Validation(
            "malformed WebP RIFF size".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity(riff_end);
    out.extend_from_slice(&bytes[..12]);
    let mut pos = 12usize;
    let mut vp8x_payload_offset: Option<usize> = None;
    let mut metadata_stripped = false;

    while pos < riff_end {
        let header_end = pos
            .checked_add(8)
            .ok_or_else(|| DomainError::Validation("WebP chunk offset overflow".to_owned()))?;
        if header_end > riff_end {
            return Err(DomainError::Validation(
                "malformed WebP chunk header".to_owned(),
            ));
        }

        let tag: [u8; 4] = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
        let payload_len = usize::try_from(u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]))
        .map_err(|_| DomainError::Validation("WebP chunk length overflow".to_owned()))?;
        let pad = payload_len & 1;
        let payload_end = header_end
            .checked_add(payload_len)
            .ok_or_else(|| DomainError::Validation("WebP chunk length overflow".to_owned()))?;
        let chunk_end = payload_end
            .checked_add(pad)
            .ok_or_else(|| DomainError::Validation("WebP chunk length overflow".to_owned()))?;
        if payload_end > riff_end || chunk_end > riff_end {
            return Err(DomainError::Validation(
                "malformed WebP chunk length".to_owned(),
            ));
        }

        if &tag == b"EXIF" || &tag == b"XMP " {
            metadata_stripped = true;
        } else {
            if &tag == b"VP8X" && payload_len >= 10 {
                vp8x_payload_offset = Some(out.len() + 8);
            }
            out.extend_from_slice(&bytes[pos..chunk_end]);
        }
        pos = chunk_end;
    }

    if metadata_stripped {
        if let Some(vp8x_off) = vp8x_payload_offset {
            out[vp8x_off] &= !WEBP_VP8X_METADATA_FLAGS;
        }
        let new_riff_size = u32::try_from(out.len().saturating_sub(8))
            .map_err(|_| DomainError::Validation("WebP output size overflow".to_owned()))?;
        out[4..8].copy_from_slice(&new_riff_size.to_le_bytes());
    }

    Ok(SanitizedImage {
        bytes: out,
        metadata_stripped,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len() + 2).unwrap();
        let mut seg = Vec::with_capacity(payload.len() + 4);
        seg.push(0xFF);
        seg.push(marker);
        seg.extend_from_slice(&len.to_be_bytes());
        seg.extend_from_slice(payload);
        seg
    }

    fn png_chunk(chunk_type: [u8; 4], data: &[u8]) -> Vec<u8> {
        let len = u32::try_from(data.len()).unwrap();
        let mut chunk = Vec::with_capacity(data.len() + 12);
        chunk.extend_from_slice(&len.to_be_bytes());
        chunk.extend_from_slice(&chunk_type);
        chunk.extend_from_slice(data);
        chunk.extend_from_slice(&[0u8; 4]); // placeholder CRC
        chunk
    }

    fn webp_chunk(tag: [u8; 4], data: &[u8]) -> Vec<u8> {
        let len = u32::try_from(data.len()).unwrap();
        let mut chunk = Vec::with_capacity(data.len() + 9);
        chunk.extend_from_slice(&tag);
        chunk.extend_from_slice(&len.to_le_bytes());
        chunk.extend_from_slice(data);
        if data.len() % 2 == 1 {
            chunk.push(0);
        }
        chunk
    }

    fn wrap_webp(chunks: &[u8]) -> Vec<u8> {
        let riff_size = u32::try_from(chunks.len() + 4).unwrap();
        let mut out = Vec::with_capacity(chunks.len() + 12);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&riff_size.to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(chunks);
        out
    }

    #[test]
    fn jpeg_strips_exif_iptc_com_and_non_icc_app2_while_preserving_jfif_icc_and_scan() {
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(&jpeg_segment(0xE0, b"JFIF\0\x01\x01"));
        jpeg.extend_from_slice(&jpeg_segment(0xE1, b"Exif\0\0GPS:25.0330,121.5654"));
        jpeg.extend_from_slice(&jpeg_segment(0xE2, b"ICC_PROFILE\0\x01\x01iccdata"));
        jpeg.extend_from_slice(&jpeg_segment(0xE2, b"NON_ICC_SECRET"));
        jpeg.extend_from_slice(&jpeg_segment(0xED, b"Photoshop 3.0 IPTC"));
        jpeg.extend_from_slice(&jpeg_segment(0xFE, b"device comment"));
        jpeg.extend_from_slice(&[
            0xFF, 0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0xAA, 0xBB, 0xFF, 0xD9,
        ]);

        let sanitized = sanitize_image_metadata("image/jpeg", jpeg).unwrap();
        assert!(sanitized.metadata_stripped);
        let out = &sanitized.bytes;
        assert!(out.windows(4).any(|w| w == b"JFIF"));
        assert!(out.windows(7).any(|w| w == b"iccdata"));
        assert!(out.ends_with(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0xAA, 0xBB, 0xFF, 0xD9]));
        assert!(!out.windows(3).any(|w| w == b"GPS"));
        assert!(!out.windows(14).any(|w| w == b"NON_ICC_SECRET"));
        assert!(!out.windows(4).any(|w| w == b"IPTC"));
        assert!(!out.windows(14).any(|w| w == b"device comment"));

        assert!(
            sanitize_image_metadata("image/jpeg", vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x20])
                .is_err()
        );
    }

    #[test]
    fn png_strips_metadata_chunks_preserves_visual_chunks_and_rejects_truncated() {
        let mut clean = PNG_SIGNATURE.to_vec();
        clean.extend_from_slice(&png_chunk(*b"IHDR", &[0; 13]));
        clean.extend_from_slice(&png_chunk(*b"sRGB", &[0]));
        clean.extend_from_slice(&png_chunk(*b"IDAT", &[1, 2, 3, 4]));
        clean.extend_from_slice(&png_chunk(*b"IEND", &[]));

        let clean_out = sanitize_image_metadata("image/png", clean.clone()).unwrap();
        assert!(!clean_out.metadata_stripped);
        assert_eq!(clean_out.bytes, clean);

        let mut dirty = PNG_SIGNATURE.to_vec();
        dirty.extend_from_slice(&png_chunk(*b"IHDR", &[0; 13]));
        dirty.extend_from_slice(&png_chunk(*b"eXIf", b"GPS:25.033"));
        dirty.extend_from_slice(&png_chunk(*b"tEXt", b"Author\0Alice"));
        dirty.extend_from_slice(&png_chunk(*b"iTXt", b"XML:com.adobe.xmp"));
        dirty.extend_from_slice(&png_chunk(*b"tIME", &[0x07, 0xEA, 12, 25, 0, 0, 0]));
        dirty.extend_from_slice(&png_chunk(*b"sRGB", &[0]));
        dirty.extend_from_slice(&png_chunk(*b"IDAT", &[1, 2, 3, 4]));
        dirty.extend_from_slice(&png_chunk(*b"IEND", &[]));

        let dirty_out = sanitize_image_metadata("image/png", dirty).unwrap();
        assert!(dirty_out.metadata_stripped);
        assert_eq!(dirty_out.bytes, clean);

        let truncated = b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR\x00\x00\x00\x01".to_vec();
        assert!(sanitize_image_metadata("image/png", truncated).is_err());
    }

    #[test]
    fn webp_strips_exif_and_xmp_clears_vp8x_flags_and_updates_riff_size() {
        let mut simple_chunks = webp_chunk(*b"VP8 ", b"pixel");
        let simple = wrap_webp(&simple_chunks);
        let simple_out = sanitize_image_metadata("image/webp", simple.clone()).unwrap();
        assert!(!simple_out.metadata_stripped);
        assert_eq!(simple_out.bytes, simple);

        let mut vp8x = [0u8; 10];
        vp8x[0] = 0x0C; // EXIF + XMP bits set
        let mut extended_chunks = webp_chunk(*b"VP8X", &vp8x);
        simple_chunks.clear();
        simple_chunks.extend_from_slice(&webp_chunk(*b"VP8 ", b"pixeldata"));
        extended_chunks.extend_from_slice(&simple_chunks);
        extended_chunks.extend_from_slice(&webp_chunk(*b"EXIF", b"GPS:25.033"));
        extended_chunks.extend_from_slice(&webp_chunk(*b"XMP ", b"<xmp>secret</xmp>"));
        let extended = wrap_webp(&extended_chunks);

        let out = sanitize_image_metadata("image/webp", extended).unwrap();
        assert!(out.metadata_stripped);
        assert!(!out.bytes.windows(4).any(|w| w == b"EXIF"));
        assert!(!out.bytes.windows(4).any(|w| w == b"XMP "));
        assert!(!out.bytes.windows(3).any(|w| w == b"GPS"));
        assert_eq!(out.bytes[20], 0x00); // VP8X flags cleared
        let declared_size =
            u32::from_le_bytes([out.bytes[4], out.bytes[5], out.bytes[6], out.bytes[7]]);
        assert_eq!(usize::try_from(declared_size).unwrap(), out.bytes.len() - 8);

        assert!(
            sanitize_image_metadata("image/webp", b"RIFF\x99\x00\x00\x00WEBPVP8 ".to_vec())
                .is_err()
        );
    }

    #[test]
    fn gif_passes_through_unchanged() {
        let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec();
        let out = sanitize_image_metadata("image/gif", gif.clone()).unwrap();
        assert!(!out.metadata_stripped);
        assert_eq!(out.bytes, gif);
    }
}
