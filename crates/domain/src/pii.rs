//! Value-level PII redaction for free-text strings stored in audit logs,
//! workflow histories, and outbound LLM prompts.
//!
//! All scanners operate strictly on ASCII byte positions so multi-byte UTF-8 text
//! (such as Traditional Chinese customer notes) is always sliced on valid boundaries.

use std::borrow::Cow;

const REDACTED_EMAIL: &str = "[REDACTED_EMAIL]";
const REDACTED_CARD: &str = "[REDACTED_CARD]";
const REDACTED_PHONE: &str = "[REDACTED_PHONE]";
const REDACTED_ID: &str = "[REDACTED_ID]";

/// Redacts common PII patterns (emails, Luhn-valid payment cards, Taiwan mobile phones,
/// and Taiwan national/resident IDs) embedded inside free-text strings.
pub fn redact_pii_string(input: &str) -> String {
    let emails = redact_emails(input);
    let cards = redact_payment_cards(&emails);
    let phones = redact_tw_phones(&cards);
    redact_tw_national_ids(&phones).into_owned()
}

fn is_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_valid_email_parts(local: &[u8], domain: &[u8]) -> bool {
    if local.is_empty() || domain.len() < 4 {
        return false;
    }
    if local[0] == b'.' || local[local.len() - 1] == b'.' || local.windows(2).any(|w| w == b"..") {
        return false;
    }
    if domain[0] == b'.'
        || domain[domain.len() - 1] == b'.'
        || domain.windows(2).any(|w| w == b"..")
    {
        return false;
    }
    let Some(dot_pos) = domain.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let tld = &domain[dot_pos + 1..];
    if tld.len() < 2 || !tld.iter().all(u8::is_ascii_alphabetic) {
        return false;
    }
    domain[..dot_pos]
        .split(|&b| b == b'.')
        .all(|label| !label.is_empty() && label[0] != b'-' && label[label.len() - 1] != b'-')
}

fn redact_emails(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'@' {
            i += 1;
            continue;
        }
        let mut start = i;
        while start > cursor && is_local_byte(bytes[start - 1]) {
            start -= 1;
        }
        let mut end = i + 1;
        while end < bytes.len() && is_domain_byte(bytes[end]) {
            end += 1;
        }
        while end > i + 1 && bytes[end - 1] == b'.' {
            end -= 1;
        }
        if is_valid_email_parts(&bytes[start..i], &bytes[i + 1..end]) {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[cursor..start]);
            buf.push_str(REDACTED_EMAIL);
            cursor = end;
            i = end;
        } else {
            i += 1;
        }
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut buf) => {
            buf.push_str(&input[cursor..]);
            Cow::Owned(buf)
        }
    }
}

fn passes_luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        let mut val = u32::from(d);
        if idx % 2 == 1 {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
    }
    sum.is_multiple_of(10)
}

fn has_left_boundary(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn has_right_boundary(bytes: &[u8], end: usize) -> bool {
    end == bytes.len() || !bytes[end].is_ascii_alphanumeric()
}

/// Returns `true` when `[start..end]` lies inside a canonical `8-4-4-4-12` hex UUID token.
fn is_inside_uuid_token(bytes: &[u8], start: usize, end: usize) -> bool {
    const UUID_LEN: usize = 36;
    if bytes.len() < UUID_LEN {
        return false;
    }
    let min_origin = end.saturating_sub(UUID_LEN);
    let max_origin = start.min(bytes.len() - UUID_LEN);
    for origin in min_origin..=max_origin {
        if !has_left_boundary(bytes, origin) || !has_right_boundary(bytes, origin + UUID_LEN) {
            continue;
        }
        let slice = &bytes[origin..origin + UUID_LEN];
        let hyphens_ok =
            slice[8] == b'-' && slice[13] == b'-' && slice[18] == b'-' && slice[23] == b'-';
        if !hyphens_ok {
            continue;
        }
        let hex_ok = slice
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
        if hex_ok {
            return true;
        }
    }
    false
}

fn scan_card_candidate(bytes: &[u8], start: usize) -> Option<usize> {
    let mut idx = start;
    let mut digits = Vec::with_capacity(20);
    while idx < bytes.len() {
        let b = bytes[idx];
        if b.is_ascii_digit() {
            digits.push(b - b'0');
            idx += 1;
            continue;
        }
        if matches!(b, b' ' | b'-') && idx + 1 < bytes.len() && bytes[idx + 1].is_ascii_digit() {
            idx += 1;
            continue;
        }
        break;
    }
    ((13..=19).contains(&digits.len())
        && has_right_boundary(bytes, idx)
        && !is_inside_uuid_token(bytes, start, idx)
        && passes_luhn(&digits))
    .then_some(idx)
}

fn redact_payment_cards(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && has_left_boundary(bytes, i)
            && let Some(end) = scan_card_candidate(bytes, i)
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[cursor..i]);
            buf.push_str(REDACTED_CARD);
            cursor = end;
            i = end;
            continue;
        }
        i += 1;
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut buf) => {
            buf.push_str(&input[cursor..]);
            Cow::Owned(buf)
        }
    }
}

fn match_optional_sep(bytes: &[u8], idx: usize) -> usize {
    if idx < bytes.len() && matches!(bytes[idx], b'-' | b' ') {
        idx + 1
    } else {
        idx
    }
}

fn match_digits(bytes: &[u8], start: usize, count: usize) -> Option<usize> {
    let end = start.checked_add(count)?;
    if end <= bytes.len() && bytes[start..end].iter().all(u8::is_ascii_digit) {
        Some(end)
    } else {
        None
    }
}

fn match_tw_phone_at(bytes: &[u8], start: usize) -> Option<usize> {
    if !has_left_boundary(bytes, start) {
        return None;
    }

    let after_prefix = if bytes[start..].starts_with(b"+886") {
        let mut idx = match_optional_sep(bytes, start + 4);
        if idx < bytes.len() && bytes[idx] == b'0' {
            idx += 1;
        }
        if idx >= bytes.len() || bytes[idx] != b'9' {
            return None;
        }
        idx + 1
    } else if bytes[start..].starts_with(b"09") {
        start + 2
    } else {
        return None;
    };

    let p1 = match_digits(bytes, after_prefix, 2)?;
    let p2_start = match_optional_sep(bytes, p1);
    let p2 = match_digits(bytes, p2_start, 3)?;
    let p3_start = match_optional_sep(bytes, p2);
    let end = match_digits(bytes, p3_start, 3)?;
    has_right_boundary(bytes, end).then_some(end)
}

fn redact_tw_phones(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if matches!(bytes[i], b'0' | b'+')
            && let Some(end) = match_tw_phone_at(bytes, i)
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[cursor..i]);
            buf.push_str(REDACTED_PHONE);
            cursor = end;
            i = end;
            continue;
        }
        i += 1;
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut buf) => {
            buf.push_str(&input[cursor..]);
            Cow::Owned(buf)
        }
    }
}

fn match_tw_national_id_at(bytes: &[u8], start: usize) -> Option<usize> {
    if !has_left_boundary(bytes, start) {
        return None;
    }
    let end = start.checked_add(10)?;
    if end > bytes.len() || !has_right_boundary(bytes, end) {
        return None;
    }
    let candidate = &bytes[start..end];
    let valid = candidate[0].is_ascii_alphabetic()
        && matches!(candidate[1], b'1' | b'2' | b'8' | b'9')
        && candidate[2..].iter().all(u8::is_ascii_digit);
    valid.then_some(end)
}

fn redact_tw_national_ids(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic()
            && let Some(end) = match_tw_national_id_at(bytes, i)
        {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[cursor..i]);
            buf.push_str(REDACTED_ID);
            cursor = end;
            i = end;
            continue;
        }
        i += 1;
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut buf) => {
            buf.push_str(&input[cursor..]);
            Cow::Owned(buf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_emails_cards_phones_and_ids_in_mixed_cjk_text() {
        let raw = "聯絡我 alice.chen@example.com，卡號 4111-1111-1111-1111 或 4532 0151 1283 0366，手機 0912-345-678 / +886-987-654-321 / 0912345678，證號 A123456789。";
        let redacted = redact_pii_string(raw);
        assert_eq!(
            redacted,
            "聯絡我 [REDACTED_EMAIL]，卡號 [REDACTED_CARD] 或 [REDACTED_CARD]，手機 [REDACTED_PHONE] / [REDACTED_PHONE] / [REDACTED_PHONE]，證號 [REDACTED_ID]。"
        );
    }

    #[test]
    fn handles_plus886_with_leading_zero_and_trailing_email_period() {
        let raw = "Email: ops@zeamtechz.tw. Phone: +886 0911 222 333";
        let redacted = redact_pii_string(raw);
        assert_eq!(redacted, "Email: [REDACTED_EMAIL]. Phone: [REDACTED_PHONE]");
    }

    #[test]
    fn redacts_lowercase_tw_ids_and_hyphen_adjacent_cards() {
        let raw = "證號 a123456789 或 f223456789，card-4111-1111-1111-1111、CC-4111111111111111、4111111111111111-VISA";
        assert_eq!(
            redact_pii_string(raw),
            "證號 [REDACTED_ID] 或 [REDACTED_ID]，card-[REDACTED_CARD]、CC-[REDACTED_CARD]、[REDACTED_CARD]-VISA"
        );
    }

    #[test]
    fn preserves_non_pii_identifiers_hashes_timestamps_and_amounts() {
        let samples = [
            "ORD-2026-001",
            "550e8400-e29b-41d4-a716-446655440000",
            "12345678-1234-1234-1234-123456789012",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "2026-12-19T23:00:00Z",
            "U1234567890abcdef1234567890abcdef",
            "tracking 4111-1111-1111-1112 not luhn",
            "金額 TWD 3000 或 19999 元",
            "商品有瑕疵想申請退款",
        ];
        for sample in samples {
            assert_eq!(
                redact_pii_string(sample),
                sample,
                "unexpected redaction on benign text: {sample}"
            );
        }
    }
}
