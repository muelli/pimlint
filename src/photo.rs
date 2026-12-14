// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Inline image helpers: base64, `data:` URIs and magic bytes.

use base64::Engine;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use std::ops::Range;

const B64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageType {
    /// vCard 3 TYPE value.
    pub vcard3: &'static str,
    pub media: &'static str,
}

pub fn sniff(data: &[u8]) -> Option<ImageType> {
    let t = |vcard3, media| Some(ImageType { vcard3, media });
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        t("JPEG", "image/jpeg")
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        t("PNG", "image/png")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        t("GIF", "image/gif")
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        t("WEBP", "image/webp")
    } else {
        None
    }
}

/// Decodes base64, ignoring whitespace and missing padding.
pub fn decode_b64(s: &[u8]) -> Result<Vec<u8>, base64::DecodeError> {
    let clean: Vec<u8> = s
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    B64.decode(clean)
}

/// A `data:` URI as written in a vCard value, with offsets into that value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataUri {
    /// Media type range; empty if no media type is given.
    pub media: Range<usize>,
    pub base64: bool,
    /// Payload with RFC 6350 backslash escapes removed.
    pub data: Vec<u8>,
}

/// Parses `data:[<media type>][;base64],<data>`; the comma may be written `\,`.
pub fn parse_data_uri(v: &[u8]) -> Option<DataUri> {
    if v.len() < 5 || !v[..5].eq_ignore_ascii_case(b"data:") {
        return None;
    }
    let comma = 5 + v[5..].iter().position(|&b| b == b',')?;
    let meta_end = if v[comma - 1] == b'\\' {
        comma - 1
    } else {
        comma
    };
    let meta = unescape(&v[5..meta_end]);
    let parts: Vec<&[u8]> = meta.split(|&b| b == b';').collect();
    let base64 = parts.len() > 1 && parts.last()?.eq_ignore_ascii_case(b"base64");
    let media_len = v[5..meta_end]
        .iter()
        .position(|&b| b == b';' || b == b'\\')
        .unwrap_or(meta_end - 5);
    let media_len = if v[5..5 + media_len].contains(&b'/') {
        media_len
    } else {
        0
    };
    Some(DataUri {
        media: 5..5 + media_len,
        base64,
        data: unescape(&v[comma + 1..]),
    })
}

fn unescape(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut it = s.iter();
    while let Some(&b) = it.next() {
        if b == b'\\' {
            if let Some(&n) = it.next() {
                out.push(n);
            }
        } else {
            out.push(b);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_formats() {
        assert_eq!(sniff(&[0xFF, 0xD8, 0xFF, 0xE0]).unwrap().vcard3, "JPEG");
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\n....").unwrap().media, "image/png");
        assert_eq!(sniff(b"GIF89a").unwrap().vcard3, "GIF");
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 ").unwrap().media, "image/webp");
        assert_eq!(sniff(b"hello"), None);
    }

    #[test]
    fn data_uri_with_escaped_comma() {
        let d = parse_data_uri(b"data:image/jpeg;base64\\,/9j/4A==").unwrap();
        assert_eq!(d.media, 5..15);
        assert!(d.base64);
        assert_eq!(d.data, b"/9j/4A==");
        assert_eq!(decode_b64(&d.data).unwrap(), vec![0xFF, 0xD8, 0xFF, 0xE0]);
    }

    #[test]
    fn data_uri_without_media_type() {
        let d = parse_data_uri(b"data:;base64,AAAA").unwrap();
        assert_eq!(d.media, 5..5);
        assert!(d.base64);
        let d = parse_data_uri(b"DATA:text/plain,hi").unwrap();
        assert!(!d.base64);
    }

    #[test]
    fn base64_tolerates_whitespace_and_padding() {
        assert_eq!(
            decode_b64(b"/9j/\n 4A").unwrap(),
            vec![0xFF, 0xD8, 0xFF, 0xE0]
        );
        assert!(decode_b64(b"!!!!").is_err());
    }
}
