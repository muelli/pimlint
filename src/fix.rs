// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Byte-level edits that leave every untouched byte of the source alone.

use crate::parse::Prop;
use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub raw: Range<usize>,
    pub text: Vec<u8>,
}

/// Removes the whole property, all its physical lines included.
pub fn delete(p: &Prop) -> Edit {
    Edit {
        raw: p.raw.clone(),
        text: Vec::new(),
    }
}

/// Replaces `from..to` of the unfolded line. Splices the source directly if the
/// range lies in the first physical line, else rewrites and refolds the property.
pub fn splice(p: &Prop, from: usize, to: usize, new: &str) -> Edit {
    if to <= p.first.len() {
        return Edit {
            raw: p.first.start + from..p.first.start + to,
            text: new.as_bytes().to_vec(),
        };
    }
    let mut text = p.text[..from].to_vec();
    text.extend_from_slice(new.as_bytes());
    text.extend_from_slice(&p.text[to..]);
    let mut out = fold(&text, p.eol);
    if !p.terminated {
        out.truncate(out.len() - p.eol.len());
    }
    Edit {
        raw: p.raw.clone(),
        text: out,
    }
}

/// Folds at 75 octets without splitting a UTF-8 sequence.
pub fn fold(text: &[u8], eol: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 37 + eol.len());
    let mut start = 0;
    let mut limit = 75;
    while text.len() - start > limit {
        let mut cut = start + limit;
        while cut > start + 1 && (text[cut] & 0xC0) == 0x80 {
            cut -= 1;
        }
        out.extend_from_slice(&text[start..cut]);
        out.extend_from_slice(eol);
        out.push(b' ');
        start = cut;
        limit = 74;
    }
    out.extend_from_slice(&text[start..]);
    out.extend_from_slice(eol);
    out
}

/// Applies non-overlapping edits; an edit that overlaps an earlier one is dropped.
pub fn apply(src: &[u8], mut edits: Vec<Edit>) -> Vec<u8> {
    edits.sort_by_key(|e| (e.raw.start, e.raw.end));
    let mut out = Vec::with_capacity(src.len());
    let mut pos = 0;
    for e in edits {
        if e.raw.start < pos {
            continue;
        }
        out.extend_from_slice(&src[pos..e.raw.start]);
        out.extend_from_slice(&e.text);
        pos = e.raw.end;
    }
    out.extend_from_slice(&src[pos..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse;

    #[test]
    fn splice_in_first_line_keeps_folding() {
        let src = b"GEO:1,5;2\r\nPHOTO;TYPE=X:AAAA\r\n BBBB\r\n".to_vec();
        let d = parse(src.clone());
        let photo = &d.props[1];
        let ty = photo.param("TYPE").unwrap().span.clone();
        let out = apply(&src, vec![splice(photo, ty.start, ty.end, "TYPE=JPEG")]);
        assert_eq!(out, b"GEO:1,5;2\r\nPHOTO;TYPE=JPEG:AAAA\r\n BBBB\r\n");
    }

    #[test]
    fn splice_across_fold_refolds() {
        let src = b"NOTE:ab\n cd\nX:1".to_vec();
        let d = parse(src.clone());
        let out = apply(&src, vec![splice(&d.props[0], 6, 8, "Z")]);
        assert_eq!(out, b"NOTE:aZd\nX:1");
        let out = apply(&src, vec![splice(&d.props[1], 2, 3, "2")]);
        assert_eq!(out, b"NOTE:ab\n cd\nX:2");
    }

    #[test]
    fn fold_respects_utf8() {
        let text = "N:".to_string() + &"\u{e4}".repeat(60);
        let f = fold(text.as_bytes(), b"\r\n");
        for line in f.split(|&b| b == b'\n') {
            assert!(line.len() <= 76);
        }
        let s = String::from_utf8(f).unwrap();
        assert_eq!(s.replace("\r\n ", "").trim_end(), text);
    }
}
