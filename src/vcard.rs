// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! vCard rules. Each VCARD is one server object.

use crate::fix::{delete, splice};
use crate::parse::{Component, Document, Prop};
use crate::photo::{decode_b64, parse_data_uri, sniff};
use crate::{Finding, Options, Severity, kib, short};
use std::collections::HashMap;

const ENCODINGS: [&str; 4] = ["B", "BASE64", "QUOTED-PRINTABLE", "8BIT"];

pub fn check(doc: &Document, opts: &Options) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut uids: HashMap<String, usize> = HashMap::new();
    for card in doc.roots.iter().filter(|c| c.name == "VCARD") {
        let ctx = doc
            .find(card, "FN")
            .map(|p| short(&p.value()))
            .filter(|s| !s.is_empty());
        let mut found = Vec::new();
        check_card(doc, card, opts, &mut uids, &mut found);
        for mut f in found {
            f.context = ctx.clone();
            out.push(f);
        }
    }
    out
}

fn check_card(
    doc: &Document,
    card: &Component,
    opts: &Options,
    uids: &mut HashMap<String, usize>,
    out: &mut Vec<Finding>,
) {
    let begin = doc.props[card.begin].line;
    match doc.find(card, "UID") {
        Some(p) if !p.value().trim().is_empty() => {
            let uid = p.value().trim().to_string();
            if let Some(&first) = uids.get(&uid) {
                out.push(Finding::new(
                    p.line,
                    Severity::Warning,
                    "duplicate-uid",
                    format!("UID {uid} is also used by the card at line {first}; a server refuses the second card"),
                ));
            } else {
                uids.insert(uid, begin);
            }
        }
        _ => out.push(Finding::new(
            begin,
            Severity::Warning,
            "missing-uid",
            "card has no UID; a server must invent one and duplicates are not detected".into(),
        )),
    }
    if doc
        .find(card, "FN")
        .is_none_or(|p| p.value().trim().is_empty())
    {
        out.push(Finding::new(
            begin,
            Severity::Warning,
            "missing-fn",
            "card has no FN (formatted name); servers may refuse it".into(),
        ));
    }
    for p in card.props.iter().map(|&i| &doc.props[i]) {
        if p.name == "PHOTO" {
            check_photo(p, opts, out);
        }
    }
    let size = doc.comp_raw(card).len();
    if size > opts.max_object_size {
        out.push(Finding::new(
            begin,
            Severity::Warning,
            "too-large",
            format!(
                "card is {}, above the limit of {}",
                kib(size),
                kib(opts.max_object_size)
            ),
        ));
    }
}

fn check_photo(p: &Prop, opts: &Options, out: &mut Vec<Finding>) {
    let value = p.value_bytes();
    if value.iter().all(u8::is_ascii_whitespace) {
        let mut f = Finding::new(
            p.line,
            Severity::Warning,
            "photo-empty",
            "PHOTO has an empty value".into(),
        );
        f.fix = Some(vec![delete(p)]);
        out.push(f);
        return;
    }
    if value.len() >= 5 && value[..5].eq_ignore_ascii_case(b"file:") {
        let mut f = Finding::new(
            p.line,
            Severity::Warning,
            "photo-local-file",
            format!(
                "PHOTO points to a local file ({}); it does not exist on other devices",
                short(&p.value())
            ),
        );
        if opts.drop_dead_photos {
            f.fix = Some(vec![delete(p)]);
        }
        out.push(f);
        return;
    }
    if let Some(uri) = parse_data_uri(value) {
        if !uri.base64 {
            return;
        }
        let Ok(data) = decode_b64(&uri.data) else {
            out.push(bad_base64(p));
            return;
        };
        let start = p.value_start();
        let media = String::from_utf8_lossy(&value[uri.media.clone()]).to_ascii_lowercase();
        if media.starts_with("image/") && !media.starts_with("image/x-") {
            return;
        }
        let mut f = unknown_type(p, if media.is_empty() { "missing" } else { &media });
        if let Some(t) = sniff(&data) {
            f.message += &format!("; the data is {}", t.media);
            let r = uri.media;
            f.fix = Some(vec![splice(p, start + r.start, start + r.end, t.media)]);
        }
        out.push(f);
        return;
    }
    if !p.has_param_value("ENCODING", "B")
        && !p.has_param_value("ENCODING", "BASE64")
        && !bare(p, "BASE64")
    {
        return;
    }
    let Ok(data) = decode_b64(value) else {
        out.push(bad_base64(p));
        return;
    };
    let named = p.param("TYPE");
    let bare_type = p
        .params
        .iter()
        .find(|q| q.name.is_empty() && !ENCODINGS.contains(&q.values[0].as_str()));
    let ty = named
        .and_then(|q| q.values.first())
        .or(bare_type.map(|q| &q.values[0]));
    if ty.is_some_and(|t| !t.to_ascii_uppercase().starts_with("X-")) {
        return;
    }
    let mut f = unknown_type(p, ty.map_or("missing", |t| t.as_str()));
    if let Some(t) = sniff(&data) {
        f.message += &format!("; the data is {}", t.media);
        let edit = match (named, bare_type) {
            (Some(q), _) => splice(p, q.span.start, q.span.end, &format!("TYPE={}", t.vcard3)),
            (None, Some(q)) => splice(p, q.span.start, q.span.end, t.vcard3),
            (None, None) => splice(p, p.colon, p.colon, &format!(";TYPE={}", t.vcard3)),
        };
        f.fix = Some(vec![edit]);
    }
    out.push(f);
}

fn bare(p: &Prop, token: &str) -> bool {
    p.params
        .iter()
        .any(|q| q.name.is_empty() && q.values[0] == token)
}

fn unknown_type(p: &Prop, ty: &str) -> Finding {
    Finding::new(
        p.line,
        Severity::Info,
        "photo-unknown-type",
        format!(
            "inline PHOTO has image type {ty}; a vCard 4 server then sends a data: URI with no media type"
        ),
    )
}

fn bad_base64(p: &Prop) -> Finding {
    Finding::new(
        p.line,
        Severity::Error,
        "photo-bad-base64",
        "inline PHOTO data is not valid base64".into(),
    )
}
