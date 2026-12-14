// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! iCalendar rules. A server object is all components with one UID (master plus
//! RECURRENCE-ID overrides) together with the VTIMEZONEs they reference.

use crate::fix::splice;
use crate::parse::{Component, Document, Prop};
use crate::photo::decode_b64;
use crate::{Finding, Options, Severity, kib, short};
use std::collections::{BTreeSet, HashMap};

const OBJECTS: [&str; 4] = ["VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY"];

pub fn check(doc: &Document, opts: &Options) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut tzs: HashMap<String, &Component> = HashMap::new();
    let mut groups: Vec<(Option<String>, Vec<&Component>)> = Vec::new();
    let mut by_uid: HashMap<String, usize> = HashMap::new();
    let mut header = 0;
    for cal in doc.roots.iter().filter(|c| c.name == "VCALENDAR") {
        if header == 0 {
            header = [cal.begin, cal.end]
                .iter()
                .chain(&cal.props)
                .map(|&i| doc.props[i].raw.len())
                .sum();
        }
        for c in &cal.children {
            if c.name == "VTIMEZONE" {
                if let Some(id) = doc.find(c, "TZID") {
                    tzs.entry(id.value().trim().to_string()).or_insert(c);
                }
                let ctx = doc
                    .find(c, "TZID")
                    .map(|p| format!("VTIMEZONE {}", p.value().trim()));
                walk(doc, c, &ctx, &mut out);
                continue;
            }
            let uid = doc
                .find(c, "UID")
                .map(|p| p.value().trim().to_string())
                .filter(|u| !u.is_empty());
            match uid.as_ref().and_then(|u| by_uid.get(u)) {
                Some(&g) => groups[g].1.push(c),
                None => {
                    if let Some(u) = &uid {
                        by_uid.insert(u.clone(), groups.len());
                    }
                    groups.push((uid, vec![c]));
                }
            }
        }
    }
    for (uid, comps) in &groups {
        check_group(doc, opts, uid.as_deref(), comps, &tzs, header, &mut out);
    }
    out
}

fn context(doc: &Document, c: &Component) -> Option<String> {
    let summary = doc.find(c, "SUMMARY").map(|p| short(&p.value()));
    let date = doc.find(c, "DTSTART").and_then(|p| {
        let v = p.value();
        let d = v.get(..8)?;
        d.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| format!("{}-{}-{}", &d[..4], &d[4..6], &d[6..8]))
    });
    match (date, summary) {
        (Some(d), Some(s)) => Some(format!("{d} {s}")),
        (Some(d), None) => Some(d),
        (None, s) => s,
    }
}

fn check_group(
    doc: &Document,
    opts: &Options,
    uid: Option<&str>,
    comps: &[&Component],
    tzs: &HashMap<String, &Component>,
    header: usize,
    out: &mut Vec<Finding>,
) {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut tzids = BTreeSet::new();
    let mut size = header;
    for c in comps {
        let ctx = context(doc, c).or_else(|| context(doc, comps[0]));
        let begin = doc.props[c.begin].line;
        let mut found = Vec::new();
        if let Some(uid) = uid {
            let rid = doc
                .find(c, "RECURRENCE-ID")
                .map(|p| p.value().trim().to_string())
                .unwrap_or_default();
            let line = doc.find(c, "UID").map_or(begin, |p| p.line);
            let first = doc.props[comps[0].begin].line;
            if c.name != comps[0].name {
                found.push(Finding::new(
                    line,
                    Severity::Warning,
                    "duplicate-uid",
                    format!("UID {uid} is also used by the {} at line {first}; a server refuses one of them", comps[0].name),
                ));
            } else if let Some(&prev) = seen.get(&rid) {
                let what = if rid.is_empty() {
                    "master"
                } else {
                    "override for the same RECURRENCE-ID"
                };
                found.push(Finding::new(
                    line,
                    Severity::Warning,
                    "duplicate-uid",
                    format!("UID {uid} has a second {what} (first at line {prev}); a server refuses one of them"),
                ));
            } else {
                seen.insert(rid, begin);
            }
        } else if OBJECTS.contains(&c.name.as_str()) {
            found.push(Finding::new(
                begin,
                Severity::Warning,
                "missing-uid",
                format!("{} has no UID; a server refuses it or invents one", c.name),
            ));
        }
        if OBJECTS.contains(&c.name.as_str()) && doc.find(c, "DTSTAMP").is_none() {
            found.push(Finding::new(
                begin,
                Severity::Warning,
                "missing-dtstamp",
                format!("{} has no DTSTAMP; strict servers refuse it", c.name),
            ));
        }
        collect_tzids(doc, c, &mut tzids);
        size += doc.comp_raw(c).len();
        for mut f in found {
            f.context = ctx.clone();
            out.push(f);
        }
        walk(doc, c, &ctx, out);
    }
    for id in &tzids {
        if let Some(tz) = tzs.get(id) {
            size += doc.comp_raw(tz).len();
        }
    }
    if size > opts.max_object_size {
        let mut f = Finding::new(
            doc.props[comps[0].begin].line,
            Severity::Warning,
            "too-large",
            format!(
                "object is {} with its time zones, above the limit of {}",
                kib(size),
                kib(opts.max_object_size)
            ),
        );
        f.context = context(doc, comps[0]);
        out.push(f);
    }
}

fn collect_tzids(doc: &Document, c: &Component, ids: &mut BTreeSet<String>) {
    for p in c.props.iter().map(|&i| &doc.props[i]) {
        if let Some(t) = p.param("TZID") {
            ids.extend(t.values.iter().map(|v| v.trim().to_string()));
        }
    }
    for ch in &c.children {
        collect_tzids(doc, ch, ids);
    }
}

/// Runs the per-property rules on a component and its children.
fn walk(doc: &Document, c: &Component, ctx: &Option<String>, out: &mut Vec<Finding>) {
    for p in c.props.iter().map(|&i| &doc.props[i]) {
        if let Some(mut f) = check_prop(p) {
            f.context = ctx.clone();
            out.push(f);
        }
    }
    for ch in &c.children {
        walk(doc, ch, ctx, out);
    }
}

fn check_prop(p: &Prop) -> Option<Finding> {
    match p.name.as_str() {
        "GEO" => check_geo(p),
        "TZOFFSETFROM" | "TZOFFSETTO" => {
            let v = p.value();
            let v = v.trim();
            let b = v.as_bytes();
            (b.len() == 7 && matches!(b[0], b'+' | b'-') && b[1..].iter().all(u8::is_ascii_digit))
                .then(|| {
                    Finding::new(
                        p.line,
                        Severity::Info,
                        "tzoffset-seconds",
                        format!("{} {v} has seconds; some servers drop them", p.name),
                    )
                })
        }
        "ATTACH" if p.has_param_value("VALUE", "BINARY") => {
            let size =
                decode_b64(p.value_bytes()).map_or(p.value_bytes().len() * 3 / 4, |d| d.len());
            Some(Finding::new(
                p.line,
                Severity::Info,
                "inline-attachment",
                format!(
                    "inline binary attachment of {}; many servers and clients drop or refuse it",
                    kib(size)
                ),
            ))
        }
        "CATEGORIES" => {
            let v = p.value();
            split_list(&v)
                .iter()
                .any(|s| s.trim() != *s)
                .then(|| {
                    Finding::new(
                        p.line,
                        Severity::Info,
                        "trailing-whitespace",
                        "CATEGORIES has a value with leading or trailing whitespace; it does not match the same category without it".into(),
                    )
                })
        }
        _ => None,
    }
}

/// Splits a TEXT list at commas that are not escaped.
fn split_list(v: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut esc = false;
    for (i, ch) in v.char_indices() {
        match ch {
            _ if esc => esc = false,
            '\\' => esc = true,
            ',' => {
                out.push(&v[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&v[start..]);
    out
}

fn is_float(s: &str) -> bool {
    let s = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (int, frac) = s.split_once('.').unwrap_or((s, "0"));
    !int.is_empty()
        && !frac.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && frac.bytes().all(|b| b.is_ascii_digit())
}

/// Matches `^[+-]?\d+(,\d+)?$` and returns it with a decimal point.
fn comma_float(s: &str) -> Option<String> {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (int, frac) = body.split_once(',').unwrap_or((body, "0"));
    let ok = !int.is_empty()
        && !frac.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && frac.bytes().all(|b| b.is_ascii_digit());
    ok.then(|| s.replace(',', "."))
}

fn check_geo(p: &Prop) -> Option<Finding> {
    let v = p.value();
    if let Some((a, b)) = v.split_once(';')
        && is_float(a)
        && is_float(b)
    {
        return None;
    }
    let mut f = Finding::new(
        p.line,
        Severity::Error,
        "geo-not-float",
        format!("GEO {v:?} is not two decimal numbers \"lat;lon\"; a server refuses or drops it"),
    );
    let fixed = v.split_once(';').and_then(|(a, b)| {
        let (la, lo) = (comma_float(a)?, comma_float(b)?);
        let (lat, lon): (f64, f64) = (la.parse().ok()?, lo.parse().ok()?);
        ((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon))
            .then(|| format!("{la};{lo}"))
    });
    if let Some(new) = fixed {
        f.message += &format!("; fix: {new}");
        f.fix = Some(vec![splice(p, p.value_start(), p.text.len(), &new)]);
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        assert!(is_float("52.36"));
        assert!(is_float("-4"));
        assert!(!is_float("52,36"));
        assert!(!is_float("1."));
        assert_eq!(comma_float("53,54").as_deref(), Some("53.54"));
        assert_eq!(comma_float("10").as_deref(), Some("10"));
        assert_eq!(comma_float("1,2,3"), None);
        assert_eq!(comma_float("a"), None);
    }

    #[test]
    fn list_split_honours_escapes() {
        assert_eq!(split_list("a,b\\,c, d"), vec!["a", "b\\,c", " d"]);
    }
}
