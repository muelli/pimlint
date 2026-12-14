// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Finds vCard and iCalendar data that a server or client drops, refuses or misreads.

pub mod fix;
pub mod ical;
pub mod parse;
pub mod photo;
pub mod vcard;

use serde::Serialize;

pub const DEFAULT_MAX_OBJECT_SIZE: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub line: usize,
    pub severity: Severity,
    pub rule: &'static str,
    pub message: String,
    /// Contact FN, or event SUMMARY with its date.
    pub context: Option<String>,
    #[serde(skip)]
    pub fix: Option<Vec<fix::Edit>>,
}

impl Finding {
    pub fn new(line: usize, severity: Severity, rule: &'static str, message: String) -> Self {
        Finding {
            line,
            severity,
            rule,
            message,
            context: None,
            fix: None,
        }
    }

    pub fn fixable(&self) -> bool {
        self.fix.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub max_object_size: usize,
    pub drop_dead_photos: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            max_object_size: DEFAULT_MAX_OBJECT_SIZE,
            drop_dead_photos: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    VCard,
    ICalendar,
}

/// Guesses the format from the first BEGIN line.
pub fn detect(doc: &parse::Document) -> Option<Kind> {
    match doc.roots.first()?.name.as_str() {
        "VCARD" => Some(Kind::VCard),
        "VCALENDAR" => Some(Kind::ICalendar),
        _ => None,
    }
}

pub struct Report {
    pub doc: parse::Document,
    pub kind: Option<Kind>,
    pub findings: Vec<Finding>,
}

impl Report {
    /// The source with all available fixes applied.
    pub fn fixed(&self) -> Vec<u8> {
        let edits = self.findings.iter().filter_map(|f| f.fix.clone()).flatten();
        fix::apply(&self.doc.src, edits.collect())
    }
}

pub fn lint(src: Vec<u8>, opts: &Options) -> Report {
    let doc = parse::parse(src);
    let kind = detect(&doc);
    let mut findings: Vec<Finding> = doc
        .errors
        .iter()
        .map(|(line, msg)| Finding::new(*line, Severity::Error, "syntax", msg.clone()))
        .collect();
    match kind {
        Some(Kind::VCard) => findings.extend(vcard::check(&doc, opts)),
        Some(Kind::ICalendar) => findings.extend(ical::check(&doc, opts)),
        None => findings.push(Finding::new(
            1,
            Severity::Error,
            "syntax",
            "no BEGIN:VCARD or BEGIN:VCALENDAR found".into(),
        )),
    }
    findings.sort_by_key(|f| f.line);
    Report {
        doc,
        kind,
        findings,
    }
}

pub(crate) fn kib(n: usize) -> String {
    format!("{:.1} KiB", n as f64 / 1024.0)
}

/// Shortens a context string for one-line output.
pub(crate) fn short(s: &str) -> String {
    let s = s.trim();
    match s.char_indices().nth(40) {
        Some((i, _)) => format!("{}...", &s[..i]),
        None => s.to_string(),
    }
}
