// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

use pimlint::{Finding, Options, Report, Severity, lint};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn run_with(name: &str, opts: &Options) -> Report {
    lint(fixture(name), opts)
}

fn run(name: &str) -> Report {
    run_with(name, &Options::default())
}

fn only<'a>(r: &'a Report, rule: &str) -> Vec<&'a Finding> {
    r.findings.iter().filter(|f| f.rule == rule).collect()
}

fn rules(r: &Report) -> Vec<(&'static str, usize)> {
    r.findings.iter().map(|f| (f.rule, f.line)).collect()
}

fn fixed(r: &Report) -> String {
    String::from_utf8(r.fixed()).unwrap()
}

#[test]
fn clean_files_have_no_findings_and_stay_byte_identical() {
    for name in ["clean.vcf", "clean.ics"] {
        let r = run(name);
        assert!(r.findings.is_empty(), "{name}: {:?}", r.findings);
        assert_eq!(r.fixed(), fixture(name), "{name}");
    }
}

#[test]
fn unfixable_findings_leave_the_file_byte_identical() {
    for name in [
        "duplicate-uid.vcf",
        "missing.ics",
        "attach.ics",
        "tzoffset.ics",
        "photo-local-file.vcf",
    ] {
        let r = run(name);
        assert!(!r.findings.is_empty(), "{name}");
        assert!(r.findings.iter().all(|f| !f.fixable()), "{name}");
        assert_eq!(r.fixed(), fixture(name), "{name}");
    }
}

#[test]
fn vcard_duplicate_uid() {
    let r = run("duplicate-uid.vcf");
    assert_eq!(rules(&r), vec![("duplicate-uid", 8)]);
    assert_eq!(r.findings[0].severity, Severity::Warning);
    assert_eq!(r.findings[0].context.as_deref(), Some("Second Person"));
}

#[test]
fn vcard_missing_uid_and_fn() {
    let r = run("missing.vcf");
    assert_eq!(rules(&r), vec![("missing-uid", 1), ("missing-fn", 1)]);
}

#[test]
fn photo_empty_is_dropped() {
    let r = run("photo-empty.vcf");
    assert_eq!(rules(&r), vec![("photo-empty", 5)]);
    let out = fixed(&r);
    assert!(!out.contains("PHOTO"));
    assert!(out.contains("FN:Empty Photo\nTEL:+49 30 1234567\n"));
}

#[test]
fn photo_local_file_needs_opt_in() {
    let r = run("photo-local-file.vcf");
    assert_eq!(rules(&r), vec![("photo-local-file", 5)]);
    assert!(!r.findings[0].fixable());
    let opts = Options {
        drop_dead_photos: true,
        ..Options::default()
    };
    let r = run_with("photo-local-file.vcf", &opts);
    assert!(!fixed(&r).contains("PHOTO"));
}

#[test]
fn photo_unknown_type_vcard3() {
    let r = run("photo-unknown-v3.vcf");
    let f = only(&r, "photo-unknown-type");
    assert_eq!(f.len(), 4);
    assert!(f.iter().all(|f| f.severity == Severity::Info));
    assert!(!f[3].fixable(), "plain text is no image");
    let out = fixed(&r);
    assert!(out.contains(
        "PHOTO;TYPE=JPEG;ENCODING=b:/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcG\n BQgHBwcJ"
    ));
    assert!(out.contains("PHOTO;ENCODING=b;TYPE=PNG:iVBOR"));
    assert!(out.contains("PHOTO;GIF;ENCODING=BASE64:R0lG"));
    assert!(out.contains("PHOTO;ENCODING=b;TYPE=X-FOO:aGVs"));
}

#[test]
fn photo_unknown_type_vcard4_data_uri() {
    let r = run("photo-unknown-v4.vcf");
    assert_eq!(only(&r, "photo-unknown-type").len(), 2);
    let out = fixed(&r);
    assert!(out.contains("PHOTO:data:image/webp;base64\\,UklG"));
    assert!(out.contains("PHOTO:data:image/jpeg;base64,/9j/"));
    assert!(run_with_src(&out).findings.is_empty());
}

fn run_with_src(s: &str) -> Report {
    lint(s.as_bytes().to_vec(), &Options::default())
}

#[test]
fn photo_bad_base64() {
    let r = run("photo-bad-base64.vcf");
    assert_eq!(
        rules(&r),
        vec![("photo-bad-base64", 5), ("photo-bad-base64", 11)]
    );
    assert!(r.findings.iter().all(|f| f.severity == Severity::Error));
}

#[test]
fn escaped_comma_in_data_uri_is_valid() {
    let r = run_with_src(
        "BEGIN:VCARD\nVERSION:4.0\nUID:x\nFN:x\nPHOTO:data:image/jpeg;base64\\,/9j/4AAQSkZJRgABAQA=\nEND:VCARD\n",
    );
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn too_large_vcard_and_ical() {
    let opts = Options {
        max_object_size: 100,
        ..Options::default()
    };
    let r = run_with("clean.vcf", &opts);
    assert_eq!(only(&r, "too-large").len(), 2);
    let r = run_with("clean.ics", &opts);
    let f = only(&r, "too-large");
    assert_eq!(f.len(), 1, "master and override are one object");
    assert_eq!(f[0].line, 12);
}

#[test]
fn ical_too_large_counts_referenced_timezones() {
    let src = fixture("clean.ics");
    let without_tz = lint(src.clone(), &Options::default());
    assert!(without_tz.findings.is_empty());
    let d = &without_tz.doc;
    let tz = d.comp_raw(&d.roots[0].children[0]).len();
    let events: usize = d.roots[0].children[1..]
        .iter()
        .map(|c| d.comp_raw(c).len())
        .sum();
    let header: usize =
        d.props[..3].iter().map(|p| p.raw.len()).sum::<usize>() + "END:VCALENDAR\n".len();
    let total = header + tz + events;
    let at = |n| {
        let opts = Options {
            max_object_size: n,
            ..Options::default()
        };
        lint(src.clone(), &opts).findings.len()
    };
    assert_eq!(at(total), 0);
    assert_eq!(at(total - 1), 1);
}

#[test]
fn ical_duplicate_uid_ignores_overrides() {
    let r = run("duplicate-uid.ics");
    assert_eq!(
        rules(&r),
        vec![("duplicate-uid", 18), ("duplicate-uid", 24)]
    );
    assert_eq!(
        r.findings[0].context.as_deref(),
        Some("2026-02-01 Second master")
    );
}

#[test]
fn ical_missing_uid_and_dtstamp() {
    let r = run("missing.ics");
    assert_eq!(
        rules(&r),
        vec![
            ("missing-uid", 4),
            ("missing-dtstamp", 4),
            ("missing-dtstamp", 8)
        ]
    );
}

#[test]
fn geo_decimal_commas_are_fixed() {
    let r = run("geo.ics");
    let f = only(&r, "geo-not-float");
    assert_eq!(f.len(), 4);
    assert!(f.iter().all(|f| f.severity == Severity::Error));
    assert_eq!(
        f.iter().map(|f| f.fixable()).collect::<Vec<_>>(),
        vec![true, true, false, false]
    );
    let out = fixed(&r);
    assert!(out.contains("GEO:52.36;4.88\n"));
    assert!(out.contains("GEO:53.54;10\n"));
    assert!(out.contains("GEO:152,5;10\n"));
    assert_eq!(
        out.lines().count(),
        String::from_utf8(fixture("geo.ics"))
            .unwrap()
            .lines()
            .count()
    );
}

#[test]
fn inline_attachment_reports_decoded_size() {
    let r = run("attach.ics");
    assert_eq!(rules(&r), vec![("inline-attachment", 9)]);
    assert!(r.findings[0].message.contains("0.0 KiB"));
}

#[test]
fn tzoffset_seconds_reported_once_per_line() {
    let r = run("tzoffset.ics");
    assert_eq!(rules(&r), vec![("tzoffset-seconds", 8)]);
    assert_eq!(
        r.findings[0].context.as_deref(),
        Some("VTIMEZONE Europe/Amsterdam-LMT")
    );
}

#[test]
fn categories_whitespace() {
    let r = run("categories.ics");
    assert_eq!(rules(&r), vec![("trailing-whitespace", 9)]);
}

#[test]
fn syntax_errors_are_reported() {
    let r = run_with_src("BEGIN:VCARD\nUID:x\nFN:x\nbroken line\n");
    let s: Vec<_> = only(&r, "syntax").iter().map(|f| f.line).collect();
    assert_eq!(s, vec![1, 4]);
}

#[test]
fn crlf_folded_fix_keeps_other_bytes() {
    let src = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTAMP:20260101T000000Z\r\nDESCRIPTION:a\r\n  b\r\nGEO:1,5;2,5\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let r = run_with_src(src);
    assert_eq!(rules(&r), vec![("geo-not-float", 8)]);
    assert_eq!(
        String::from_utf8(r.fixed()).unwrap(),
        src.replace("1,5;2,5", "1.5;2.5")
    );
}
