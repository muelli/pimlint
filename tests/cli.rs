// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn pimlint(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pimlint"))
        .args(args)
        .output()
        .unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn clean_file_exits_zero() {
    let out = pimlint(&[fixture("clean.vcf").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "0 errors, 0 warnings, 0 infos\n"
    );
}

#[test]
fn info_only_exits_zero() {
    let out = pimlint(&[fixture("categories.ics").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn human_output_has_location_rule_and_context() {
    let f = fixture("geo.ics");
    let out = pimlint(&[f.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    let first = text.lines().next().unwrap();
    assert!(
        first.starts_with(&format!("{}:9: error geo-not-float: ", f.display())),
        "{first}"
    );
    assert!(
        first.ends_with("(2026-01-05 Decimal commas) [fixable]"),
        "{first}"
    );
}

#[test]
fn json_output() {
    let out = pimlint(&[
        "--format",
        "json",
        fixture("duplicate-uid.vcf").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let f = &v.as_array().unwrap()[0];
    assert_eq!(f["rule"], "duplicate-uid");
    assert_eq!(f["severity"], "warning");
    assert_eq!(f["line"], 8);
    assert_eq!(f["context"], "Second Person");
    assert_eq!(f["fixable"], false);
}

#[test]
fn fix_writes_copy_and_keeps_input() {
    let dir = scratch("fix-copy");
    let input = fixture("geo.ics");
    let before = std::fs::read(&input).unwrap();
    let dest = dir.join("out.ics");
    let out = pimlint(&[
        "--fix",
        "-o",
        dest.to_str().unwrap(),
        input.to_str().unwrap(),
    ]);
    // Two GEO values cannot be fixed, so the run still fails.
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(std::fs::read(&input).unwrap(), before);
    let fixed = std::fs::read_to_string(&dest).unwrap();
    assert!(fixed.contains("GEO:52.36;4.88"));
    let again = pimlint(&[dest.to_str().unwrap()]);
    let text = String::from_utf8(again.stdout).unwrap();
    assert_eq!(text.matches("geo-not-float").count(), 2);
}

#[test]
fn fix_into_directory_and_exit_zero_when_all_fixed() {
    let dir = scratch("fix-dir");
    let input = fixture("photo-empty.vcf");
    let out = pimlint(&[
        "--fix",
        "-o",
        &format!("{}/", dir.display()),
        input.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("[fixed]"));
    assert!(dir.join("photo-empty.vcf").exists());
}

#[test]
fn fix_without_findings_is_byte_identical() {
    let dir = scratch("fix-identical");
    for name in ["clean.vcf", "clean.ics", "attach.ics"] {
        let input = fixture(name);
        let out = pimlint(&[
            "--fix",
            "-o",
            dir.to_str().unwrap(),
            input.to_str().unwrap(),
        ]);
        assert!(out.status.success() || name == "attach.ics");
        assert_eq!(
            std::fs::read(dir.join(name)).unwrap(),
            std::fs::read(&input).unwrap(),
            "{name}"
        );
    }
}

#[test]
fn in_place_rewrites_input() {
    let dir = scratch("fix-in-place");
    let file = dir.join("geo.ics");
    std::fs::copy(fixture("geo.ics"), &file).unwrap();
    pimlint(&["--fix", "--in-place", file.to_str().unwrap()]);
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("GEO:53.54;10\n")
    );
}

#[test]
fn fix_needs_a_destination() {
    let out = pimlint(&["--fix", fixture("geo.ics").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn max_object_size_option() {
    let out = pimlint(&[
        "--max-object-size",
        "100",
        fixture("clean.ics").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("too-large"));
    let out = pimlint(&[
        "--max-object-size",
        "1K",
        fixture("clean.ics").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn reads_standard_input() {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_pimlint"))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let data = std::fs::read(fixture("missing.vcf")).unwrap();
    child.stdin.take().unwrap().write_all(&data).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("<stdin>:"));
}

#[test]
fn quiet_hides_info_and_summary() {
    let out = pimlint(&["-q", fixture("categories.ics").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
}

#[test]
fn completions_and_man_page() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let out = pimlint(&["completions", shell]);
        assert_eq!(out.status.code(), Some(0), "{shell}");
        assert!(!out.stdout.is_empty(), "{shell}");
    }
    let man = pimlint(&["man"]);
    assert!(String::from_utf8_lossy(&man.stdout).contains(".TH pimlint"));
}

#[test]
fn colour_only_when_asked() {
    let f = fixture("geo.ics");
    let plain = pimlint(&[f.to_str().unwrap()]);
    assert!(!String::from_utf8_lossy(&plain.stdout).contains('\x1b'));
    let coloured = pimlint(&["--color", "always", f.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&coloured.stdout).contains('\x1b'));
}
