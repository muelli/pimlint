// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

use clap::{Parser, ValueEnum};
use pimlint::{Options, Severity, lint};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Human,
    Json,
}

/// Lint vCard (.vcf) and iCalendar (.ics) exports for data that a server or
/// client drops, refuses or misreads during a migration.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Files to check.
    #[arg(required = true)]
    files: Vec<PathBuf>,
    #[arg(long, value_enum, default_value = "human")]
    format: Format,
    /// Write a repaired copy (needs --output or --in-place).
    #[arg(long)]
    fix: bool,
    /// Output file, or a directory for one repaired copy per input.
    #[arg(short, long, requires = "fix")]
    output: Option<PathBuf>,
    /// Overwrite the input files with the repaired copy.
    #[arg(long, requires = "fix", conflicts_with = "output")]
    in_place: bool,
    /// Let --fix remove PHOTO properties that point to local files.
    #[arg(long)]
    drop_dead_photos: bool,
    /// Largest object a server accepts, in bytes (suffix K or M for KiB or MiB).
    #[arg(long, default_value = "512K", value_parser = parse_size)]
    max_object_size: usize,
}

fn parse_size(s: &str) -> Result<usize, String> {
    let (num, mult) = match s.chars().last() {
        Some('k' | 'K') => (&s[..s.len() - 1], 1024),
        Some('m' | 'M') => (&s[..s.len() - 1], 1024 * 1024),
        _ => (s, 1),
    };
    num.parse::<usize>()
        .map(|n| n * mult)
        .map_err(|e| format!("{s:?}: {e}"))
}

#[derive(Serialize)]
struct JsonFinding<'a> {
    file: &'a str,
    #[serde(flatten)]
    finding: &'a pimlint::Finding,
    fixable: bool,
    fixed: bool,
}

fn is_dir_arg(o: &Path) -> bool {
    o.is_dir() || o.as_os_str().to_string_lossy().ends_with('/')
}

fn out_path(cli: &Cli, input: &Path) -> Option<PathBuf> {
    if cli.in_place {
        return Some(input.to_path_buf());
    }
    let o = cli.output.as_ref()?;
    if is_dir_arg(o) {
        Some(o.join(input.file_name()?))
    } else {
        Some(o.clone())
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".pimlint-tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.fix && cli.output.is_none() && !cli.in_place {
        eprintln!("pimlint: --fix needs --output or --in-place");
        return ExitCode::from(2);
    }
    if cli
        .output
        .as_deref()
        .is_some_and(|o| cli.files.len() > 1 && !is_dir_arg(o))
    {
        eprintln!("pimlint: with several input files, --output must be a directory");
        return ExitCode::from(2);
    }
    let opts = Options {
        max_object_size: cli.max_object_size,
        drop_dead_photos: cli.drop_dead_photos,
    };
    let mut json = Vec::new();
    let mut counts = [0usize; 3];
    let mut failing = false;
    for path in &cli.files {
        let src = match std::fs::read(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("pimlint: {}: {e}", path.display());
                return ExitCode::from(2);
            }
        };
        let report = lint(src, &opts);
        if let Some(dest) = out_path(&cli, path) {
            let fixed = report.fixed();
            let unchanged = cli.in_place && fixed == report.doc.src;
            if !unchanged && let Err(e) = write_atomic(&dest, &fixed) {
                eprintln!("pimlint: {}: {e}", dest.display());
                return ExitCode::from(2);
            }
        }
        let name = path.display().to_string();
        for f in &report.findings {
            let fixed = cli.fix && f.fixable();
            counts[f.severity as usize] += 1;
            failing |= f.severity >= Severity::Warning && !fixed;
            if cli.format == Format::Json {
                let j = JsonFinding {
                    file: &name,
                    finding: f,
                    fixable: f.fixable(),
                    fixed,
                };
                json.push(serde_json::to_value(j).expect("finding serialises"));
                continue;
            }
            let ctx = f
                .context
                .as_ref()
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            let tag = match (fixed, f.fixable()) {
                (true, _) => " [fixed]",
                (false, true) => " [fixable]",
                _ => "",
            };
            println!(
                "{name}:{}: {} {}: {}{ctx}{tag}",
                f.line,
                f.severity.as_str(),
                f.rule,
                f.message
            );
        }
    }
    match cli.format {
        Format::Json => println!("{}", serde_json::Value::Array(json)),
        Format::Human => println!(
            "{} errors, {} warnings, {} infos",
            counts[2], counts[1], counts[0]
        ),
    }
    if failing {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
