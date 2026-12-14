// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

use anstream::{ColorChoice, println};
use anstyle::{AnsiColor, Style};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use pimlint::{Options, Severity, lint};
use serde::Serialize;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const GREEN: Style = Style::new()
    .bold()
    .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Green)));
const SEVERITY_STYLES: [Style; 3] = [
    Style::new()
        .bold()
        .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Cyan))),
    Style::new()
        .bold()
        .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Yellow))),
    Style::new()
        .bold()
        .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Red))),
];

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Human,
    Json,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Color {
    Auto,
    Always,
    Never,
}

/// Lint vCard (.vcf) and iCalendar (.ics) exports for data that a server or
/// client drops, refuses or misreads during a migration.
#[derive(Parser)]
#[command(
    version,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    after_help = "\
Examples:
  pimlint contacts.vcf calendar.ics          Check files
  pimlint --fix -o fixed/ *.vcf *.ics        Write repaired copies to fixed/
  cat contacts.vcf | pimlint -               Read from standard input
  pimlint completions bash > pimlint.bash    Shell completions

Exit status: 0 clean (or info only), 1 errors or warnings, 2 usage or I/O error."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Files to check ('-' reads standard input).
    #[arg(required = true, value_name = "FILE", value_hint = clap::ValueHint::FilePath)]
    files: Vec<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value = "human", value_name = "FORMAT")]
    format: Format,
    /// When to use colour.
    #[arg(long, value_enum, default_value = "auto", value_name = "WHEN")]
    color: Color,
    /// Hide info findings and the summary line.
    #[arg(short, long)]
    quiet: bool,
    /// Write a repaired copy (needs --output or --in-place).
    #[arg(long, help_heading = "Repair")]
    fix: bool,
    /// Output file, or a directory for one repaired copy per input.
    #[arg(
        short,
        long,
        requires = "fix",
        value_name = "OUT",
        value_hint = clap::ValueHint::AnyPath,
        help_heading = "Repair"
    )]
    output: Option<PathBuf>,
    /// Overwrite the input files with the repaired copy.
    #[arg(
        long,
        requires = "fix",
        conflicts_with = "output",
        help_heading = "Repair"
    )]
    in_place: bool,
    /// Let --fix remove PHOTO properties that point to local files.
    #[arg(long, help_heading = "Repair")]
    drop_dead_photos: bool,
    /// Largest object a server accepts (suffix K or M for KiB or MiB).
    #[arg(long, default_value = "512K", value_parser = parse_size, value_name = "SIZE")]
    max_object_size: usize,
}

#[derive(Subcommand)]
enum Command {
    /// Print a shell completion script to standard output.
    Completions {
        /// Shell to generate the script for.
        shell: Shell,
    },
    /// Print the manual page (roff) to standard output.
    Man,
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

fn run_command(cmd: Command) -> std::io::Result<()> {
    let mut app = Cli::command();
    let mut out = std::io::stdout().lock();
    match cmd {
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut app, "pimlint", &mut out)
        }
        Command::Man => clap_mangen::Man::new(app).render(&mut out)?,
    }
    out.flush()
}

fn read_input(path: &Path) -> std::io::Result<Vec<u8>> {
    if path.as_os_str() == "-" {
        let mut buf = Vec::new();
        std::io::stdin().lock().read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        std::fs::read(path)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(cmd) = cli.command {
        return match run_command(cmd) {
            Ok(()) => ExitCode::SUCCESS,
            // A closed pipe (`pimlint man | head`) is not an error.
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("pimlint: {e}");
                ExitCode::from(2)
            }
        };
    }
    match cli.color {
        Color::Auto => {}
        Color::Always => ColorChoice::Always.write_global(),
        Color::Never => ColorChoice::Never.write_global(),
    }
    if cli.in_place && cli.files.iter().any(|f| f.as_os_str() == "-") {
        eprintln!("pimlint: --in-place cannot rewrite standard input; use --output");
        return ExitCode::from(2);
    }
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
    let mut fixable_left = 0;
    for path in &cli.files {
        let src = match read_input(path) {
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
        let name = if path.as_os_str() == "-" {
            "<stdin>".to_string()
        } else {
            path.display().to_string()
        };
        for f in &report.findings {
            let fixed = cli.fix && f.fixable();
            counts[f.severity as usize] += 1;
            failing |= f.severity >= Severity::Warning && !fixed;
            fixable_left += usize::from(f.fixable() && !fixed);
            if cli.quiet && f.severity == Severity::Info && cli.format == Format::Human {
                continue;
            }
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
                (true, _) => format!(" {GREEN}[fixed]{GREEN:#}"),
                (false, true) => format!(" {DIM}[fixable]{DIM:#}"),
                _ => String::new(),
            };
            let sev = SEVERITY_STYLES[f.severity as usize];
            println!(
                "{BOLD}{name}:{}:{BOLD:#} {sev}{}{sev:#} {BOLD}{}{BOLD:#}: {}{DIM}{ctx}{DIM:#}{tag}",
                f.line,
                f.severity.as_str(),
                f.rule,
                f.message
            );
        }
    }
    match cli.format {
        Format::Json => println!("{}", serde_json::Value::Array(json)),
        Format::Human if cli.quiet => {}
        Format::Human => println!(
            "{} errors, {} warnings, {} infos",
            counts[2], counts[1], counts[0]
        ),
    }
    if fixable_left > 0 && cli.format == Format::Human && !cli.quiet {
        eprintln!(
            "pimlint: {fixable_left} finding{} can be repaired: add --fix with --output OUT or --in-place",
            if fixable_left == 1 { "" } else { "s" }
        );
    }
    if failing {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
