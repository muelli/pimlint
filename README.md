<!--
SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<p align="center"><img src="assets/logo.svg" alt="pimlint logo" width="96"></p>

# pimlint

pimlint checks vCard (`.vcf`) and iCalendar (`.ics`) exports before a migration.
It finds data that a server or client drops, refuses or misreads.
Examples of servers are Stalwart, other CardDAV and CalDAV servers, and JMAP servers.

pimlint reads each file the way a server sees it:

- Each vCard is one object.
- In an iCalendar file, all components with the same UID are one object.
  This includes the master and its RECURRENCE-ID overrides.
  The object also includes the VTIMEZONE components that it refers to.

## Install

From crates.io:

```sh
cargo install pimlint
```

Or download a binary archive for Linux (static musl, x86-64 and arm64), macOS or Windows from the
[releases page](https://github.com/muelli/pimlint/releases).
To build from source:

```sh
cargo build --release
```

The program is `target/release/pimlint`.

### Shell completions and man page

pimlint prints its own completion scripts and manual page:

```sh
pimlint completions bash > ~/.local/share/bash-completion/completions/pimlint
pimlint completions zsh > ~/.zfunc/_pimlint          # zsh: ~/.zfunc must be in $fpath
pimlint completions fish > ~/.config/fish/completions/pimlint.fish
pimlint man > ~/.local/share/man/man1/pimlint.1
```

`elvish` and `powershell` are also supported.
The release archives contain these files in `completions/` and `man/`.

### Verify a download

Each release file has a [cosign](https://github.com/sigstore/cosign) bundle (`.sigstore.json`) from keyless signing in the release workflow.
`SHA256SUMS` lists all archives and is signed too.

```sh
cosign verify-blob \
  --bundle pimlint-0.1.0-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/muelli/pimlint/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  pimlint-0.1.0-x86_64-unknown-linux-musl.tar.gz
```

GitHub build provenance is also available: `gh attestation verify FILE --repo muelli/pimlint`.

### Reproducible builds

The Linux archives are byte-for-byte reproducible.
The toolchain is pinned in `rust-toolchain.toml`, dependencies in `Cargo.lock`, and build paths are remapped.
The release workflow builds them twice, in different directories on different runners, and stops if the hashes differ.
To check a release yourself, from a clean checkout of the tag:

```sh
scripts/build-release.sh x86_64-unknown-linux-musl dist
sha256sum dist/*.tar.gz   # compare with SHA256SUMS
```

The macOS and Windows archives are built the same way but are not verified to be reproducible.

## Run

```sh
pimlint contacts.vcf calendar.ics
```

pimlint writes one line for each finding:

```text
calendar.ics:118: error geo-not-float: GEO "52,36;4,88" is not two decimal numbers "lat;lon"; ... (2019-05-04 Trip) [fixable]
```

The line has the file, the line number, the severity, the rule ID and a message.
The text in parentheses is the contact name (FN) or the event date and SUMMARY.

Options:

| Option | Effect |
| --- | --- |
| `-` | Read standard input. With `--fix`, use `--output`. |
| `--format json` | Write all findings as one JSON array. |
| `-q`, `--quiet` | Hide info findings and the summary line. |
| `--color auto\|always\|never` | Colour the output. The default is `auto`: only on a terminal, and not if `NO_COLOR` is set. |
| `--max-object-size N` | Set the object size limit. The default is `512K` (Stalwart's default). Use the suffix `K` or `M` for KiB or MiB. |
| `--fix -o OUT` | Write a repaired copy to `OUT`. If `OUT` is a directory, each input file goes into it with the same name. |
| `--fix --in-place` | Repair the input files. |
| `--drop-dead-photos` | With `--fix`, also remove photos that point to local files. |

When findings can be repaired, pimlint says so on standard error.
The exit code is 0 if there are only info findings or no findings.
The exit code is 1 if there is an error or a warning.
With `--fix`, findings that pimlint repaired do not count.
The exit code is 2 for a usage error or a file that pimlint cannot read or write.

## Rules

| Rule ID | Format | Severity | What it finds | `--fix` |
| --- | --- | --- | --- | --- |
| `duplicate-uid` | both | warning | Two objects use the same UID. A server refuses the second one. In iCalendar, a master with its RECURRENCE-ID overrides is not a duplicate. | no |
| `missing-uid` | both | warning | A card, event, task or journal has no UID. | no |
| `missing-fn` | vCard | warning | A card has no FN (formatted name). | no |
| `missing-dtstamp` | iCalendar | warning | An event, task, journal or free/busy component has no DTSTAMP. | no |
| `photo-empty` | vCard | warning | `PHOTO:` has an empty value. | removes the property |
| `photo-local-file` | vCard | warning | PHOTO is a `file:` URI. The file does not exist on other devices. | removes the property, only with `--drop-dead-photos` |
| `photo-unknown-type` | vCard | info | An inline photo has no image type, or an `X-` type. A vCard 4 server then sends a `data:` URI with no media type. | sets the type from the image data (JPEG, PNG, GIF, WebP) |
| `photo-bad-base64` | vCard | error | The inline photo data is not valid base64. | no |
| `too-large` | both | warning | An object is larger than `--max-object-size`. | no |
| `geo-not-float` | iCalendar | error | GEO is not two decimal numbers. | changes decimal commas to points (see below) |
| `inline-attachment` | iCalendar | info | `ATTACH;VALUE=BINARY`. The message gives the decoded size. | no |
| `tzoffset-seconds` | iCalendar | info | TZOFFSETFROM or TZOFFSETTO has seconds, for example `+013536`. Some servers drop the seconds. | no |
| `trailing-whitespace` | iCalendar | info | A CATEGORIES value has whitespace at the start or the end. | no |
| `syntax` | both | error | pimlint cannot parse a line, or BEGIN and END do not match. | no |

## What --fix changes

pimlint only repairs cases where the correct result is clear.
It changes only the lines of the repaired properties.
All other bytes stay the same, including line endings and line folding.
A file with no fixable finding comes out byte-identical.
pimlint does not change the input file unless you give `--in-place`.

The repairs are:

- `photo-empty`: pimlint removes the empty PHOTO property.
- `photo-local-file`: pimlint removes the PHOTO property, but only with `--drop-dead-photos`.
- `photo-unknown-type`: pimlint reads the first bytes of the image to find the format.
  For an inline photo with `ENCODING=b`, it sets `TYPE=JPEG`, `TYPE=PNG`, `TYPE=GIF` or `TYPE=WEBP`.
  For a `data:` URI, it sets the media type, for example `data:image/jpeg;base64,`.
  If the data is not a known image format, pimlint does not change it.
- `geo-not-float`: some programs write GEO with decimal commas, for example `52,36;4,88`.
  pimlint changes this to `52.36;4.88`.
  It does this only if each number has the form `123` or `123,45`, and if the result is a valid position
  (latitude -90 to 90, longitude -180 to 180).

## Releasing

1. Change `version` in `Cargo.toml`, run `cargo test`, commit.
2. `git tag v0.2.0 && git push origin main v0.2.0`.
   The `release` workflow builds, verifies, signs and publishes the archives, then publishes the crate to crates.io.

The crate is published with [trusted publishing](https://crates.io/docs/trusted-publishing), so no token is stored.
One-time setup: publish the first version by hand with `cargo publish`.
Then add a trusted publisher in the crate's settings on crates.io:
repository `muelli/pimlint`, workflow `release.yml`, environment `crates-io`.
In the GitHub repository, create the environment `crates-io` (Settings, Environments).
You can require a reviewer there for a manual approval before each publish.

## Licence

pimlint is free software under the GNU Affero General Public License, version 3 or later.
See `LICENSE`.
