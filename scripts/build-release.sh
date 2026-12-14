#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build one release archive for TARGET into DIST_DIR (default: ./dist).
#
#   scripts/build-release.sh x86_64-unknown-linux-musl
#
# Run from a clean checkout. The result does not depend on the checkout path,
# the user name, the time of the build or the host's C library, so the same
# commit gives the same bytes anywhere (verified for the Linux musl targets).
set -euo pipefail

target=${1:?usage: build-release.sh TARGET [DIST_DIR]}
dist=${2:-dist}
cd "$(dirname "$0")/.."
root=$PWD
mkdir -p "$dist"
dist=$(cd "$dist" && pwd)

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export CARGO_INCREMENTAL=0
export TZ=UTC LC_ALL=C

cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
flags="--remap-path-prefix=$root=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup"
case $target in
  *-windows-msvc) flags="$flags -C link-arg=/Brepro" ;;
esac
export RUSTFLAGS="$flags"

rustup target add "$target" >/dev/null 2>&1 || true
cargo build --release --locked --target "$target"

exe=pimlint
[[ $target == *windows* ]] && exe=pimlint.exe
bin=target/$target/release/$exe

name=pimlint-$version-$target
stage=$(mktemp -d)/$name
mkdir -p "$stage/completions" "$stage/man"
cp "$bin" LICENSE README.md "$stage/"
cp assets/logo.svg "$stage/"

# Completions and the man page come from the binary itself. A binary that
# cannot run on this host (cross build) falls back to a host build of the CLI.
gen=$bin
if ! "$gen" --version >/dev/null 2>&1; then
  cargo build --release --locked
  gen=target/release/$exe
fi
for sh in bash zsh fish elvish powershell; do
  case $sh in
    bash) f=pimlint.bash ;; zsh) f=_pimlint ;; fish) f=pimlint.fish ;;
    elvish) f=pimlint.elv ;; powershell) f=_pimlint.ps1 ;;
  esac
  "$gen" completions "$sh" > "$stage/completions/$f"
done
"$gen" man > "$stage/man/pimlint.1"

py=$(command -v python3 || command -v python)
ext=tar.gz
[[ $target == *windows* ]] && ext=zip
"$py" scripts/package.py "$stage" "$dist/$name.$ext" "$SOURCE_DATE_EPOCH"
echo "$dist/$name.$ext"
