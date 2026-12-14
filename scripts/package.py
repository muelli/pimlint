#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pack a directory into a byte-for-byte deterministic .tar.gz or .zip.

usage: package.py STAGE_DIR OUTPUT SOURCE_DATE_EPOCH

Entries are sorted, owned by root, have normalised modes and a fixed mtime.
"""
import gzip, io, os, sys, tarfile, zipfile, time

stage, out, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
top = os.path.basename(os.path.normpath(stage))


def files():
    for root, dirs, names in os.walk(stage):
        dirs.sort()
        for n in sorted(names):
            path = os.path.join(root, n)
            yield path, os.path.join(top, os.path.relpath(path, stage)).replace(os.sep, "/")


def mode(path):
    return 0o755 if os.access(path, os.X_OK) and not path.endswith((".svg", ".md")) and "completions" not in path else 0o644


if out.endswith(".zip"):
    date = time.gmtime(epoch)[:6]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path, arc in files():
            info = zipfile.ZipInfo(arc, date)
            info.external_attr = (0o100000 | mode(path)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(path, "rb") as f:
                z.writestr(info, f.read())
else:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        for path, arc in files():
            info = tarfile.TarInfo(arc)
            info.size = os.path.getsize(path)
            info.mtime = epoch
            info.mode = mode(path)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with open(path, "rb") as f:
                t.addfile(info, f)
    with open(out, "wb") as raw, gzip.GzipFile("", "wb", 9, raw, mtime=0) as gz:
        gz.write(buf.getvalue())
