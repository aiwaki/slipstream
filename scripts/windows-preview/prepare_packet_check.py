#!/usr/bin/env python3
"""Prepare five local x64 diagnostic files from two pinned ZIPs, offline."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import io
from pathlib import Path
import zipfile

UPSTREAM_SHA256 = "2d8eef31e4966f32cd25b1ca361b0faa8f3c10cbaa514b8d0b6d82986784dfe7"
REFERENCE_SHA256 = "deb924716c988aff946b12139945a721c2c6db77def61c312508bea88295bfe5"
X64 = "zapret-v72.9/binaries/windows-x86_64/"
SHARED = ("WinDivert64.sys", "WinDivert.dll", "winws.exe", "cygwin1.dll")
PATTERN = "tls_clienthello_max_ru.bin"


def snapshot(path: Path, expected: str) -> io.BytesIO:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch: {path}")
    return io.BytesIO(raw)


def member(archive: zipfile.ZipFile, path: str) -> bytes:
    if archive.namelist().count(path) != 1:
        raise ValueError(f"Missing or duplicate entry: {path}")
    return archive.read(path)


def prepare(upstream: Path, reference: Path, out_dir: Path) -> None:
    # Verify both snapshots before opening either ZIP. Never reopen the paths.
    source = snapshot(upstream, UPSTREAM_SHA256)
    reference_data = snapshot(reference, REFERENCE_SHA256)
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(reference_data) as ref:
        files = {}
        for name in SHARED:
            data = member(src, X64 + name)
            if data != member(ref, "bin/" + name):
                raise ValueError(f"Upstream and Flowseal 1.9.6 differ: {name}")
            files[name] = data
        files[PATTERN] = member(ref, "bin/" + PATTERN)

    with ExitStack() as cleanup:
        out_dir.mkdir(mode=0o700)
        cleanup.callback(out_dir.rmdir)
        for name, data in files.items():
            path = out_dir / name
            with path.open("xb") as output:
                cleanup.callback(path.unlink)
                output.write(data)
        cleanup.pop_all()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        prepare(args.upstream, args.reference, args.out_dir)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"Preparation failed: {exc}\n")


if __name__ == "__main__":
    main()
