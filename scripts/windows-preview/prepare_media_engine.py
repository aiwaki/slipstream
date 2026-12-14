#!/usr/bin/env python3
"""Prepare a private x64 media-engine directory from local inputs, offline."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import io
from pathlib import Path
import zipfile

from build import ARCHES, check_client
from build_system import CLIENT, wintun_files

# https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip
WINDIVERT_LENGTH = 405137
WINDIVERT_SHA256 = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
ENGINE_MARKER = b"SLIPSTREAM_INTERNAL_MEDIA_ENGINE_V1"
LAB_MARKERS = ("SLIPSTREAM_INTERNAL_PACKET_CHECK_V1", "-discord-packets", "winws.exe", "winws2.exe")


def driver_files(path: Path) -> dict[str, bytes]:
    with path.open("rb") as stream:
        raw = stream.read(WINDIVERT_LENGTH + 1)
    if len(raw) != WINDIVERT_LENGTH or hashlib.sha256(raw).hexdigest() != WINDIVERT_SHA256:
        raise ValueError("WinDivert archive length or SHA-256 mismatch")
    files = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for member in ("x64/WinDivert.dll", "x64/WinDivert64.sys", "LICENSE"):
            source = "WinDivert-2.2.2-A/" + member
            if archive.namelist().count(source) != 1:
                raise ValueError(f"Missing or duplicate entry: {source}")
            files["media-driver/" + Path(member).name] = archive.read(source)
    return files


def prepare(exe: Path, wintun: Path, windivert: Path, out: Path) -> None:
    cpu, machine = ARCHES["x64"]
    client = exe.read_bytes()
    if ENGINE_MARKER not in client or exe.name.lower() in ("winws.exe", "winws2.exe"):
        raise ValueError("Expected a private media-engine client")
    folded = client.lower()
    for marker in LAB_MARKERS:
        if any(marker.lower().encode(codec) in folded for codec in ("ascii", "utf-16-le")):
            raise ValueError(f"Unexpected lab dependency: {marker}")

    files = driver_files(windivert)
    files.update(wintun_files(wintun, cpu, machine))
    with ExitStack() as cleanup:
        out.mkdir(mode=0o700)
        cleanup.callback(out.rmdir)
        driver = out / "media-driver"
        driver.mkdir(mode=0o700)
        cleanup.callback(driver.rmdir)
        for name, data in {CLIENT: client, **files}.items():
            path = out / name
            with path.open("xb") as stream:
                cleanup.callback(path.unlink)
                stream.write(data)
            if name == CLIENT:
                check_client(path, machine)
        cleanup.pop_all()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--exe", "--wintun", "--windivert", "--out"):
        parser.add_argument(option, type=Path, required=True)
    args = parser.parse_args()
    try:
        prepare(args.exe, args.wintun, args.windivert, args.out)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"Preparation failed: {exc}\n")


if __name__ == "__main__":
    main()
