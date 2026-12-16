#!/usr/bin/env python3
"""Build a private, per-user x64 desktop installer from local inputs."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib

from build import ADAPTER, ARCHES, CLIENTS, HERE, ROOT, check_client
from build_system import CLIENT as SYSTEM, wintun_files

TRAY = "slipstream-windows-desktop.exe"
PREVIEW = CLIENTS[0]
OUTPUT = "Slipstream-Desktop-Private-x64-setup.exe"
# The desktop build reuses the media-enabled clients. Package no optional
# driver, trial launcher, Geph client/configuration or adjacent build output.
COMPONENTS = {
    SYSTEM: (3, b"SLIPSTREAM_DESKTOP_SYSTEM_V3"),
    PREVIEW: (2, b"SLIPSTREAM_DESKTOP_CLIENT_V1"),
    TRAY: (2, b"SLIPSTREAM_DESKTOP_X64_V3"),
}
NOTICES = {
    "SLIPSTREAM-LICENSE.txt": ROOT / "LICENSE",
    "THIRD_PARTY_NOTICES.md": ROOT / "THIRD_PARTY_NOTICES.md",
    "zapret-LICENSE.txt": ADAPTER / "src/bin/system/media_engine/zapret-LICENSE.txt",
}


def stage_files(bin_dir: Path, wintun: Path, stage: Path) -> None:
    cpu, machine = ARCHES["x64"]
    hashes = {}
    for name, (subsystem, marker) in COMPONENTS.items():
        src = bin_dir / name
        if not src.is_file() or src.is_symlink():
            raise ValueError(f"Expected a regular file for {name}")
        # Validate the snapshot being passed to NSIS, including its PE subsystem.
        target = stage / name
        shutil.copyfile(src, target)
        check_client(target, machine)
        data = target.read_bytes()
        offset = struct.unpack_from("<I", data, 60)[0] + 24 + 68
        if data[offset:offset + 2] != struct.pack("<H", subsystem) or marker not in data:
            raise ValueError(f"Expected the private x64 desktop build of {name}")
        if b"SLIPSTREAM_INTERNAL_PACKET_CHECK_V1" in data:
            raise ValueError(f"Rebuild {name} without packet-check")
        hashes[name] = hashlib.sha256(data).hexdigest().encode("ascii")
    tray = (stage / TRAY).read_bytes()
    if any(hashes[name] not in tray for name in (SYSTEM, PREVIEW)):
        raise ValueError("Desktop launcher SHA-256 pins do not match both clients")

    for name, data in wintun_files(wintun, cpu, machine).items():
        (stage / name).write_bytes(data)
    for name, path in NOTICES.items():
        shutil.copyfile(path, stage / name)


def build(bin_dir: Path, wintun: Path, out: Path) -> Path:
    version = tomllib.loads((ADAPTER / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Expected a numeric Windows version, got {version!r}")
    out.mkdir(parents=True, exist_ok=True)
    output = out / OUTPUT
    with tempfile.TemporaryDirectory(prefix=".desktop-", dir=out) as tmp:
        stage = Path(tmp)
        stage_files(bin_dir, wintun, stage)
        shutil.copyfile(ROOT / "app-tauri/src-tauri/icons/icon.ico", stage / "icon.ico")
        shutil.copyfile(HERE / "desktop.nsi", stage / "desktop.nsi")
        prefix = "/" if os.name == "nt" else "-"
        options = ["NOCONFIG", "WX", "V2", f"DVERSION={version}", "INPUTCHARSET"]
        subprocess.run(["makensis", *(prefix + opt for opt in options), "UTF8", "desktop.nsi"],
                       cwd=stage, check=True)
        (stage / OUTPUT).replace(output)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("--bin-dir", "--wintun", "--out"):
        parser.add_argument(name, required=True, type=Path)
    args = parser.parse_args()
    output = build(args.bin_dir, args.wintun, args.out)
    print(f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {output}")


if __name__ == "__main__":
    main()
