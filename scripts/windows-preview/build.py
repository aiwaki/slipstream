#!/usr/bin/env python3
"""Package the two already-built Windows clients for local, per-user testing."""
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

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ADAPTER = ROOT / "crates" / "slipstream-windows-adapter"
ARCHES = {"arm64": ("aarch64", 0xAA64), "x64": ("x86_64", 0x8664)}
CLIENTS = ("slipstream-windows-preview.exe", "slipstream-windows-status.exe")


def check_client(path: Path, machine: int) -> None:
    """Reject a stale build for the other platform or a non-executable input."""
    with path.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            raise ValueError(f"missing DOS header in {path.name}")
        stream.seek(struct.unpack_from("<I", dos, 60)[0])
        pe = stream.read(26)
    if len(pe) != 26 or pe[:4] != b"PE\0\0":
        raise ValueError(f"missing PE header in {path.name}")
    cpu, flags, magic = struct.unpack_from("<H16xHH", pe, 4)
    if cpu != machine or magic != 0x20B or flags & 0x2002 != 0x0002:
        raise ValueError(f"expected a PE32+ client for machine {machine:#06x} in {path.name}")


def build(arch: str, out_dir: Path) -> Path:
    cpu, machine = ARCHES[arch]
    release = ADAPTER / "target" / f"{cpu}-pc-windows-msvc" / "release"
    version = tomllib.loads((ADAPTER / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"expected a numeric Windows version, got {version!r}")

    out_dir.mkdir(exist_ok=True, parents=True)
    output = out_dir / f"Slipstream-Browser-Preview-{arch}-setup.exe"
    # Keep host paths out of the NSIS script and never publish a partial compile.
    with tempfile.TemporaryDirectory(prefix=".nsis-", dir=out_dir) as tmp:
        stage = Path(tmp)
        for name in CLIENTS:
            shutil.copyfile(release / name, stage / name)
            check_client(stage / name, machine)
        shutil.copyfile(ROOT / "app-tauri/src-tauri/icons/icon.ico", stage / "icon.ico")
        shutil.copyfile(HERE / "preview.nsi", stage / "preview.nsi")
        prefix = "/" if os.name == "nt" else "-"
        options = ["NOCONFIG", "WX", "V2", f"DARCH={arch}", f"DVERSION={version}", "INPUTCHARSET"]
        subprocess.run(
            ["makensis", *(prefix + opt for opt in options), "UTF8", "preview.nsi"],
            cwd=stage,
            check=True,
        )
        (stage / output.name).replace(output)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=ARCHES, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        output = build(args.arch, args.out_dir.resolve())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Packaging failed: {exc}\n")
    print(f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {output}")


if __name__ == "__main__":
    main()
