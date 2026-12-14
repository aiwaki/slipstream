"""Offline system package checks. No executable or DLL is ever loaded."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_system as package


def pe(machine: int, dll: bool = False) -> bytes:
    return b"MZ" + bytes(58) + struct.pack(
        "<I4sH16xHH", 64, b"PE\0\0", machine, 0x2002 if dll else 2, 0x20B
    )


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SystemPackageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "SOURCE.json"
        self.archive = self.root / "input.zip"
        self.out = self.root / "out"
        self.pins = json.loads(package.SOURCE.read_bytes())
        self.enterContext(patch.multiple(package, SOURCE=self.source, ADAPTER=self.root))
        self.clients = {}
        self.dlls = {}
        for arch, (cpu, machine) in package.ARCHES.items():
            release = self.root / "target" / f"{cpu}-pc-windows-msvc" / "release"
            release.mkdir(parents=True)
            self.clients[arch] = release / package.CLIENT
            self.clients[arch].write_bytes(pe(machine))
            self.dlls[cpu] = pe(machine, True)
        self.make_fixture()

    def make_fixture(self):
        with zipfile.ZipFile(self.archive, "w") as z:
            for cpu, data in self.dlls.items():
                dll = self.pins["architectures"][cpu]
                dll.update(length=len(data), sha256=sha(data))
                z.writestr(dll["path"], data)
            self.pins["license"]["sha256"] = sha(b"license\r\n")
            z.writestr(self.pins["license"]["path"], b"license\r\n")
        raw = self.archive.read_bytes()
        self.pins.update(archive_length=len(raw), archive_sha256=sha(raw))
        self.source.write_text(json.dumps(self.pins), encoding="utf-8")

    def test_root_files_exact_bytes_and_no_launchers(self):
        for arch, (cpu, _) in package.ARCHES.items():
            path = package.build(arch, self.out, self.archive)
            with zipfile.ZipFile(path) as z:
                self.assertCountEqual(z.namelist(), [
                    package.ARCHIVE, "wintun.dll", "LICENSE.txt", "README.txt", package.CLIENT,
                ])
                self.assertEqual(z.read(package.ARCHIVE), self.archive.read_bytes())
                self.assertEqual(z.read("wintun.dll"), self.dlls[cpu])
                self.assertEqual(z.read("LICENSE.txt"), b"license\r\n")
                self.assertEqual(z.read(package.CLIENT), self.clients[arch].read_bytes())
                guide = z.read("README.txt").decode("utf-8-sig")
                self.assertEqual(guide.count("--save-discord-media "), 2)
                self.assertEqual(guide.count("--check-discord-media"), 2)
                self.assertEqual(guide.count("--compare-discord-media"), 2)
                self.assertEqual(guide.count("--ab"), 2)
                self.assertEqual(guide.count("--ba"), 2)
                self.assertEqual(guide.count("--both-orders"), 2)
                self.assertNotIn("--abc", guide)
                self.assertNotIn("--cba", guide)
                for word in ("Проверка", "English", "--check", "--start", "--trial 90", "Ctrl+C"):
                    self.assertIn(word, guide)

    def test_rejects_packet_check_without_replacing_normal_x64_package(self):
        client = self.clients["x64"]
        normal = client.read_bytes() + b"--check-discord-media"
        client.write_bytes(normal)
        output = package.build("x64", self.out, self.archive)
        before = output.read_bytes()
        with zipfile.ZipFile(output) as z:
            self.assertEqual(z.read(package.CLIENT), normal)

        for marker in (
            b"SLIPSTREAM_INTERNAL_PACKET_CHECK_V1",
            b"--check-discord-packets",
            b"-discord-packets--check-discord-",
            b"WinDivert.dll",
            b"WinDivert64.sys",
            b"--check-driver-conflicts",
            b"winws.exe",
            b"WinWS2.EXE",
            "WinWs.exe".encode("utf-16-le"),
            "WINDIVERT.dll".encode("utf-16-le"),
        ):
            with self.subTest(marker=marker):
                client.write_bytes(normal + marker)
                with self.assertRaisesRegex(ValueError, "packet-check"):
                    package.build("x64", self.out, self.archive)
                self.assertEqual(output.read_bytes(), before)
                self.assertEqual(list(self.out.iterdir()), [output])

    def test_rejects_modified_inputs_and_preserves_existing_package(self):
        output = package.build("arm64", self.out, self.archive)
        before = output.read_bytes()
        for kind in ("archive", "length", "dll", "license", "machine", "dll_flag", "client"):
            with self.subTest(kind=kind):
                self.dlls["aarch64"] = pe(0xAA64, True)
                if kind in {"machine", "dll_flag"}:
                    self.dlls["aarch64"] = pe(0x8664 if kind == "machine" else 0xAA64, kind == "machine")
                self.make_fixture()
                if kind == "archive":
                    self.archive.write_bytes(self.archive.read_bytes()[::-1])
                elif kind == "length":
                    self.pins["architectures"]["aarch64"]["length"] += 1
                elif kind == "dll":
                    self.pins["architectures"]["aarch64"]["sha256"] = "0" * 64
                elif kind == "license":
                    self.pins["license"]["sha256"] = "0" * 64
                elif kind == "client":
                    self.clients["arm64"].write_bytes(pe(0x8664))
                self.source.write_text(json.dumps(self.pins), encoding="utf-8")
                with self.assertRaises(ValueError):
                    package.build("arm64", self.out, self.archive)
                self.assertEqual(output.read_bytes(), before)
                self.assertEqual(list(self.out.iterdir()), [output])


if __name__ == "__main__":
    unittest.main()
