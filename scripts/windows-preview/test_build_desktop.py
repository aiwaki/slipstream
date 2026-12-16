"""Private desktop installer inputs and NSIS payload. Never execute a packaged binary."""
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import build_desktop as desktop
import test_build_system as system_tests


def image(name, machine=0x8664, subsystem=None):
    kind, marker = desktop.COMPONENTS[name]
    return (system_tests.pe(machine) + bytes(66) + struct.pack("<H", subsystem or kind)
            + marker)


class DesktopTests(unittest.TestCase):
    def setUp(self):
        # Reuse the pinned Wintun fixture and archive verification used by
        # System Preview. No network access or Windows executable required.
        fixture = system_tests.SystemPackageTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.root = fixture.root
        self.archive = fixture.archive
        self.source = self.root / "private clients"
        self.source.mkdir()
        self.out = self.root / "setup"
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.files = {name: image(name) for name in desktop.COMPONENTS}
        for name in (desktop.SYSTEM, desktop.PREVIEW):
            self.files[desktop.TRAY] += hashlib.sha256(self.files[name]).hexdigest().encode("ascii")
        for name, data in self.files.items():
            (self.source / name).write_bytes(data)
        for other in ("Open-Discord.cmd", "WinDivert.dll", "config.json", "other.exe"):
            (self.source / other).write_bytes(b"unrelated file")
        self.files.update({
            "wintun.dll": fixture.dlls["x86_64"],
            "wintun-0.14.1.zip": self.archive.read_bytes(),
            "LICENSE.txt": b"license\r\n",
            "SLIPSTREAM-LICENSE.txt": (desktop.ROOT / "LICENSE").read_bytes(),
            "THIRD_PARTY_NOTICES.md": (desktop.ROOT / "THIRD_PARTY_NOTICES.md").read_bytes(),
            "zapret-LICENSE.txt": (desktop.ADAPTER / "src/bin/system/media_engine/zapret-LICENSE.txt").read_bytes(),
        })

    def test_only_selected_clients_notices_and_pinned_wintun_are_staged(self):
        desktop.stage_files(self.source, self.archive, self.stage)
        self.assertEqual({p.name: p.read_bytes() for p in self.stage.iterdir()}, self.files)

    def test_rejects_wrong_architecture_subsystem_or_missing_marker(self):
        for name, (kind, marker) in desktop.COMPONENTS.items():
            path = self.source / name
            cases = [image(name, 0xAA64), image(name, subsystem=5-kind),
                     self.files[name].replace(marker, b""), self.files[name] + b"SLIPSTREAM_INTERNAL_PACKET_CHECK_V1"]
            for data in cases:
                with self.subTest(name=name, length=len(data)):
                    path.write_bytes(data)
                    with self.assertRaises(ValueError):
                        desktop.build(self.source, self.archive, self.out)
                    self.assertFalse(any(self.out.iterdir()))
            path.write_bytes(self.files[name])

    def test_rejects_discord_only_components_even_with_matching_pins(self):
        # The preview still launches Discord. Only the system owner and tray
        # gained the independent IPv4 mode.
        self.assertIn(b"SLIPSTREAM_DESKTOP_CLIENT_V1", self.files[desktop.PREVIEW])
        for name, marker in ((desktop.SYSTEM, b"SLIPSTREAM_DESKTOP_SYSTEM_V2"),
                             (desktop.TRAY, b"SLIPSTREAM_DESKTOP_X64_V2")):
            with self.subTest(name=name):
                current = self.files[name]
                self.assertIn(marker, current)
                stale = current.replace(marker, marker[:-1] + b"1")
                (self.source / name).write_bytes(stale)
                if name == desktop.SYSTEM:
                    pinned = self.files[desktop.TRAY].replace(
                        system_tests.sha(current).encode("ascii"), system_tests.sha(stale).encode("ascii"))
                    (self.source / desktop.TRAY).write_bytes(pinned)
                with self.assertRaisesRegex(ValueError, "private x64 desktop build"):
                    desktop.stage_files(self.source, self.archive, self.stage)
                (self.source / name).write_bytes(current)
                (self.source / desktop.TRAY).write_bytes(self.files[desktop.TRAY])

    def test_both_sha256_pins_must_match(self):
        for name in (desktop.SYSTEM, desktop.PREVIEW):
            with self.subTest(name=name):
                path = self.source / name
                path.write_bytes(self.files[name] + b"mismatch")
                with self.assertRaisesRegex(ValueError, "SHA-256 pins"):
                    desktop.build(self.source, self.archive, self.out)
                path.write_bytes(self.files[name])

    def test_failed_compile_or_bad_archive_preserves_existing_output(self):
        self.out.mkdir()
        output = self.out / desktop.OUTPUT
        output.write_bytes(b"previous")
        with patch.object(subprocess, "run", side_effect=subprocess.CalledProcessError(1, "makensis")):
            with self.assertRaises(subprocess.CalledProcessError):
                desktop.build(self.source, self.archive, self.out)
        self.archive.write_bytes(b"wrong Wintun archive")
        with self.assertRaisesRegex(ValueError, "Wintun"):
            desktop.build(self.source, self.archive, self.out)
        self.assertEqual(list(self.out.iterdir()), [output])
        self.assertEqual(output.read_bytes(), b"previous")

    @unittest.skipUnless(shutil.which("makensis"), "requires NSIS")
    def test_compile_setup_and_inspect_exact_payload(self):
        output = desktop.build(self.source, self.archive, self.out)
        self.assertEqual(output.name, "Slipstream-Desktop-Private-x64-setup.exe")
        self.assertEqual(output.read_bytes()[:2], b"MZ")
        seven = shutil.which("7zz") or shutil.which("7z")
        if seven:
            with tempfile.TemporaryDirectory() as temp:
                subprocess.run([seven, "x", f"-o{temp}", str(output)], check=True,
                               stdout=subprocess.DEVNULL)
                stage = Path(temp) / ".setup"
                payload = {p.name: p.read_bytes() for p in stage.iterdir()}
                self.assertEqual(payload.pop("Uninstall.exe")[:2], b"MZ")
                self.assertEqual(payload, self.files)


if __name__ == "__main__":
    unittest.main()
