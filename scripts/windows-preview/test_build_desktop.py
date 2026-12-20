"""Private desktop installer inputs and NSIS payload. Never execute a packaged binary."""
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from unittest.mock import patch

import build_desktop as desktop
import prepare_media_engine as engine
import test_build_system as system_tests


DRIVER = {"WinDivert.dll": b"private x64 DLL", "WinDivert64.sys": b"private x64 driver", "LICENSE": b"upstream license"}


def contents(directory):
    return {p.relative_to(directory).as_posix(): p.read_bytes() for p in directory.rglob("*") if p.is_file()}


def image(name, machine=0x8664, subsystem=None, revision=4):
    kind, _ = desktop.COMPONENTS[name]
    # Keep these independent from the packager's required marker. The real
    # tray and system executables retain their previous revisions as well.
    if name == desktop.PREVIEW:
        markers = b"SLIPSTREAM_DESKTOP_CLIENT_V1"
        if revision >= 2:
            markers += b"\0SLIPSTREAM_DESKTOP_CLIENT_V2"
    else:
        role = {desktop.TRAY: "X64", desktop.SYSTEM: "SYSTEM"}[name]
        markers = b"\0".join(f"SLIPSTREAM_DESKTOP_{role}_V{i}".encode("ascii")
                             for i in range(1, revision + 1))
    if name == desktop.SYSTEM:
        markers += engine.ENGINE_MARKER
        for member in ("WinDivert.dll", "WinDivert64.sys"):
            markers += system_tests.sha(DRIVER[member]).encode("ascii")
    return (system_tests.pe(machine) + bytes(66) + struct.pack("<H", subsystem or kind)
            + markers)


def clients(tray=4, system=4, preview=2):
    files = {desktop.TRAY: image(desktop.TRAY, revision=tray),
             desktop.SYSTEM: image(desktop.SYSTEM, revision=system),
             desktop.PREVIEW: image(desktop.PREVIEW, revision=preview)}
    for name in (desktop.SYSTEM, desktop.PREVIEW):
        files[desktop.TRAY] += hashlib.sha256(files[name]).hexdigest().encode("ascii")
    return files


class DesktopTests(unittest.TestCase):
    def setUp(self):
        # Reuse the pinned Wintun fixture and archive verification used by
        # System Preview. No network access or Windows executable required.
        fixture = system_tests.SystemPackageTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.root = fixture.root
        self.archive = fixture.archive
        self.windivert = self.root / "windivert.zip"
        with zipfile.ZipFile(self.windivert, "w") as archive:
            for name, data in DRIVER.items():
                member = name if name == "LICENSE" else "x64/" + name
                archive.writestr("WinDivert-2.2.2-A/" + member, data)
            for extra in ("x86/WinDivert.dll", "x64/tool.exe", "../outside"):
                archive.writestr("WinDivert-2.2.2-A/" + extra, b"ignored")
        raw = self.windivert.read_bytes()
        self.enterContext(patch.multiple(engine, WINDIVERT_LENGTH=len(raw), WINDIVERT_SHA256=system_tests.sha(raw)))
        self.source = self.root / "private clients"
        self.source.mkdir()
        self.out = self.root / "setup"
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.files = clients()
        for name, data in self.files.items():
            (self.source / name).write_bytes(data)
        for other in ("Open-Discord.cmd", "WinDivert.dll", "config.json", "other.exe",
                      "geph5-client.exe", "geph5_client.exe", "Slipstream-Geph-Windows-x64.zip",
                      "geph.yaml", "geph.example.yaml", "geph.json"):
            (self.source / other).write_bytes(b"unrelated file")
        (self.source / "media-driver").mkdir()
        for name in DRIVER:
            (self.source / "media-driver" / name).write_bytes(b"loose untrusted file")
        self.files.update({"media-driver/" + name: data for name, data in DRIVER.items()})
        self.files.update({
            "wintun.dll": fixture.dlls["x86_64"],
            "wintun-0.14.1.zip": self.archive.read_bytes(),
            "LICENSE.txt": b"license\r\n",
            "SLIPSTREAM-LICENSE.txt": (desktop.ROOT / "LICENSE").read_bytes(),
            "THIRD_PARTY_NOTICES.md": (desktop.ROOT / "THIRD_PARTY_NOTICES.md").read_bytes(),
            "zapret-LICENSE.txt": (desktop.ADAPTER / "src/bin/system/media_engine/zapret-LICENSE.txt").read_bytes(),
        })

    def test_only_selected_clients_notices_and_pinned_drivers_are_staged(self):
        desktop.stage_files(self.source, self.archive, self.windivert, self.stage)
        self.assertEqual(len(self.files), 12)
        self.assertEqual(contents(self.stage), self.files)

    def test_rejects_wrong_architecture_subsystem_or_missing_marker(self):
        for name, (kind, marker) in desktop.COMPONENTS.items():
            path = self.source / name
            cases = [image(name, 0xAA64), image(name, subsystem=5-kind),
                     self.files[name].replace(marker, b""), self.files[name] + b"SLIPSTREAM_INTERNAL_PACKET_CHECK_V1"]
            for data in cases:
                with self.subTest(name=name, length=len(data)):
                    path.write_bytes(data)
                    with self.assertRaises(ValueError):
                        desktop.build(self.source, self.archive, self.windivert, self.out)
                    self.assertFalse(any(self.out.iterdir()))
            path.write_bytes(self.files[name])

    def test_rejects_old_or_mixed_components_even_with_matching_pins(self):
        for tray, system, preview in ((4, 3, 2), (3, 4, 2), (4, 4, 1), (3, 3, 1), (2, 4, 2), (4, 1, 2)):
            with self.subTest(tray=tray, system=system, preview=preview):
                for name, data in clients(tray, system, preview).items():
                    (self.source / name).write_bytes(data)
                stale = desktop.SYSTEM if system < 4 else desktop.PREVIEW if preview < 2 else desktop.TRAY
                with self.assertRaises(ValueError) as failure:
                    desktop.stage_files(self.source, self.archive, self.windivert, self.stage)
                self.assertEqual(str(failure.exception), f"Expected the private x64 desktop build of {stale}")

    def test_rejects_bad_driver_pins_or_reference_tools(self):
        path = self.source / desktop.SYSTEM
        data = self.files[desktop.SYSTEM]
        for member in ("WinDivert.dll", "WinDivert64.sys"):
            with self.subTest(member=member):
                path.write_bytes(data.replace(system_tests.sha(DRIVER[member]).encode("ascii"), b"0" * 64))
                with self.assertRaisesRegex(ValueError, "does not pin"):
                    desktop.stage_files(self.source, self.archive, self.windivert, self.stage)
        path.write_bytes(data + "WinWS.EXE".encode("utf-16-le"))
        with self.assertRaisesRegex(ValueError, "reference tools"):
            desktop.stage_files(self.source, self.archive, self.windivert, self.stage)
        path.write_bytes(data.replace(engine.ENGINE_MARKER, b""))
        with self.assertRaisesRegex(ValueError, "media-engine"):
            desktop.stage_files(self.source, self.archive, self.windivert, self.stage)

    def test_both_sha256_pins_must_match(self):
        for name in (desktop.SYSTEM, desktop.PREVIEW):
            with self.subTest(name=name):
                path = self.source / name
                path.write_bytes(self.files[name] + b"mismatch")
                with self.assertRaisesRegex(ValueError, "SHA-256 pins"):
                    desktop.build(self.source, self.archive, self.windivert, self.out)
                path.write_bytes(self.files[name])

    def test_failed_compile_or_bad_archive_preserves_existing_output(self):
        self.out.mkdir()
        output = self.out / desktop.OUTPUT
        output.write_bytes(b"previous")
        with patch.object(subprocess, "run", side_effect=subprocess.CalledProcessError(1, "makensis")):
            with self.assertRaises(subprocess.CalledProcessError):
                desktop.build(self.source, self.archive, self.windivert, self.out)
        self.archive.write_bytes(b"wrong Wintun archive")
        with self.assertRaisesRegex(ValueError, "Wintun"):
            desktop.build(self.source, self.archive, self.windivert, self.out)
        self.windivert.write_bytes(b"wrong WinDivert archive")
        with self.assertRaisesRegex(ValueError, "WinDivert"):
            desktop.build(self.source, self.archive, self.windivert, self.out)
        self.assertEqual(list(self.out.iterdir()), [output])
        self.assertEqual(output.read_bytes(), b"previous")

    @staticmethod
    def expanded_script():
        prefix = "/" if os.name == "nt" else "-"
        options = ["NOCONFIG", "PPO", "DVERSION=0.1.8", "INPUTCHARSET"]
        raw = subprocess.check_output(
            ["makensis", *(prefix + opt for opt in options), "UTF8", "desktop.nsi"],
            cwd=desktop.HERE)
        text = raw.decode("utf-16" if raw.startswith(b"\xff\xfe") else "ascii", errors="replace")
        return text.replace("\r\n", "\n")

    @unittest.skipUnless(shutil.which("makensis"), "requires NSIS")
    def test_expanded_finish_page_only_hands_off_to_the_tray(self):
        # Check the code actually emitted by the installed Modern UI macros.
        # The Windows runner exercises /S and verifies no tray or Run entry.
        script = self.expanded_script()

        def body(name):
            return script.split("Function " + name, 1)[1].split("FunctionEnd", 1)[0]

        # A single callback gated by the stock checkbox, including on upgrade.
        page = body('"mui.FinishPage.Leave')
        self.assertIn("SendMessage $mui.FinishPage.Run", page)
        self.assertIn('Call "LaunchTray"', page)
        self.assertEqual(script.count('Call "LaunchTray"'), 1)
        self.assertIn('Call "PrepareFinish"', script)
        self.assertIn('ShowWindow $mui.FinishPage.Run 0', body("PrepareFinish"))
        self.assertIn('StrCpy $SetupMutex $0', body("Check"))
        launch = body("LaunchTray")
        args = f"Exec '\"$INSTDIR\\{desktop.TRAY}\"'"
        self.assertEqual([line for line in script.splitlines() if line.startswith("Exec")], [args])
        # Holding the mutex through Exec makes the child silently exit.
        actions = ["IfSilent done", 'StrCmp $InstalledID "" done', "IsUserAnAdmin()",
                   "StrCmp $0 0 0 failed", "StrCmp $FilesID $InstalledID 0 failed",
                   "StrCpy $0 $SetupMutex", "CloseHandle(p r0) i.r1", "StrCmp $1 1 0 failed",
                   args, "IfErrors failed done", "$(LaunchFailed)"]
        positions = [launch.index(action) for action in actions]
        self.assertEqual(positions, sorted(positions))

    @unittest.skipUnless(shutil.which("makensis"), "requires NSIS")
    def test_uninstall_confirms_login_removal_before_discarding_backups(self):
        script = self.expanded_script()
        login = script.split("Function un.RemoveLogin", 1)[1].split("FunctionEnd", 1)[0]
        self.assertEqual(script.count("RegDeleteValueW("), 1)
        self.assertIn("StrCmp $2 1 0 close", login)  # REG_SZ
        self.assertIn("StrCmp $3 $5 0 close", login)  # entire data length
        self.assertIn("StrCmpS $0 $4 0 close", login)
        delete = login.split("RegDeleteValueW(", 1)[1]
        self.assertIn("StrCmp $0 0 0 close_failed\n", delete)
        self.assertIn("RegQueryValueExW(", delete)
        self.assertIn("StrCmp $0 2 close close_failed", delete)  # FILE_NOT_FOUND
        section = script.split('Section "Uninstall"', 1)[1]
        before, rollback = section.split("restore_login:", 1)
        self.assertLess(before.index("Call un.RemoveLogin\nIfErrors restore_login"),
                        before.index("DeleteRegValue HKCU"))
        self.assertIn(r'Rename "$INSTDIR\.setup\old-link" "$SMPROGRAMS', rollback)
        self.assertIn(fr'Rename "$INSTDIR\.setup\old-13" "$INSTDIR\{desktop.TRAY}"', rollback)
        self.assertIn('"$(LoginFailed)" /SD IDOK\nSetErrorLevel 2\nAbort', rollback)

    @unittest.skipUnless(shutil.which("makensis"), "requires NSIS")
    def test_read_only_uninstaller_fixture_compiles(self):
        # Exercise the runner's failure injection with the same fake payload.
        source = (desktop.HERE / "desktop.nsi").read_text(encoding="utf-8")
        access, restricted = "i 0x103, *p .r1", "i 0x101, *p .r1"
        self.assertEqual(source.count(access), 1)
        (self.stage / "desktop.nsi").write_text(source.replace(access, restricted), encoding="utf-8")
        with patch.object(desktop, "HERE", self.stage):
            output = desktop.build(self.source, self.archive, self.windivert, self.out)
        self.assertEqual(output.read_bytes()[:2], b"MZ")

    @unittest.skipUnless(shutil.which("makensis"), "requires NSIS")
    def test_compile_setup_and_inspect_exact_payload(self):
        output = desktop.build(self.source, self.archive, self.windivert, self.out)
        self.assertEqual(output.name, "Slipstream-Desktop-Private-x64-setup.exe")
        self.assertEqual(output.read_bytes()[:2], b"MZ")
        seven = shutil.which("7zz") or shutil.which("7z")
        if seven:
            with tempfile.TemporaryDirectory() as temp:
                subprocess.run([seven, "x", f"-o{temp}", str(output)], check=True,
                               stdout=subprocess.DEVNULL)
                stage = Path(temp) / ".setup"
                payload = contents(stage)
                self.assertEqual(len(payload), 13)
                self.assertEqual(payload.pop("Uninstall.exe")[:2], b"MZ")
                self.assertEqual(payload, self.files)


if __name__ == "__main__":
    unittest.main()
