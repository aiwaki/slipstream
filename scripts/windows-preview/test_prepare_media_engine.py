"""Offline packaging checks using synthetic PE headers and local ZIP fixtures."""
import hashlib
import io
import json
from contextlib import redirect_stderr
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_system
import prepare_media_engine as engine


def pe(machine=0x8664, dll=False):
    return b"MZ" + bytes(58) + struct.pack(
        "<I4sH16xHH", 64, b"PE\0\0", machine, 0x2002 if dll else 2, 0x20B
    )


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PrepareTests(unittest.TestCase):
    desktop_tags = (b"Open Discord now.", b"Discord session fresh proofs",
                    b"Discord login diagnostic handoffs ", b"Discord origin handoff bytes login ",
                    b"Snapshot: no preview link,")

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.exe = root / "input.exe"
        self.wt, self.wd, self.out = root / "wintun.zip", root / "wd.zip", root / "out"
        self.exe.write_bytes(pe() + engine.ENGINE_MARKER + b"WinDivert.dll")
        dll = pe(dll=True)
        pins = json.loads(build_system.SOURCE.read_bytes())
        arch = pins["architectures"]["x86_64"]
        arch.update(length=len(dll), sha256=digest(dll))
        pins["license"]["sha256"] = digest(b"license")
        with zipfile.ZipFile(self.wt, "w") as archive:
            archive.writestr(arch["path"], dll)
            archive.writestr(pins["license"]["path"], b"license")
        raw = self.wt.read_bytes()
        pins.update(archive_length=len(raw), archive_sha256=digest(raw))
        source = root / "SOURCE.json"
        source.write_text(json.dumps(pins), encoding="utf-8")
        self.enterContext(patch.object(build_system, "SOURCE", source))
        with zipfile.ZipFile(self.wd, "w") as archive:
            for name in ("x64/WinDivert.dll", "x64/WinDivert64.sys", "LICENSE",
                         "x86/WinDivert.dll", "x64/winws.exe", "x64/test.exe", "../outside"):
                archive.writestr("WinDivert-2.2.2-A/" + name, name.encode())
        raw = self.wd.read_bytes()
        self.enterContext(patch.multiple(engine, WINDIVERT_LENGTH=len(raw),
                                         WINDIVERT_SHA256=digest(raw)))

    def prepare(self):
        engine.prepare(self.exe, self.wt, self.wd, self.out)

    def test_exact_payload_and_no_reuse(self):
        self.prepare()
        files = {path.relative_to(self.out).as_posix(): path.read_bytes()
                 for path in self.out.rglob("*") if path.is_file()}
        self.assertEqual(files, {
            "slipstream-windows-system.exe": self.exe.read_bytes(),
            "wintun-0.14.1.zip": self.wt.read_bytes(),
            "wintun.dll": pe(dll=True),
            "LICENSE.txt": b"license",
            "media-driver/WinDivert.dll": b"x64/WinDivert.dll",
            "media-driver/WinDivert64.sys": b"x64/WinDivert64.sys",
            "media-driver/LICENSE": b"LICENSE",
        })
        sentinel = self.out / "media-driver" / "LICENSE"
        sentinel.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_discord_launcher_is_opt_in_and_uses_only_the_adjacent_session(self):
        with self.assertRaisesRegex(ValueError, "session"):
            engine.prepare(self.exe, self.wt, self.wd, self.out, discord_launcher=True)
        self.assertFalse(self.out.exists())
        self.exe.write_bytes(self.exe.read_bytes() + b"Open Discord now. Discord session fresh proofs")
        engine.prepare(self.exe, self.wt, self.wd, self.out, discord_launcher=True)
        script = (self.out / "Discord-90s.cmd").read_bytes()
        self.assertNotIn(b"\n", script.replace(b"\r\n", b""))
        lines = script.decode("ascii").splitlines()
        command = '"%~dp0slipstream-windows-system.exe" --trial-discord-session'
        self.assertEqual([line for line in lines if "--" in line], [command])
        self.assertIn("Keep Discord closed", " ".join(lines[:lines.index(command)]))
        self.assertNotIn("Open Discord now", script.decode("ascii"))
        self.assertEqual(lines[lines.index(command) + 1], 'set "result=%errorlevel%"')
        self.assertEqual(lines[-1], "exit /b %result%")
        self.assertNotIn("%*", script.decode("ascii"))

    def test_desktop_launcher_requires_the_new_build_and_uses_only_its_adjacent_mode(self):
        base = self.exe.read_bytes()
        tags = self.desktop_tags
        for missing in range(len(tags)):
            self.exe.write_bytes(base + b" ".join(tag for index, tag in enumerate(tags)
                                                if index != missing)
                                 + b"--trial-discord-desktop")
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, "desktop session"):
                    engine.prepare(self.exe, self.wt, self.wd, self.out,
                                   discord_desktop_launcher=True)
                self.assertFalse(self.out.exists())
        self.exe.write_bytes(base + b" ".join(tags))
        engine.prepare(self.exe, self.wt, self.wd, self.out, discord_desktop_launcher=True)
        script = (self.out / "Discord-90s.cmd").read_bytes()
        self.assertNotIn(b"\n", script.replace(b"\r\n", b""))
        lines = script.decode("ascii").splitlines()
        command = '"%~dp0slipstream-windows-system.exe" --trial-discord-desktop'
        snapshot = '"%~dp0slipstream-windows-system.exe" --check-discord-idle'
        self.assertEqual([line for line in lines if "--" in line], [command, snapshot])
        self.assertLess(lines.index('if "%result%"=="0" goto finished'), lines.index(snapshot))
        self.assertLess(lines.index(snapshot), lines.index(":finished"))
        self.assertEqual([line for line in lines if line.lower().startswith('set "result=')],
                         ['set "result=%errorlevel%"'])
        notice = " ".join(lines[:lines.index(command)])
        for text in ("temporary", "90 seconds", "Keep Discord closed", "Wait for cleanup"):
            self.assertIn(text, notice)
        self.assertNotIn("Open Discord now", notice)
        self.assertEqual(lines[lines.index(command) + 1], 'set "result=%errorlevel%"')
        self.assertEqual(lines[-1], "exit /b %result%")
        self.assertNotIn("%*", script.decode("ascii"))

    def test_conflicting_launchers_fail_before_reading_inputs(self):
        with patch.object(Path, "read_bytes", side_effect=AssertionError("Unexpected input read")):
            with self.assertRaisesRegex(ValueError, "only one Discord launcher"):
                engine.prepare(self.exe, self.wt, self.wd, self.out,
                               discord_launcher=True, discord_desktop_launcher=True)
        self.assertFalse(self.out.exists())

    def test_cli_launcher_flags_are_optional_and_mutually_exclusive(self):
        argv = ["prepare_media_engine.py", "--exe", str(self.exe), "--wintun", str(self.wt),
                "--windivert", str(self.wd), "--out", str(self.out)]
        options = ["--discord-launcher", "--discord-desktop-launcher", "--discord-voice-launcher"]
        for flag in [None, *options]:
            args = argv + ([flag] if flag else [])
            with self.subTest(flag=flag), patch.object(sys, "argv", args), \
                    patch.object(engine, "prepare") as prepare:
                engine.main()
                prepare.assert_called_once_with(
                    self.exe, self.wt, self.wd, self.out, None, None,
                    discord_launcher=flag == options[0], discord_desktop_launcher=flag == options[1],
                    discord_client=False, discord_foreground=False, discord_voice_launcher=flag == options[2])
        for i, flag in enumerate(options):
            for other in options[:i]:
                with patch.object(sys, "argv", argv + [flag, other]), \
                        patch.object(engine, "prepare") as prepare, redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        engine.main()
                    self.assertEqual(raised.exception.code, 2)
                    prepare.assert_not_called()

    def test_voice_trial_only_pairs_the_adjacent_verified_launchers(self):
        path = self.exe.parent / "preview.exe"
        gui = (pe().ljust(64 + 24 + 68, b"\0") + struct.pack("<H", 2)
               + b"--check-discord-gallery paired_gallery= --discord-client "
               + b"Open the Discord launcher as a regular user. "
               + b"Quit Discord from the tray before starting the media check.")
        path.write_bytes(gui)
        markers = (b"Voice routing ready.", b"Voice trial ends after 300 s or on exit.",
                   b"Discord voice start | checked ", b"Local\\Slipstream-VoiceReady-")
        system = self.exe.read_bytes() + b" ".join(markers)
        args = (self.exe, self.wt, self.wd, self.out, path, digest(gui))
        self.exe.write_bytes(system)
        for kwargs in ({}, {"discord_client": True, "discord_foreground": True},
                       {"discord_client": True, "discord_desktop_launcher": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                engine.prepare(*args, discord_voice_launcher=True, **kwargs)
            self.assertFalse(self.out.exists())
        for marker in markers:
            self.exe.write_bytes(system.replace(marker, b"") + b"--trial-discord-voice-start")
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, "voice startup"):
                engine.prepare(*args, discord_voice_launcher=True, discord_client=True)
            self.assertFalse(self.out.exists())
        self.exe.write_bytes(system)
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            engine.prepare(*args[:-1], digest(system), discord_voice_launcher=True, discord_client=True)
        self.assertFalse(self.out.exists())
        engine.prepare(*args, discord_voice_launcher=True, discord_client=True)
        self.assertEqual([p.name for p in self.out.glob("*.cmd")], ["Open-Discord.cmd"])
        owner = (self.out / "Open-Discord.cmd").read_bytes()
        self.assertNotIn(b"\n", owner.replace(b"\r\n", b""))
        self.assertNotIn(b"%*", owner)
        self.assertTrue(owner.endswith(engine.discord_client_launcher(gui)))
        script = owner.decode("ascii")
        self.assertLess(len(script), 8000)
        self.assertEqual(script.count("-Verb RunAs"), 1)
        self.assertEqual(script.count("Start-Process"), 1)
        self.assertEqual(script.count("--discord-client"), 1)
        order = ["IsInRole", "Get-Process Discord", digest(system), digest(gui),
                 "Start-Process -FilePath $system -ArgumentList '--trial-discord-voice-start'",
                 r"Local\Slipstream-VoiceReady-'+$owner.Id", "!$owner.HasExited",
                 "Mutex]::OpenExisting", "if(!$owner.HasExited){exit 0}",
                 'if not "%errorlevel%"=="0"', "exit /b 1",
                 'start "" /wait "%~dp0slipstream-windows-preview.exe" --discord-client']
        positions = [script.index(fragment) for fragment in order]
        self.assertEqual(positions, sorted(positions))
        guide = (self.out / "Discord-RU.txt").read_text(encoding="utf-8-sig")
        self.assertNotIn("Discord-Voice.cmd", guide)
        for text in ("Open-Discord.cmd", "Discord attached", "5 минут", "через трей", "по три проверки за 5 секунд"):
            self.assertIn(text, guide)

    def test_discord_client_requires_the_desktop_check_and_pinned_supported_preview(self):
        self.exe.write_bytes(self.exe.read_bytes() + b" ".join(self.desktop_tags))
        path = self.exe.parent / "preview.exe"
        gui = (pe().ljust(64 + 24 + 68, b"\0") + struct.pack("<H", 2)
               + b"--check-discord-gallery paired_gallery=")
        tags = (b"--discord-client", b"Open the Discord launcher as a regular user.",
                b"Quit Discord from the tray before starting the media check.")
        supported = gui + b" ".join(tags)
        path.write_bytes(supported)
        for desktop, binary, pin in ((False, path, digest(supported)), (True, None, None),
                                     (True, path, None), (True, None, digest(supported)),
                                     (True, path, digest(gui))):
            with self.subTest(desktop=desktop, binary=binary, pin=pin):
                with self.assertRaisesRegex(ValueError, "requires|SHA-256 mismatch"):
                    engine.prepare(self.exe, self.wt, self.wd, self.out, binary, pin,
                                   discord_desktop_launcher=desktop, discord_client=True)
                self.assertFalse(self.out.exists())
        for missing in tags:
            data = supported.replace(missing, b"")
            path.write_bytes(data)
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(ValueError, "Discord client support"):
                    engine.prepare(self.exe, self.wt, self.wd, self.out, path, digest(data),
                                   discord_desktop_launcher=True, discord_client=True)
                self.assertFalse(self.out.exists())
        path.write_bytes(supported)
        argv = ["prepare_media_engine.py", "--exe", str(self.exe), "--wintun", str(self.wt),
                "--windivert", str(self.wd), "--out", str(self.out), "--discord-desktop-launcher",
                "--preview-exe", str(path), "--preview-sha256", digest(supported), "--discord-client"]
        with patch.object(sys, "argv", argv):
            engine.main()
        self.assertEqual((self.out / "slipstream-windows-preview.exe").read_bytes(), supported)
        command = (self.out / "Open-Discord.cmd").read_bytes().decode("ascii")
        owner = (self.out / "Discord-90s.cmd").read_bytes().decode("ascii")
        self.assertEqual([line for line in command.splitlines() if "--" in line], [
            'start "" /wait "%~dp0slipstream-windows-preview.exe" --discord-client'])
        self.assertNotIn("%*", command)
        self.assertIn("Quit Discord from the tray", command)
        self.assertIn("Quit Discord from the tray", owner)
        self.assertIn("Open-Discord.cmd as a regular user", owner)
        before_start = owner.split("--trial-discord-desktop", 1)[0]
        self.assertIn("ends after 90 seconds even if Discord stays open", before_start)
        self.assertIn("Quit Discord from the tray", before_start)
        self.assertNotIn("--discord-client", owner)
        self.assertNotIn("Open-Discord.cmd", engine.discord_desktop_session_launcher(
            self.exe.read_bytes()).decode("ascii"))
        self.assertEqual(len([p for p in self.out.rglob("*") if p.is_file()]), 10)

    def test_foreground_launcher_requires_opt_in_and_matching_clients(self):
        with self.assertRaisesRegex(ValueError, "requires --discord-client"):
            engine.prepare(self.exe, self.wt, self.wd, self.out, discord_desktop_launcher=True,
                           discord_foreground=True)
        self.assertFalse(self.out.exists())
        path = self.exe.parent / "preview.exe"
        gui = (pe().ljust(64 + 24 + 68, b"\0") + struct.pack("<H", 2)
               + b"--check-discord-gallery paired_gallery= --discord-client "
               + b"Open the Discord launcher as a regular user. "
               + b"Quit Discord from the tray before starting the media check.")
        path.write_bytes(gui)
        argv = ["prepare_media_engine.py", "--exe", str(self.exe), "--wintun", str(self.wt),
                "--windivert", str(self.wd), "--out", str(self.out), "--discord-desktop-launcher",
                "--preview-exe", str(path), "--preview-sha256", digest(gui), "--discord-client",
                "--discord-foreground"]
        candidate = self.exe.read_bytes() + b" ".join(self.desktop_tags)
        self.exe.write_bytes(candidate + b" --start-discord-desktop")
        with patch.object(sys, "argv", argv), redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(SystemExit) as raised:
                engine.main()
            self.assertEqual(raised.exception.code, 1)
            self.assertIn("foreground desktop build", errors.getvalue())
        self.assertFalse(self.out.exists())
        self.exe.write_bytes(candidate + b" Waiting for Discord")
        with patch.object(sys, "argv", argv):
            engine.main()
        script = (self.out / "Discord-Desktop.cmd").read_bytes()
        self.assertNotIn(b"\n", script.replace(b"\r\n", b""))
        lines = script.decode("ascii").splitlines()
        start = '"%~dp0slipstream-windows-system.exe" --start-discord-desktop'
        snapshot = '"%~dp0slipstream-windows-system.exe" --check-discord-idle'
        self.assertEqual([line for line in lines if "--" in line], [start, snapshot])
        self.assertEqual(lines[lines.index(start) + 1], 'set "result=%errorlevel%"')
        self.assertEqual(lines[-1], "exit /b %result%")
        self.assertNotIn(b"%*", script)
        notice = " ".join(lines[:lines.index(start)])
        for text in ("within 90 seconds", "Open-Discord.cmd as a regular user", "Ctrl+C",
                     "Quit Discord from the tray", "Wait for cleanup"):
            self.assertIn(text, notice)
        self.assertNotIn("Open Discord now", notice)
        trial = (self.out / "Discord-90s.cmd").read_bytes()
        self.assertIn(b"--trial-discord-desktop", trial)
        self.assertNotIn(b"--start-discord-desktop", trial)
        self.assertEqual((self.out / "Open-Discord.cmd").read_bytes(), engine.discord_client_launcher(gui))
        guide = (self.out / "Discord-RU.txt").read_text(encoding="utf-8-sig")
        for text in ("Discord-Desktop.cmd", "Open Discord now.", "Open-Discord.cmd", "90 секунд",
                     "через трей", "Ctrl+C", "Discord-90s.cmd"):
            self.assertIn(text, guide)

    def test_rejects_wrong_clients_without_leaving_output(self):
        good = self.exe.read_bytes()
        for data in (pe(), pe(0xAA64) + engine.ENGINE_MARKER, pe(dll=True) + engine.ENGINE_MARKER,
                     good + b"SLIPSTREAM_INTERNAL_PACKET_CHECK_V1", good + b"--check-discord-packets",
                     good + b"WINWS.exe", good + "WinWS2.exe".encode("utf-16-le")):
            with self.subTest(data=data):
                self.exe.write_bytes(data)
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertFalse(self.out.exists())

    def test_optional_gallery_is_bound_to_exact_gui_build(self):
        path = self.exe.parent / "preview.exe"
        gui = (pe().ljust(64 + 24 + 68, b"\0") + struct.pack("<H", 2)
               + b"--check-discord-gallery paired_gallery=")
        path.write_bytes(gui)
        for invalid in (gui.replace(b"gallery", b"missing"), gui[:156] + b"\x03" + gui[157:],
                        pe(machine=0xAA64) + gui[90:], gui + engine.ENGINE_MARKER):
            with self.subTest(invalid=invalid):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    engine.prepare(self.exe, self.wt, self.wd, self.out, path, digest(invalid))
                self.assertFalse(self.out.exists())
        path.write_bytes(gui)
        for binary, pin in ((None, digest(gui)), (path, None), (path, digest(gui + b"!"))):
            with self.assertRaises(ValueError):
                engine.prepare(self.exe, self.wt, self.wd, self.out, binary, pin)
            self.assertFalse(self.out.exists())
        engine.prepare(self.exe, self.wt, self.wd, self.out, path, digest(gui).upper())
        self.assertEqual((self.out / "slipstream-windows-preview.exe").read_bytes(), gui)
        self.assertEqual(len([p for p in self.out.rglob("*") if p.is_file()]), 8)

    def test_archive_changes_fail_before_output(self):
        for path in (self.wt, self.wd):
            original = path.read_bytes()
            path.write_bytes(b"!" + original[1:])
            with self.assertRaises(ValueError):
                self.prepare()
            self.assertFalse(self.out.exists())
            path.write_bytes(original)


if __name__ == "__main__":
    unittest.main()
