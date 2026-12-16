#!/usr/bin/env python3
"""Prepare a private x64 media-engine directory from local inputs, offline."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import io
from pathlib import Path
import struct
import zipfile

from build import ARCHES, CLIENTS, check_client
from build_system import CLIENT, wintun_files

# https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip
WINDIVERT_LENGTH = 405137
WINDIVERT_SHA256 = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
ENGINE_MARKER = b"SLIPSTREAM_INTERNAL_MEDIA_ENGINE_V1"
LAB_MARKERS = ("SLIPSTREAM_INTERNAL_PACKET_CHECK_V1", "-discord-packets", "winws.exe", "winws2.exe")


def discord_session_launcher(client: bytes) -> bytes:
    # The command-line option can be compiled into comparisons rather than
    # a literal. Require the private session and its interactive prompts.
    if not all(tag in client for tag in (b"Open Discord now.", b"Discord session fresh proofs")):
        raise ValueError("Expected the private Discord session build")
    return f"""@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "errorlevel="
echo Slipstream - temporary Discord check. Run as administrator.
echo Keep Discord closed until the start prompt. Leave this window open through cleanup.
"%~dp0{CLIENT}" --trial-discord-session
set "result=%errorlevel%"
echo.
echo System check exit code: %result%
echo Network counters cannot confirm what appeared in your chat.
pause
exit /b %result%
""".replace("\n", "\r\n").encode("ascii")


def discord_desktop_session_launcher(client: bytes, *, discord_client: bool = False,
                                     foreground: bool = False) -> bytes:
    # Require the new mode's retained diagnostic as well as the shared
    # session prompts. The CLI literal itself can be optimized away.
    if not all(tag in client for tag in (b"Open Discord now.", b"Discord session fresh proofs",
                                          b"Discord login diagnostic handoffs ",
                                          b"Discord origin handoff bytes login ",
                                          b"Snapshot: no preview link,")):
        raise ValueError("Expected the private Discord desktop session build")
    if foreground:
        if not discord_client or b"Waiting for Discord" not in client:
            raise ValueError("Expected the private foreground desktop build and Discord client")
        mode = "--start-discord-desktop"
        notice = ("echo Start Discord within 90 seconds of the prompt. Routing stays on while Discord runs.\n"
                  "echo Quit Discord from the tray to finish, or press Ctrl+C here to stop routing.")
    else:
        mode = "--trial-discord-desktop"
        notice = ("echo This temporary check ends after 90 seconds even if Discord stays open.\n"
                  "echo New stickers and images may then stop loading.")
    prompt = ("echo At the prompt, run Open-Discord.cmd as a regular user in Explorer.\n"
              "echo Closing the Discord window may leave it running. Quit Discord from the tray when done.\n"
              if discord_client else "")
    finish = ("echo Quit Discord from the tray to stop the local proxy. Then start Discord normally.\n"
              if discord_client else "")
    return f"""@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "errorlevel="
echo Slipstream - Discord desktop. Run as administrator.
echo Keep Discord closed until the start prompt. Wait for cleanup before closing this window.
{notice}
{prompt}"%~dp0{CLIENT}" {mode}
set "result=%errorlevel%"
echo.
echo System check exit code: %result%
if "%result%"=="0" goto finished
echo Checking current adapter state. The original check still failed.
"%~dp0{CLIENT}" --check-discord-idle
if not "%errorlevel%"=="0" echo Could not confirm idle state. Do not start a second copy.
:finished
{finish}echo Network counters cannot confirm what appeared in your chat.
pause
exit /b %result%
""".replace("\n", "\r\n").encode("ascii")


VOICE_GUIDE = """Slipstream · Проверка звонков Discord на Windows x64

1. Полностью выйди из Discord через значок в трее.
2. Открой Open-Discord.cmd обычным двойным щелчком. Подтверди системный
   запрос Windows для Slipstream. Сам Discord запустится без прав администратора,
   когда Slipstream подготовит сеть для проверки обновлений.
3. Оставь оба окна открытыми. Дождись «Discord attached» и появления каналов.
   Проверь, слышите ли вы друг друга. Можно выходить из канала и заходить снова.
   Slipstream может проверить три пары сокетов подряд. Запас восстанавливается
   постепенно, по три проверки за 5 секунд. При частой смене каналов некоторые
   соединения могут пройти без подготовки.

Режим временно меняет маршруты IPv4 на всём ПК. Он завершится через 5 минут
после запуска либо раньше, если выйти из Discord через трей или нажать Ctrl+C
в окне системного режима. Если время вышло, всё равно закрой Discord через трей,
чтобы остановить локальный прокси. Дождись завершения первого запуска перед повторным.

Если обновление перезапустило Discord, закрой его через трей, дождись окончания
пробного режима и снова открой Open-Discord.cmd.
""".replace("\n", "\r\n").encode("utf-8-sig")


def discord_voice_session_launcher(system: bytes, preview: bytes) -> bytes:
    # Discord's native updater runs outside the client proxy. Start only
    # the pinned system executable elevated. Wait for its per-process
    # marker before handing off to the existing, unelevated launcher.
    if not all(tag in system for tag in (
        b"Voice routing ready.", b"Voice trial ends after 300 s or on exit.",
        b"Discord voice start | checked ", b"Local\\Slipstream-VoiceReady-",
    )):
        raise ValueError("Expected the private Discord voice startup build")
    template = Path(__file__).with_name("discord_voice.cmd").read_text(encoding="ascii")
    preflight = (template.replace("@SYSTEM_SHA256@", hashlib.sha256(system).hexdigest())
                 .replace("@PREVIEW_SHA256@", hashlib.sha256(preview).hexdigest()))
    return preflight.replace("\n", "\r\n").encode("ascii") + discord_client_launcher(preview)


DISCORD_GUIDE = """Slipstream для Discord · Windows x64

1. Выйди из Discord через значок в трее рядом с часами.
2. Запусти Discord-Desktop.cmd от имени администратора. Дождись строки «Open Discord now.».
3. В течение 90 секунд открой Open-Discord.cmd обычным двойным щелчком в Проводнике.
   Для этого файла права администратора не нужны. Оставь оба окна открытыми.

Если Discord не запустится за 90 секунд, системный режим остановится.
После запуска он работает, пока открыт Discord, в том числе в трее.

Чтобы закончить, выйди из Discord через трей и дождись завершения очистки.
Если нужно остановить системный режим раньше, нажми Ctrl+C в окне Discord-Desktop.cmd.
Затем выйди из Discord через трей, чтобы остановить локальный прокси.
После очистки можно снова открыть Discord обычным ярлыком. Установка не требуется.

Discord-90s.cmd нужен только для короткой проверки. Она закончится через
90 секунд, даже если Discord открыт. После этого новые картинки и стикеры
могут перестать загружаться. Не запускай оба режима одновременно.
""".replace("\n", "\r\n").encode("utf-8-sig")


def discord_client_launcher(preview: bytes) -> bytes:
    # Check the same pinned GUI image that will be written to the bundle.
    # A gallery-only build cannot launch Discord or reject an elevated launch.
    if not all(tag in preview for tag in (
        b"--discord-client",
        b"Open the Discord launcher as a regular user.",
        b"Quit Discord from the tray before starting the media check.",
    )):
        raise ValueError("Expected Browser Preview with Discord client support")
    # Run separately from the elevated system check. Do not forward arguments.
    return f"""@echo off
setlocal EnableExtensions DisableDelayedExpansion
echo Keep this window open. Quit Discord from the tray to stop the local proxy.
start "" /wait "%~dp0{CLIENTS[0]}" --discord-client
exit /b %errorlevel%
""".replace("\n", "\r\n").encode("ascii")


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


def gallery_client(path: Path, expected: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected.lower():
        raise ValueError("Browser Preview SHA-256 mismatch")
    # The Rust test harness can contain both literals, but is a console
    # program. Read the PE32+ subsystem field from the bytes being staged.
    if len(data) < 64:
        raise ValueError("Truncated Browser Preview executable")
    subsystem = struct.unpack_from("<I", data, 60)[0] + 24 + 68
    if (data[subsystem:subsystem + 2] != b"\x02\x00" or ENGINE_MARKER in data
            or b"--check-discord-gallery" not in data or b"paired_gallery=" not in data):
        raise ValueError("Expected a GUI Browser Preview build with gallery support")
    return data


def prepare(exe: Path, wintun: Path, windivert: Path, out: Path,
            preview_exe: Path | None = None, preview_sha256: str | None = None,
            *, discord_launcher: bool = False, discord_desktop_launcher: bool = False,
            discord_client: bool = False, discord_foreground: bool = False,
            discord_voice_launcher: bool = False) -> None:
    if sum((discord_launcher, discord_desktop_launcher, discord_voice_launcher)) > 1:
        raise ValueError("Choose only one Discord launcher")
    if discord_voice_launcher:
        if discord_foreground or not discord_client:
            raise ValueError("--discord-voice-launcher requires --discord-client without --discord-foreground")
    if discord_foreground and not discord_client:
        raise ValueError("--discord-foreground requires --discord-client")
    if discord_client and (not (discord_desktop_launcher or discord_voice_launcher)
                           or preview_exe is None or preview_sha256 is None):
        raise ValueError("--discord-client requires a desktop or voice launcher, --preview-exe and --preview-sha256")
    cpu, machine = ARCHES["x64"]
    client = exe.read_bytes()
    if ENGINE_MARKER not in client or exe.name.lower() in ("winws.exe", "winws2.exe"):
        raise ValueError("Expected a private media-engine client")
    folded = client.lower()
    for marker in LAB_MARKERS:
        if any(marker.lower().encode(codec) in folded for codec in ("ascii", "utf-16-le")):
            raise ValueError(f"Unexpected lab dependency: {marker}")

    if (preview_exe is None) != (preview_sha256 is None):
        raise ValueError("--preview-exe and --preview-sha256 must be supplied together")
    files = driver_files(windivert)
    if discord_launcher:
        files["Discord-90s.cmd"] = discord_session_launcher(client)
    elif discord_desktop_launcher:
        files["Discord-90s.cmd"] = discord_desktop_session_launcher(client, discord_client=discord_client)
    if preview_exe is not None and preview_sha256 is not None:
        files[CLIENTS[0]] = gallery_client(preview_exe, preview_sha256)
        if discord_client:
            if discord_voice_launcher:
                files["Open-Discord.cmd"] = discord_voice_session_launcher(client, files[CLIENTS[0]])
                files["Discord-RU.txt"] = VOICE_GUIDE
            else:
                files["Open-Discord.cmd"] = discord_client_launcher(files[CLIENTS[0]])
            if discord_foreground:
                files["Discord-Desktop.cmd"] = discord_desktop_session_launcher(
                    client, discord_client=True, foreground=True)
                files["Discord-RU.txt"] = DISCORD_GUIDE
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
            if name in (CLIENT, CLIENTS[0]):
                check_client(path, machine)
        cleanup.pop_all()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--exe", "--wintun", "--windivert", "--out"):
        parser.add_argument(option, type=Path, required=True)
    parser.add_argument("--preview-exe", type=Path, help="Optional release Browser Preview client")
    parser.add_argument("--preview-sha256", help="Expected hash from the client build")
    launchers = parser.add_mutually_exclusive_group()
    launchers.add_argument("--discord-launcher", action="store_true",
                          help="Include the interactive 90-second desktop check in a private x64 directory")
    launchers.add_argument("--discord-desktop-launcher", action="store_true",
                          help="Include the new temporary 90-second Discord desktop check in a private x64 directory")
    launchers.add_argument("--discord-voice-launcher", action="store_true",
                           help="Include only the private five-minute voice trial and its paired client. "
                                "Requires --discord-client.")
    parser.add_argument("--discord-client", action="store_true",
                        help="Include Open-Discord.cmd to run as a regular user once the system mode is ready. "
                             "Requires a desktop or voice launcher, --preview-exe and --preview-sha256.")
    parser.add_argument("--discord-foreground", action="store_true",
                        help="Include Discord-Desktop.cmd to keep system routing active until Discord exits. "
                             "Requires --discord-client.")
    args = parser.parse_args()
    try:
        prepare(args.exe, args.wintun, args.windivert, args.out, args.preview_exe, args.preview_sha256,
                discord_launcher=args.discord_launcher,
                discord_desktop_launcher=args.discord_desktop_launcher, discord_client=args.discord_client,
                discord_foreground=args.discord_foreground, discord_voice_launcher=args.discord_voice_launcher)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"Preparation failed: {exc}\n")


if __name__ == "__main__":
    main()
