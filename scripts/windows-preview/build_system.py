#!/usr/bin/env python3
"""Package one prebuilt system preview with the pinned, unmodified Wintun files."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import zipfile

from build import ADAPTER, ARCHES, ROOT, check_client

SOURCE = ROOT / "vendor" / "wintun" / "SOURCE.json"
ARCHIVE = "wintun-0.14.1.zip"
CLIENT = "slipstream-windows-system.exe"
# Earlier packet-check builds predate the marker. Optimized x64 binaries
# can split --check-discord-packets. Check the names of the lab-only
# dependencies as well, including Windows wide-string launch paths.
PACKET_CHECK_MARKERS = (
    "SLIPSTREAM_INTERNAL_PACKET_CHECK_V1",
    "-discord-packets",
    "--check-driver-conflicts",
    "WinDivert.dll",
    "WinDivert64.sys",
    "winws.exe",
    "winws2.exe",
)

README = r"""Slipstream System Preview

Тестовая сборка для Windows. Распакуй все файлы в одну локальную папку.
Открой в ней PowerShell. Не запускай программу прямо из ZIP.
Для системного режима выбери сборку под архитектуру Windows. На Windows
ARM64 сборка x64 под эмуляцией подходит только для диагностики.

.\slipstream-windows-system.exe --check
Проверка без изменений в системе. Это же действие выполняется без аргументов.

.\slipstream-windows-system.exe --check-discord-media
По этой команде Slipstream один раз загружает публичный стикер Discord
через свой сетевой код и сверяет весь файл. Права администратора и вход
в Discord не нужны. Маршруты Windows не меняются.

.\slipstream-windows-system.exe --compare-discord-media
Два независимых запроса к одному адресу CDN с одинаковым TLS-клиентом.
Один идёт напрямую, другой через локальный обработчик Slipstream. Оба
должны получить стикер целиком. Сторонние службы остаются включёнными.
Обычно запросы идут параллельно. Добавь --ab, чтобы сначала проверить
прямое соединение, или --ba, чтобы начать со Slipstream. Время загрузки
считается после подключения TCP. Если сервер отказал в подключении,
сбросил его или не ответил вовремя, отчёт покажет время до ошибки TCP.
Вторая попытка в паре всё равно состоится. Ошибка останется в результате.
С параметром --both-orders программа сделает четыре запроса к одному адресу
CDN. Сначала напрямую, затем дважды через Slipstream и ещё раз напрямую.
Для каждого запроса открывается новое соединение.

.\slipstream-windows-system.exe --save-discord-media https://cdn.discordapp.com/stickers/781291131828699156.png
Сохранить публичный стикер в текущей папке по частям. Поддерживаются
прямые ссылки на стикеры и эмодзи Discord до 2 МиБ. Существующий файл
не перезаписывается. Загрузка работает отдельно от приложения Discord.
Запускай из обычной папки с правом записи, без прав администратора.

Для следующих трёх команд открой PowerShell от имени администратора.
Они временно меняют маршруты Windows и могут прервать текущие соединения.
Обрабатывается только TCP и UDP к публичным адресам IPv4. Системные
настройки прокси и DNS сохраняются. По умолчанию Geph выключен.

.\slipstream-windows-system.exe --trial-discord-media
Проверка стикера и аватара через Wintun без Geph. На время проверки
выделяется один IPv4-адрес CDN. Другие запросы к нему могут прерваться.
Через 26 секунд или раньше тест завершается и проверяет возврат маршрутов.
Общий драйвер Wintun может остаться в системе после удаления адаптера.

.\slipstream-windows-system.exe --trial 90
Проверка на 90 секунд с автоматической остановкой.

.\slipstream-windows-system.exe --start
Работа до нажатия Ctrl+C. Дождись завершения программы.

После остановки драйвер Wintun может остаться в Windows. Эта сборка его
не удаляет. Сохрани рядом исходный архив Wintun, DLL и LICENSE.txt.

English

Local Windows test build. Extract all files into the same local folder.
Open PowerShell there. Do not run the program from inside the ZIP.
For system mode, match the build to your Windows architecture. On Windows
ARM64 the emulated x64 build supports diagnostics only.

.\slipstream-windows-system.exe --check
Read-only check. Running without arguments does the same thing.

.\slipstream-windows-system.exe --check-discord-media
Fetch one public Discord sticker through the local relay and verify the
entire file. No administrator rights, Discord account or route changes.

.\slipstream-windows-system.exe --compare-discord-media
Fetch the sticker twice with the same TLS client and CDN address, once
directly and once through the local relay. Both must verify the whole file.
Other network services may affect both requests.
The requests normally run in parallel. Append --ab to run the direct
request first or --ba to start with Slipstream. Transfer timings start
after TCP connects. If a TCP open is refused, reset or times out, the
report shows time to that error. The other request still runs and the
comparison fails.
Use --both-orders for four fresh connections to a single CDN address.
The first and last requests go directly, the middle two through Slipstream.
All four must verify the whole file.

.\slipstream-windows-system.exe --save-discord-media https://cdn.discordapp.com/stickers/781291131828699156.png
Save a public Discord sticker or emoji in parts, up to 2 MiB. Run in a
writable folder without elevation. This creates a new file in the current
folder, never overwrites an existing file and runs separately from Discord.

The next three commands require an elevated PowerShell window. They temporarily
change Windows routes and may interrupt existing connections. Only TCP and UDP
to public IPv4 addresses are covered. System proxy and DNS settings stay
unchanged. Geph is off by default.

.\slipstream-windows-system.exe --trial-discord-media
Check a public sticker and avatar through Wintun without Geph. The trial
reserves one CDN IPv4 address and may interrupt other requests to it. It
stops within 26 seconds, then checks route restoration. The shared Wintun
driver may remain installed after the test adapter is removed.

.\slipstream-windows-system.exe --trial 90
Run for 90 seconds and stop automatically.

.\slipstream-windows-system.exe --start
Run until you press Ctrl+C. Wait for the process to exit.

The Wintun driver may remain installed. This build does not uninstall it.
Keep the original Wintun archive, DLL and LICENSE.txt beside the executable.
"""


def verify(data: bytes, length: int, digest: str, name: str) -> None:
    if len(data) != length or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{name} does not match the Wintun source record")


def wintun_files(path: Path, cpu: str, machine: int) -> dict[str, bytes]:
    pins = json.loads(SOURCE.read_text(encoding="utf-8"))
    dll = pins["architectures"][cpu]
    license_pin = pins["license"]
    if (pins["schema_version"] != 1 or pins["name"] != "Wintun"
            or f"wintun-{pins['version']}.zip" != ARCHIVE or dll["pe_machine"] != machine):
        raise ValueError("unexpected Wintun source record")
    # Bind extraction and distribution to the same verified byte snapshot.
    with path.open("rb") as stream:
        raw = stream.read(pins["archive_length"] + 1)
    verify(raw, pins["archive_length"], pins["archive_sha256"], ARCHIVE)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        binary = z.read(dll["path"])
        verify(binary, dll["length"], dll["sha256"], "wintun.dll")
        info = z.getinfo(license_pin["path"])
        license_data = z.read(info)
        verify(license_data, info.file_size, license_pin["sha256"], "LICENSE.txt")

    if len(binary) < 64 or binary[:2] != b"MZ":
        raise ValueError("invalid Wintun DOS header")
    pe = struct.unpack_from("<I", binary, 60)[0]
    if pe + 26 > len(binary) or binary[pe:pe + 4] != b"PE\0\0":
        raise ValueError("invalid Wintun PE header")
    target, flags, magic = struct.unpack_from("<H16xHH", binary, pe + 4)
    if target != machine or flags & 0x2002 != 0x2002 or magic != 0x20B:
        raise ValueError(f"expected a PE32+ Wintun DLL for {cpu}")
    return {ARCHIVE: raw, "wintun.dll": binary, "LICENSE.txt": license_data}


def build(arch: str, out_dir: Path, wintun: Path) -> Path:
    cpu, machine = ARCHES[arch]
    release = ADAPTER / "target" / f"{cpu}-pc-windows-msvc" / "release"
    client = (release / CLIENT).read_bytes()
    folded = client.lower()
    for marker in PACKET_CHECK_MARKERS:
        if any(marker.lower().encode(codec) in folded for codec in ("ascii", "utf-16-le")):
            raise ValueError(f"{CLIENT} contains {marker}. Rebuild without packet-check.")
    files = wintun_files(wintun, cpu, machine)
    files[CLIENT] = client
    files["README.txt"] = README.replace("\n", "\r\n").encode("utf-8-sig")
    out_dir.mkdir(exist_ok=True, parents=True)
    output = out_dir / f"Slipstream-System-Preview-{arch}.zip"
    with tempfile.TemporaryDirectory(prefix=".system-", dir=out_dir) as tmp:
        stage = Path(tmp)
        (stage / CLIENT).write_bytes(files[CLIENT])
        check_client(stage / CLIENT, machine)
        package = stage / output.name
        with zipfile.ZipFile(package, "w") as z:
            for name, data in files.items():
                z.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
        package.replace(output)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=ARCHES, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--wintun", type=Path, required=True)
    args = parser.parse_args()
    try:
        output = build(args.arch, args.out_dir.resolve(), args.wintun)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"Packaging failed: {exc}\n")
    print(f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {output}")


if __name__ == "__main__":
    main()
