"""Bundle the two read-only Discord observers from a verified private x64 payload."""
import argparse
import hashlib
from pathlib import Path


HERE = Path(__file__).resolve().parent
FILES = (
    "slipstream-windows-preview.exe", "SLIPSTREAM-LICENSE.txt", "THIRD_PARTY_NOTICES.md",
    "slipstream-windows-desktop.exe", "wintun-0.14.1.zip", "slipstream-windows-system.exe",
    "zapret-LICENSE.txt", "wintun.dll", "LICENSE.txt", "media-driver/LICENSE",
    "media-driver/WinDivert.dll", "media-driver/WinDivert64.sys",
)


def payload_pins(folder):
    # The caller supplies an independently verified extraction, never the running install.
    pins = {}
    if folder.is_symlink() or (folder / "media-driver").is_symlink():
        raise ValueError("unexpected link in desktop payload")
    for name in FILES:
        path = folder / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"missing or invalid desktop file {name}")
        pins[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return pins


def render(folder, build):
    if type(build) is not int or build < 264:
        raise ValueError("expected a desktop build with cumulative Gateway open errors")
    pins = payload_pins(folder)
    manifest = "".join(f"{pins[k]}  {k}\n" for k in sorted(pins))
    payload_id = hashlib.sha256(manifest.encode("ascii")).hexdigest()
    smoke = (HERE / "system-smoke.ps1").read_text(encoding="ascii")

    def section(first, limit):
        a = smoke.index(f"function {first} {{")
        b = smoke.index(f"function {limit} {{", a)
        return smoke[a:b]

    def header(minimum, seconds):
        return (
            "#Requires -Version 5.1\n"
            f"param([ValidateRange({minimum},240)][int]$WatchSeconds={seconds})\n"
            f"$Build={build}\n"
            f"$PayloadId='{payload_id}'\n"
            "# Read-only. Call once during each isolated session. No marker creation or changes.\n"
            "$ErrorActionPreference='Stop'\n"
            "if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {throw 'Expected x64 Windows.'}\n"
            "$files=@{\n" + "".join(f"'{k}'='{v}'\n" for k, v in pins.items()) + "}\n"
        )

    def function(name, script):
        body = (HERE / script).read_text(encoding="ascii")
        return f"\nfunction {name} {{\n{body}\n}}\n"

    def template(name):
        return (HERE / f"observer-{name}.ps1.in").read_text(encoding="ascii")

    identity = section("Assert-SlipstreamDesktop", "Read-SlipstreamDiscordProgress")
    index = section("Get-SlipstreamDesktopIndex", "Test-SlipstreamRunningDesktop")
    guards = template("identity")
    # Keep the voice script independent of the renderer log and its parser.
    startup = (
        header(0, 180) + identity
        + section("Read-SlipstreamDiscordProgress", "Test-SlipstreamTraffic") + index
        + function("Select-ProjectEvent", "select_discord_gateway.ps1")
        + function("Measure-LaunchWindow", "measure_discord_startup.ps1")
        + guards + template("startup")
    )
    voice = header(1, 120) + identity + index + guards + template("call")
    return {f"observe{build}.ps1": startup, f"observe-call{build}.ps1": voice}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--build", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    outputs = render(args.payload, args.build)
    args.out.mkdir(parents=True, exist_ok=True)
    if any((args.out / name).exists() for name in outputs):
        raise SystemExit("output already exists")
    for name, body in outputs.items():
        data = body.encode("ascii")
        with (args.out / name).open("xb") as file:
            file.write(data)
        print(f"{hashlib.sha256(data).hexdigest()}  {name}")
