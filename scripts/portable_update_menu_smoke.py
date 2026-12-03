"""Observe the ordinary portable tray's menu on the disposable macOS runner."""
import os
from pathlib import Path
import plistlib
import sys

from pf_installed_lifecycle_smoke import _assert_owned_tray_pid
from stop_quit_ui_smoke import QualificationError, STOP_LABELS, menu_action, require_disposable, wait


def verify_menu(snapshot, version):
    titles = {title.strip() for title in snapshot.split(",")}
    if not titles.intersection(STOP_LABELS) or not titles.intersection({f"Version {version}", f"Версия {version}"}):
        raise QualificationError("portable tray menu lacks its Stop or exact Version item")
    update_titles = {
        "Check for Updates…", "Проверить обновления…", "Resume Update…", "Продолжить обновление…",
        "Updating…", "Обновление…",
    }
    if titles.intersection(update_titles) or any(t.startswith(("Install Slipstream ", "Установить Slipstream ")) for t in titles):
        raise QualificationError("portable tray exposes an update action")


def observe(executable, pid):
    require_disposable()
    bundle = executable.parents[2]
    if bundle == Path("/Applications/Slipstream.app") or executable != bundle / "Contents/MacOS/slipstream":
        raise QualificationError("expected the portable tray executable")
    version = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())["CFBundleShortVersionString"]

    def snapshot():
        _assert_owned_tray_pid(executable, pid, os.getuid())
        try:
            return menu_action(pid)
        except QualificationError:
            return None

    verify_menu(wait(snapshot, "portable tray menu unavailable", timeout=20), version)
    _assert_owned_tray_pid(executable, pid, os.getuid())


if __name__ == "__main__":
    observe(Path(sys.argv[1]).resolve(strict=True), int(sys.argv[2]))
