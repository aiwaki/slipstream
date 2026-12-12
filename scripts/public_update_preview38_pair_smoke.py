#!/usr/bin/env python3
"""Exercise the published .37 to .38 update through the ordinary tray menu."""
from pathlib import Path
import sys

from native_root_update import document
import public_update_preview36_pair_smoke as engine


OLD_PINS_FILE = "public_update_preview37_release_pins.json"
PINS_FILE = "public_update_preview38_release_pins.json"
OLD_VERSION = "0.1.9-preview.37"
NEW_VERSION = "0.1.9-preview.38"


def release(pins, version, title):
    return {
        "version": version,
        "tauri_config_sha256": pins["new_tauri_config_sha256"],
        "release_id": pins["new_release_id"],
        "release_name": title,
        "assets": pins["new_assets"],
    }


def profile():
    directory = Path(__file__).parent
    old = document(directory / OLD_PINS_FILE)
    new = document(directory / PINS_FILE)
    return engine.PublicPair(
        pair={"schema_version": 1, "old": old["new_candidate"], "new": new["new_candidate"]},
        releases={"old": release(old, OLD_VERSION, new["old_release_name"]),
                  "new": release(new, NEW_VERSION, new["new_release_name"])},
        root_gate=tuple(new["root_gate"]),
        version=NEW_VERSION,
        harness_files=(OLD_PINS_FILE, Path(__file__).name, PINS_FILE),
        qualified_helpers=("release_candidate_producer.py", "macos_update_notification_smoke.py", "release_candidate.py"),
    )


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    reviewed = profile()
    if argv == ["root-gate-outputs"]:
        engine.require_public_pins(reviewed)
        print(f"root_gate_run_id={reviewed.root_gate[0]}")
        print(f"root_gate_attempt={reviewed.root_gate[1]}")
        return 0
    return engine.main(argv, profile=reviewed)


if __name__ == "__main__":
    raise SystemExit(main())
