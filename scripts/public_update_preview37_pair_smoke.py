#!/usr/bin/env python3
"""Published .36 → .37 menu qualification, using the existing reset-wait observer."""
from pathlib import Path
import sys

import public_update_preview36_pair_smoke as previous
from native_root_update import document


PINS_FILE = "public_update_preview37_release_pins.json"
NEW_VERSION = "0.1.9-preview.37"


def profile():
    published = document(Path(__file__).with_name(PINS_FILE))
    old = {**previous.PUBLIC_RELEASES["new"], "release_name": published["old_release_name"]}
    new = {
        "version": NEW_VERSION,
        "tauri_config_sha256": published["new_tauri_config_sha256"],
        "release_id": published["new_release_id"],
        "release_name": published["new_release_name"],
        "assets": published["new_assets"],
    }
    return previous.PublicPair(
        pair={"schema_version": 1, "old": previous.PAIR["new"], "new": published["new_candidate"]},
        releases={"old": old, "new": new}, root_gate=tuple(published["root_gate"]), version=NEW_VERSION,
        harness_files=(Path(__file__).name, PINS_FILE),
        qualified_helpers=("release_candidate_producer.py", "macos_update_notification_smoke.py", "release_candidate.py"),
    )


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    reviewed = profile()
    if argv == ["root-gate-outputs"]:
        previous.require_public_pins(reviewed)
        print(f"root_gate_run_id={reviewed.root_gate[0]}")
        print(f"root_gate_attempt={reviewed.root_gate[1]}")
        return 0
    return previous.main(argv, profile=reviewed)


if __name__ == "__main__":
    raise SystemExit(main())
