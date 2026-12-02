"""Native Start diagnostic for the protected disposable macOS Geph fixture."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import socketserver
import tempfile
import threading

import geph_owned_lifecycle_smoke as geph
import stop_quit_ui_smoke as ui

START = ("Start Slipstream", "Запустить Slipstream")
CHECK = ("Check startup again", "Проверить запуск ещё раз")
RESTART = ("Restart Proxy", "Перезапустить прокси")


class _PortHoldServer(socketserver.TCPServer):
    allow_reuse_address = True


@contextmanager
def hold_port(port):
    # The production launcher waits for this port before exec. Accept and close
    # probes so the listening backlog cannot fill; never impersonate a SOCKS peer.
    with _PortHoldServer(("127.0.0.1", port), socketserver.BaseRequestHandler) as server:
        worker = threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join(2)


def assert_recovered(before, after, birth_before, birth_after, *, intent_present,
                     restart_enabled, geph_state, geph_owned):
    if before[0] != after[0] or not birth_before or birth_before != birth_after:
        raise ui.QualificationError("startup recovery replaced the original daemon")
    if after[1] <= before[1] or intent_present or not restart_enabled:
        raise ui.QualificationError("native menu or durable lifecycle did not resume")
    if geph_state != "up" or geph_owned is not True:
        raise ui.QualificationError("daemon did not confirm the owned Geph backend")


def menu_enabled(pid, labels):
    return ui.menu_action(pid, labels, observe_enabled=True).startswith("enabled:")


def daemon_birth(pid):
    return ui.run(["/bin/ps", "-p", str(pid), "-o", "lstart="]).stdout.strip()


def qualify_delayed_start(bundle, paths, abort_reason):
    ui.require_disposable()
    bundle = bundle.resolve(strict=True)
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    daemon = bundle / "Contents/Resources/slipstreamd/slipstreamd"
    if runner not in bundle.parents or bundle.suffix != ".app" or not daemon.is_file():
        raise ui.QualificationError("expected the verified candidate under RUNNER_TEMP")
    if (ui.INSTALL_DIR.exists() or ui.ROOT_PLIST.exists() or not ui.root_stopped()
            or geph._listener_pids(9955)):
        raise ui.QualificationError("native startup requires a clean stopped service and control port")
    if ui.applescript('tell application "System Events" to return UI elements enabled') != "true":
        raise ui.QualificationError("runner Accessibility is unavailable")
    intent = paths.config_dir / "service-lifecycle-v1"
    # Begin at the durable terminal state produced by the existing real Stop
    # qualification. Only the packaged app may write or clear it after this.
    fd = os.open(intent, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(b"v1 stopped\n")
    settings = paths.settings.read_bytes()
    result = {"case": "delayed_owned_geph_native_start", "result": "fail"}
    with tempfile.TemporaryFile() as log, ui.fixture_admin() as (name, password):
        tray = ui.Tray(bundle / "Contents/MacOS/slipstream", log)
        start_clicked = False
        try:
            tray_pid = tray.start("--autostart")
            ui.wait(lambda: menu_enabled(tray_pid, START), "native Start is unavailable", 25)
            with hold_port(geph.GEPH_SOCKS_PORT):
                start_clicked = True
                ui.menu_action(tray_pid, START)

                def prompt(action, **kwargs):
                    return ui.auth_action(action, username=name, password=password, **kwargs)

                ui.authorize_until(lambda: menu_enabled(tray_pid, CHECK), prompt, result=result,
                                   prompt=ui.START_PROMPT, timeout=160)
                restart = ui.menu_action(tray_pid, RESTART, observe_enabled=True)
                if intent.read_bytes() != b"v1 stopping\n" or not restart.startswith("disabled:"):
                    raise ui.QualificationError("unready Geph did not hold ordinary service actions")
                if geph._launchd_pid(os.getuid()) is None or paths.ownership.exists():
                    raise ui.QualificationError("real Geph launcher did not wait for its port")
                before = ui.wait_progress()
                birth_before = daemon_birth(before[0])
            # No menu click following port release. Only the ordinary polling
            # path can clear the durable intent and re-enable Restart here.
            owned = geph._wait_for_owned_geph(paths, os.getuid())
            payload = geph._wait_for_payload(abort_reason=abort_reason)
            ui.wait(lambda: not intent.exists() and menu_enabled(tray_pid, RESTART),
                    "owned Geph recovered but the native menu stayed blocked", 120)
            after = ui.wait_progress(before)
            live = json.loads(ui.STATUS.read_bytes())
            if live["daemon"]["pid"] != before[0]:
                raise ui.QualificationError("Geph health came from a different daemon")
            backend = live["backends"]["geph"]
            assert_recovered(before, after, birth_before, daemon_birth(after[0]),
                             intent_present=intent.exists(), restart_enabled=menu_enabled(tray_pid, RESTART),
                             geph_state=backend.get("state"), geph_owned=backend.get("owned"))
            geph._assert_owned_geph(paths, os.getuid(), owned)
            if geph._listener_pids(9955) != (owned.pid,):
                raise ui.QualificationError("control listener did not belong to the recovered Geph")
            if not tray.alive() or paths.settings.read_bytes() != settings:
                raise ui.QualificationError("native process or saved Geph settings changed")
            result.update(result="pass", daemon_pid=after[0], heartbeat_before=before[1],
                          heartbeat_after=after[1], payload=payload)
        finally:
            try:
                tray.close()
            finally:
                if start_clicked:
                    try:
                        ui.run(["/usr/bin/sudo", "-n", str(daemon), "--uninstall"], timeout=180)
                    finally:
                        ui.run(["/usr/bin/sudo", "-n", "/bin/launchctl", "disable", ui.ROOT_TARGET])
    return result
