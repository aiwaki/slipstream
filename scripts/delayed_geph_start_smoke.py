"""Native Start diagnostic for the protected disposable macOS Geph fixture."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
import re
import subprocess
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


# A clean runner can have no private PF ruleset at all. The post-Stop
# observer also checks processes, launchd, listeners and filesystem residue.
# Keep the signed public-pair observer unchanged and make each fresh-runner
# refusal identifiable without writing process arguments or pfctl output.
def _probe(label, argv):
    try:
        return ui.run(argv, check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        raise ui.QualificationError(f"fresh startup: {label} unavailable") from None


def _refuse(label, result=None):
    state = "" if result is None else f" (rc={result.returncode})"
    raise ui.QualificationError(f"fresh startup: {label}{state}")


_PF_WARNINGS = {b"No ALTQ support in kernel", b"ALTQ related functions disabled"}
_MISSING_RULESET = b"pfctl: DIOCGETRULES: Invalid argument"


def _pf(label, args):
    result = _probe(label, ["/usr/bin/sudo", "-n", "/sbin/pfctl", *args])
    errors = [line.strip() for line in result.stderr.splitlines()
              if line.strip() and line.strip() not in _PF_WARNINGS]
    return result, errors


def _anchor_children(parent=None):
    args = ["-a", parent] if parent else []
    label = "pf Apple anchor inventory" if parent else "pf root anchor inventory"
    result, errors = _pf(label, [*args, "-s", "Anchors"])
    if result.returncode or errors:
        _refuse(label + " unavailable", result)
    names = set()
    for line in result.stdout.splitlines():
        name = line.strip().removesuffix(b"/")
        if parent:
            name = name.removeprefix(parent.encode() + b"/")
        if not re.fullmatch(rb"[A-Za-z0-9_.-]+", name) or name in names:
            _refuse(label + " malformed", result)
        names.add(name)
    return names


def _require_empty_initial_anchor():
    missing = []
    for label, selector in (("pf NAT rules", "-sn"), ("pf filter rules", "-sr")):
        result, errors = _pf(label, ["-a", "com.apple/slipstream", selector])
        if result.stdout.strip():
            _refuse(label + " present", result)
        if result.returncode != 0 or errors not in ([], [_MISSING_RULESET]):
            _refuse(label + " unavailable", result)
        missing.append(bool(errors))
    if missing[0] != missing[1]:
        _refuse("inconsistent pf NAT and filter anchor state")
    # On a fresh macOS 15 arm64 image both direct reads return zero and print
    # EINVAL for a never-created ruleset. Confirm absence in the kernel tree.
    if all(missing) and b"com.apple" in _anchor_children() and b"slipstream" in _anchor_children("com.apple"):
        _refuse("pf reported missing rules for a listed anchor")


def _require_free_listener(port, endpoint):
    label = f"listener {port}"
    result = _probe(label, ["/usr/bin/sudo", "-n", "/usr/sbin/lsof", "-nP",
                            f"-iTCP{endpoint}:{port}", "-sTCP:LISTEN", "-t"])
    if result.returncode == 0 and result.stdout.strip():
        _refuse(label + " present", result)
    if result.returncode != 1 or result.stdout.strip() or result.stderr.strip():
        _refuse(label + " unavailable", result)


def require_fresh_start_state():
    for path in (ui.INSTALL_DIR, ui.ROOT_PLIST, *ui.STOP_RESIDUE):
        if os.path.lexists(path):
            _refuse("existing " + path.name)
    launch = ["/usr/bin/sudo", "-n", "/bin/launchctl"]
    service = _probe("launchd job", [*launch, "print", ui.ROOT_TARGET])
    if not service.returncode:
        _refuse("launchd job present", service)
    expected = f'Could not find service "{ui.ROOT_LABEL}" in domain for system'.encode()
    if (service.returncode != 113 or service.stdout.strip()
            or service.stderr.strip() not in (expected, b"Bad request.\n" + expected)):
        _refuse("launchd job unavailable", service)
    disabled = _probe("launchd disabled state", [*launch, "print-disabled", "system"])
    if disabled.returncode or disabled.stderr.strip():
        _refuse("launchd disabled state unavailable", disabled)
    label = re.escape(ui.ROOT_LABEL.encode())
    entries = [line.strip() for line in disabled.stdout.splitlines()
               if re.match(rb'^"' + label + rb'"\s*=>', line.strip())]
    if len(entries) != 1 or not re.fullmatch(rb'"' + label + rb'"\s*=>\s*(true|disabled)\s*,?', entries[0]):
        _refuse("launchd disabled state unconfirmed", disabled)
    _require_free_listener(1080, "")
    _require_free_listener(9955, "@127.0.0.1")
    census = _probe("process census", ["/bin/ps", "-axww", "-o", "uid=,pid=,command="])
    if census.returncode or census.stderr.strip() or not census.stdout.strip():
        _refuse("process census unavailable", census)
    executable = os.fsencode(ui.INSTALL_DIR / "slipstreamd")
    for line in census.stdout.splitlines():
        fields = line.split(None, 2)
        if len(fields) != 3 or not fields[0].isdigit() or not fields[1].isdigit():
            _refuse("process census malformed", census)
        uid, _, command = fields
        if uid == b"0" and (command == executable or command.startswith(executable + b" ")):
            _refuse("root daemon process present", census)
        if b"--pending-navigation-browser-probe" in command.split():
            _refuse("browser probe process present", census)
    _require_empty_initial_anchor()


def qualify_delayed_start(bundle, paths, abort_reason):
    ui.require_disposable()
    bundle = bundle.resolve(strict=True)
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    daemon = bundle / "Contents/Resources/slipstreamd/slipstreamd"
    if runner not in bundle.parents or bundle.suffix != ".app" or not daemon.is_file():
        raise ui.QualificationError("expected the verified candidate under RUNNER_TEMP")
    require_fresh_start_state()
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
