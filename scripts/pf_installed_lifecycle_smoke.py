#!/usr/bin/env python3
"""Disposable macOS install/reinstall/restart/uninstall qualification.

This script performs real privileged lifecycle operations. It refuses to run
outside GitHub Actions with an explicit opt-in environment variable, and it
never runs on a workstation installation. By default it tests the source
installer; ``--app-bundle`` also crashes and restarts the built tray while the
same installed daemon, fresh non-root HTTPS clients, clean-profile Chrome
processes, and fresh Safari automation processes remain healthy.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import http.client
import json
import os
import plistlib
import pwd
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

import composed_pending_navigation_smoke as composed
import pf_anchor_smoke as pf


ROOT = Path(__file__).resolve().parents[1]
SOURCE_DAEMON = ROOT / "spike" / "tproxy.py"
INSTALL_DIR = Path("/usr/local/slipstream")
INSTALLED_PYTHON = INSTALL_DIR / "venv" / "bin" / "python3"
INSTALLED_DAEMON = INSTALL_DIR / "tproxy.py"
INSTALLED_GEPH_BACKEND = INSTALL_DIR / "geph_backend.py"
INSTALLED_PF_ADAPTER = INSTALL_DIR / "pf_adapter.py"
INSTALLED_PRIMES = INSTALL_DIR / "primes.py"
INSTALLED_ROUTING_POLICY = INSTALL_DIR / "routing_policy.py"
INSTALLED_ROUTING_RECOVERY = INSTALL_DIR / "routing_recovery.py"
INSTALLED_APP_DNS = INSTALL_DIR / "app_dns.py"
INSTALLED_FROZEN_DAEMON = INSTALL_DIR / "slipstreamd"
INSTALL_ATTESTATION_DIR = Path(
    "/Library/Application Support/dev.slipstream.tray"
)
INSTALL_ATTESTATION_PATH = INSTALL_ATTESTATION_DIR / "install-attestation.json"
INSTALL_ATTESTATION_SCHEMA_VERSION = 3
LAUNCHD_PLIST = Path("/Library/LaunchDaemons/dev.slipstream.tproxy.plist")
LAUNCHD_LABEL = "system/dev.slipstream.tproxy"
STATUS_PATH = Path("/var/run/slipstream.status")
AUTO_GEPH_STATE_PATH = Path("/var/run/slipstream-autogeph.json")
PF_TOKEN_PATH = Path("/var/run/slipstream-pf.token")
PF_SKIP_LEASE_PATH = Path("/var/run/slipstream-pf-lo0-skip.json")
TGWS_LINK_PATH = Path("/var/run/slipstream-tgws.link")
LOG_PATH = Path("/var/log/slipstream.log")
SENTINEL_TARGET_PORT = 18444
SENTINEL_PROXY_PORT = 19444
STOP_MARKER = b"__stop__"
TOKEN_RE = re.compile(r"Token\s*:\s*(\d+)", re.IGNORECASE)
RUNTIME_REARM_SIGNAL = signal.SIGUSR1
DISPOSABLE_WAKE_MARKER_ENV = "SLIPSTREAM_DISPOSABLE_WAKE_MARKER_PATH"
DISPOSABLE_WAKE_MARKER_DIRECTORY = Path("/var/run")
DISPOSABLE_WAKE_MARKER_PREFIX = "slipstream-lifecycle-wake-"
LIFECYCLE_SOAK_CYCLES = 2
HTTPS_PROBE_URL = "https://github.com/robots.txt"
HTTPS_PROBE_MIN_BYTES = 32
CHROME_EXECUTABLE = Path(
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
)
CHROME_PROBE_MIN_BYTES = 32
CHROME_PROBE_MARKER = b"User-agent:"
CHROME_PAGE_TIMEOUT_MS = 15_000
CHROME_PROBE_TIMEOUT = 45
CHROME_CAPTURE_LIMIT = 1_048_576
CHROME_PROCESS_STOP_TIMEOUT = 2
CHROME_SIGNAL_PERMISSION_EXIT = 4
CHROME_PID_SIGNAL_HELPER = """\
import os
import sys

expected_pgid = int(sys.argv[1])
signal_number = int(sys.argv[2])
denied = []
for raw_pid in sys.argv[3:]:
    pid = int(raw_pid)
    try:
        if os.getpgid(pid) != expected_pgid:
            continue
        os.kill(pid, signal_number)
    except ProcessLookupError:
        continue
    except PermissionError as exc:
        denied.append(f"pid={pid}: {exc}")
if denied:
    print("; ".join(denied), file=sys.stderr)
    raise SystemExit(4)
"""
SAFARI_PROBE_MIN_BYTES = 32
SAFARI_PROBE_MARKER = "User-agent:"
SAFARI_TCP_PROTOCOLS = frozenset(("h2", "http/1.1"))
SAFARI_COMMAND_TIMEOUT = 30
SAFARI_EXECUTABLE = Path("/Applications/Safari.app/Contents/MacOS/Safari")
SAFARI_PROCESS_NAME = "Safari"
SAFARI_PROCESS_START_TIMEOUT = 10.0
SAFARI_PROCESS_STOP_TIMEOUT = 3.0
WEBDRIVER_RESPONSE_LIMIT = 1_048_576
TRAY_START_TIMEOUT = 15.0
RESOLVER_DIRECTORY = Path("/etc/resolver")
STALLED_RESOLVER_DOMAIN = "example.com"
STALLED_RESOLVER_QUERY_TIMEOUT = 10.0


class LifecycleError(RuntimeError):
    """A lifecycle safety condition or assertion failed."""


WEBDRIVER_ERROR_CODES = frozenset({
    "detached shadow root", "element click intercepted", "element not interactable",
    "insecure certificate", "invalid argument", "invalid cookie domain",
    "invalid element state", "invalid selector", "invalid session id",
    "javascript error", "move target out of bounds", "no such alert",
    "no such cookie", "no such element", "no such frame", "no such shadow root",
    "no such window", "script timeout", "session not created",
    "stale element reference", "timeout", "unable to capture screen",
    "unable to set cookie", "unexpected alert open", "unknown command",
    "unknown error", "unknown method", "unsupported operation",
})
WEBDRIVER_EXCEPTION_CLASSES = frozenset({
    "LifecycleError", "WebDriverRequestError", "LiveSiteError", "TimeoutError",
    "ConnectionError", "ConnectionRefusedError", "ConnectionResetError",
    "BrokenPipeError", "OSError", "HTTPException", "RemoteDisconnected",
    "BadStatusLine", "IncompleteRead", "JSONDecodeError", "UnicodeDecodeError",
})


class WebDriverRequestError(LifecycleError):
    """Request failure with separate, bounded public diagnostic metadata."""

    def __init__(self, message: str, *, http_status: object = None,
                 webdriver_error: object = None) -> None:
        super().__init__(message)
        self.http_status = (
            http_status if type(http_status) is int and 100 <= http_status <= 599 else None
        )
        self.webdriver_error = (
            webdriver_error if isinstance(webdriver_error, str)
            and webdriver_error in WEBDRIVER_ERROR_CODES else None
        )


def webdriver_failure_details(error: BaseException | None) -> dict[str, object]:
    """Never serialize exception text, response bodies, URLs or identifiers."""
    if error is None:
        return {"exception_class": None, "http_status": None, "webdriver_error": None}
    cause = error.__cause__ if isinstance(error, WebDriverRequestError) else None
    name = type(cause if cause is not None else error).__name__
    http_status = getattr(error, "http_status", None) if isinstance(error, WebDriverRequestError) else None
    code = getattr(error, "webdriver_error", None) if isinstance(error, WebDriverRequestError) else None
    return {
        "exception_class": name if name in WEBDRIVER_EXCEPTION_CLASSES else "Exception",
        "http_status": http_status if type(http_status) is int and 100 <= http_status <= 599 else None,
        "webdriver_error": code if isinstance(code, str) and code in WEBDRIVER_ERROR_CODES else None,
    }


@dataclass(frozen=True)
class ChromeProcessGroupMember:
    pid: int
    uid: int
    state: str
    executable: str


@dataclass(frozen=True)
class ChromeCapture:
    loaded: bool
    timed_out: bool
    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class LifecycleTarget:
    name: str
    install_command: tuple[str, ...]
    uninstall_command: tuple[str, ...]
    installed_program_prefix: tuple[str, ...]
    required_installed_paths: tuple[Path, ...]
    tray_executable: Path | None = None
    attested_installed_path: Path | None = None
    attestation_source_path: Path | None = None
    attested_mode: int | None = None


def _refresh_system_resolver_cache() -> None:
    commands = (
        ("/usr/bin/dscacheutil", "-flushcache"),
        ("/usr/bin/killall", "-HUP", "mDNSResponder"),
    )
    for command in commands:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "unknown error").strip()
            raise LifecycleError(
                f"resolver cache refresh failed ({result.returncode}): "
                f"{' '.join(command)}: {detail}"
            )


class StalledSystemResolver:
    """Scoped DNS blackhole for one baseline host on a disposable runner."""

    def __init__(
        self,
        resolver_directory: Path = RESOLVER_DIRECTORY,
        domain: str = STALLED_RESOLVER_DOMAIN,
    ) -> None:
        self.resolver_directory = resolver_directory
        self.domain = domain
        self.path = resolver_directory / domain
        self.listener: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.query_event = threading.Event()
        self.status_at_query: dict | None = None
        self.original: tuple[bytes, int, int, int] | None = None
        self.created_directory = False
        self.configured = False

    @property
    def port(self) -> int:
        if self.listener is None:
            raise LifecycleError("stalled resolver listener is not running")
        return int(self.listener.getsockname()[1])

    def _replace_config(
        self,
        data: bytes,
        mode: int,
        owner: tuple[int, int] | None = None,
    ) -> None:
        fd, raw_path = tempfile.mkstemp(
            dir=self.resolver_directory,
            prefix=f".{self.domain}.slipstream-",
        )
        temp_path = Path(raw_path)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, mode)
            if owner is not None and os.geteuid() == 0:
                os.chown(temp_path, *owner)
            os.replace(temp_path, self.path)
        finally:
            temp_path.unlink(missing_ok=True)

    def _serve(self) -> None:
        assert self.listener is not None
        self.listener.settimeout(0.2)
        while not self.stop_event.is_set():
            try:
                self.listener.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if not self.query_event.is_set():
                self.status_at_query = _read_status()
                self.query_event.set()

    def start(self) -> None:
        if self.listener is not None:
            raise LifecycleError("stalled resolver fixture is already running")
        if self.resolver_directory.exists():
            directory_stat = self.resolver_directory.lstat()
            if not stat.S_ISDIR(directory_stat.st_mode):
                raise LifecycleError(
                    f"resolver directory is not a real directory: "
                    f"{self.resolver_directory}"
                )
        else:
            self.resolver_directory.mkdir(mode=0o755)
            self.created_directory = True
        if os.path.lexists(self.path):
            path_stat = self.path.lstat()
            if not stat.S_ISREG(path_stat.st_mode):
                raise LifecycleError(
                    f"resolver fixture refuses non-regular path: {self.path}"
                )
            self.original = (
                self.path.read_bytes(),
                stat.S_IMODE(path_stat.st_mode),
                path_stat.st_uid,
                path_stat.st_gid,
            )

        try:
            self.listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.listener.bind(("127.0.0.1", 0))
            self.thread = threading.Thread(
                target=self._serve,
                name="slipstream-dns-blackhole",
                daemon=True,
            )
            self.thread.start()
            config = (
                f"nameserver 127.0.0.1\nport {self.port}\ntimeout 30\n"
            ).encode("ascii")
            self._replace_config(config, 0o644)
            self.configured = True
            _refresh_system_resolver_cache()
        except BaseException:
            self.stop()
            raise

    def assert_observed(self, timeout: float = STALLED_RESOLVER_QUERY_TIMEOUT) -> None:
        if not self.query_event.wait(timeout):
            raise LifecycleError(
                f"system resolver never queried the stalled {self.domain} fixture"
            )
        daemon = _daemon_status(self.status_at_query)
        if not daemon or daemon.get("state") != "dormant":
            raise LifecycleError(
                "daemon did not publish safe dormant status before system DNS: "
                f"{self.status_at_query!r}"
            )
        if int(daemon.get("pid") or 0) <= 0:
            raise LifecycleError("startup status omitted the daemon pid")

    def stop(self) -> None:
        restore_error: BaseException | None = None
        try:
            if self.configured:
                if self.original is None:
                    self.path.unlink(missing_ok=True)
                else:
                    data, mode, uid, gid = self.original
                    self._replace_config(data, mode, (uid, gid))
                _refresh_system_resolver_cache()
        except BaseException as exc:
            restore_error = exc
        finally:
            self.stop_event.set()
            if self.listener is not None:
                self.listener.close()
            if self.thread is not None:
                self.thread.join(timeout=2)
            self.listener = None
            self.thread = None
            self.configured = False
            if self.created_directory:
                try:
                    self.resolver_directory.rmdir()
                except OSError:
                    pass
        if restore_error is not None:
            raise restore_error


@contextmanager
def stalled_system_resolver(enabled: bool) -> Iterator[StalledSystemResolver | None]:
    if not enabled:
        yield None
        return
    _require_disposable_ci()
    fixture = StalledSystemResolver()
    fixture.start()
    try:
        yield fixture
    finally:
        fixture.stop()


def script_target() -> LifecycleTarget:
    return LifecycleTarget(
        name="script",
        install_command=(sys.executable, str(SOURCE_DAEMON), "--install"),
        uninstall_command=(
            str(INSTALLED_PYTHON),
            str(INSTALLED_DAEMON),
            "--uninstall",
        ),
        installed_program_prefix=(str(INSTALLED_PYTHON), str(INSTALLED_DAEMON)),
        required_installed_paths=(
            INSTALLED_PYTHON,
            INSTALLED_DAEMON,
            INSTALLED_GEPH_BACKEND,
            INSTALLED_PF_ADAPTER,
            INSTALLED_PRIMES,
            INSTALLED_ROUTING_POLICY,
            INSTALLED_ROUTING_RECOVERY,
            INSTALLED_APP_DNS,
        ),
        attested_installed_path=INSTALLED_DAEMON,
        attestation_source_path=SOURCE_DAEMON,
        attested_mode=0o600,
    )


def packaged_app_target(app_bundle: Path) -> LifecycleTarget:
    try:
        app_bundle = app_bundle.expanduser().resolve(strict=True)
    except OSError as exc:
        raise LifecycleError(f"packaged app does not exist: {app_bundle}") from exc
    if not app_bundle.is_dir() or app_bundle.suffix != ".app":
        raise LifecycleError(f"packaged lifecycle target must be a .app: {app_bundle}")
    if app_bundle == INSTALL_DIR or INSTALL_DIR in app_bundle.parents:
        raise LifecycleError("packaged lifecycle source cannot be inside the install dir")

    daemon = app_bundle / "Contents" / "Resources" / "slipstreamd" / "slipstreamd"
    if not daemon.is_file() or not os.access(daemon, os.X_OK):
        raise LifecycleError(f"packaged app has no executable frozen daemon: {daemon}")
    tray = app_bundle / "Contents" / "MacOS" / "slipstream"
    if not tray.is_file() or not os.access(tray, os.X_OK):
        raise LifecycleError(f"packaged app has no executable tray: {tray}")

    return LifecycleTarget(
        name="packaged-app",
        install_command=(str(daemon), "--install"),
        uninstall_command=(str(INSTALLED_FROZEN_DAEMON), "--uninstall"),
        installed_program_prefix=(str(INSTALLED_FROZEN_DAEMON),),
        required_installed_paths=(INSTALLED_FROZEN_DAEMON,),
        tray_executable=tray,
        attested_installed_path=INSTALLED_FROZEN_DAEMON,
        attestation_source_path=daemon,
        attested_mode=0o700,
    )


def recovery_command(target: LifecycleTarget) -> tuple[str, ...]:
    if not target.uninstall_command or target.uninstall_command[-1] != "--uninstall":
        raise LifecycleError("target has no exact owned recovery command")
    return (*target.uninstall_command[:-1], "--recover-network")


def source_stop_command(target: LifecycleTarget) -> tuple[str, ...]:
    if not target.install_command or target.install_command[-1] != "--install":
        raise LifecycleError("target has no exact source stop command")
    return (*target.install_command[:-1], "--stop")


def launchd_job_absent(result: subprocess.CompletedProcess[str]) -> bool:
    if result.returncode == 0:
        return False
    detail = f"{result.stdout or ''}\n{result.stderr or ''}".lower()
    return "could not find service" in detail


def validate_system_command(
    command: Sequence[str],
    target: LifecycleTarget | None = None,
) -> None:
    target = target or script_target()
    command = tuple(map(str, command))
    allowed = {
        target.install_command,
        target.uninstall_command,
        recovery_command(target),
        source_stop_command(target),
        ("/bin/launchctl", "disable", LAUNCHD_LABEL),
        ("/bin/launchctl", "bootout", "system", str(LAUNCHD_PLIST)),
        ("/bin/launchctl", "bootout", LAUNCHD_LABEL),
        ("/bin/launchctl", "bootstrap", "system", str(LAUNCHD_PLIST)),
        ("/bin/launchctl", "kickstart", "-k", LAUNCHD_LABEL),
        ("/bin/launchctl", "print", LAUNCHD_LABEL),
    }
    if command not in allowed:
        raise LifecycleError("unsupported lifecycle command: " + " ".join(command))


class SystemRunner:
    def __init__(self, target: LifecycleTarget | None = None) -> None:
        self.target = target or script_target()
        self.commands: list[tuple[str, ...]] = []

    def run(
        self,
        command: Sequence[str],
        *,
        check: bool = True,
        timeout: int = 180,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = tuple(map(str, command))
        validate_system_command(command, self.target)
        self.commands.append(command)
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=env,
        )
        if check and result.returncode != 0:
            output = (result.stdout + "\n" + result.stderr).strip().splitlines()[-30:]
            raise LifecycleError(
                f"command failed ({result.returncode}): {' '.join(command)}\n"
                + "\n".join(output)
            )
        return result

    def audit_log(self) -> list[str]:
        return [" ".join(command) for command in self.commands]


class PersistentSentinelConnection:
    def __init__(self, target_port: int, proxy_port: int, uid: int, gid: int) -> None:
        self.target_port = target_port
        self.proxy_port = proxy_port
        self.uid = uid
        self.gid = gid
        self.connection: socket.socket | None = None
        self.child_pid: int | None = None
        self.child_error_fd: int | None = None
        self.counter = 0

    def start(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.settimeout(6)
        listener.bind(("127.0.0.1", self.proxy_port))
        listener.listen(1)
        error_read, error_write = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                listener.close()
                os.close(error_read)
                os.setgroups([])
                os.setgid(self.gid)
                os.setuid(self.uid)
                with socket.create_connection(
                    (pf.TEST_DESTINATION, self.target_port), timeout=5
                ) as client:
                    # launchd restart can legitimately take more than ten
                    # seconds. Once connected, wait indefinitely so only a real
                    # EOF/error (or the explicit STOP marker) ends the sentinel.
                    client.settimeout(None)
                    while True:
                        data = client.recv(4096)
                        if not data or data == STOP_MARKER:
                            break
                        client.sendall(data)
                os._exit(0)
            except BaseException as exc:
                try:
                    os.write(error_write, repr(exc).encode("utf-8", errors="replace")[:1000])
                except OSError:
                    pass
                os._exit(3)

        os.close(error_write)
        os.set_blocking(error_read, False)
        self.child_error_fd = error_read
        self.child_pid = pid
        try:
            connection, _ = listener.accept()
            connection.settimeout(6)
            self.connection = connection
        except BaseException:
            self._stop_child()
            raise
        finally:
            listener.close()
        self.check("connected")

    def check(self, label: str) -> None:
        if self.connection is None:
            raise LifecycleError("sentinel connection is not open")
        self.counter += 1
        payload = f"sentinel:{self.counter}:{label}\n".encode("ascii")
        try:
            self.connection.sendall(payload)
            received = bytearray()
            while len(received) < len(payload):
                chunk = self.connection.recv(len(payload) - len(received))
                if not chunk:
                    break
                received.extend(chunk)
        except OSError as exc:
            raise LifecycleError(f"sentinel connection broke after {label}") from exc
        if bytes(received) != payload:
            child = "running"
            if self.child_pid is not None:
                pid, status = os.waitpid(self.child_pid, os.WNOHANG)
                if pid:
                    self.child_pid = None
                    child = f"exited:{os.waitstatus_to_exitcode(status)}"
            detail = b""
            if self.child_error_fd is not None:
                try:
                    detail = os.read(self.child_error_fd, 1000)
                except BlockingIOError:
                    pass
            raise LifecycleError(
                f"sentinel echo mismatch after {label}; "
                f"received={bytes(received)!r}; child={child}; detail={detail!r}"
            )

    def _stop_child(self) -> None:
        if self.child_pid is None:
            return
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            pid, _ = os.waitpid(self.child_pid, os.WNOHANG)
            if pid:
                self.child_pid = None
                return
            time.sleep(0.05)
        try:
            os.kill(self.child_pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        os.waitpid(self.child_pid, 0)
        self.child_pid = None

    def close(self) -> None:
        if self.connection is not None:
            try:
                self.connection.sendall(STOP_MARKER)
            except OSError:
                pass
            self.connection.close()
            self.connection = None
        self._stop_child()
        if self.child_error_fd is not None:
            os.close(self.child_error_fd)
            self.child_error_fd = None


def _require_disposable_ci() -> None:
    expected = {
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "SLIPSTREAM_DISPOSABLE_CI": "1",
    }
    missing = [name for name, value in expected.items() if os.environ.get(name) != value]
    if missing:
        raise LifecycleError(
            "installed lifecycle smoke is restricted to disposable GitHub Actions: "
            + ", ".join(missing)
        )
    if os.geteuid() != 0:
        raise LifecycleError("installed lifecycle smoke requires sudo")


def _read_status() -> dict | None:
    try:
        return json.loads(STATUS_PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return None


def _daemon_status(status: dict | None) -> dict | None:
    if not isinstance(status, dict):
        return None
    if status.get("schema_version") == 2:
        daemon = status.get("daemon")
        return daemon if isinstance(daemon, dict) else None
    return status


def _recovery_status(status: dict | None) -> dict | None:
    if not isinstance(status, dict) or status.get("schema_version") != 2:
        return None
    recovery = status.get("recovery")
    return recovery if isinstance(recovery, dict) else None


def _wait_for_status(
    expected: str,
    *,
    previous_pid: int | None = None,
    timeout: float = 60,
) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _read_status()
        daemon = _daemon_status(last)
        if daemon and daemon.get("state") == expected:
            pid = int(daemon.get("pid") or 0)
            updated_at = daemon.get("updated_at", daemon.get("ts", 0))
            fresh = time.time() - float(updated_at or 0) < 15
            changed = previous_pid is None or (pid and pid != previous_pid)
            if fresh and changed:
                return daemon
        time.sleep(0.5)
    raise LifecycleError(f"daemon did not reach {expected}; last status={last!r}")


def _wait_for_same_daemon(
    expected: str,
    *,
    expected_pid: int,
    updated_after: float,
    timeout: float = 20,
) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _read_status()
        daemon = _daemon_status(last)
        if daemon:
            pid = int(daemon.get("pid") or 0)
            updated_at = float(daemon.get("updated_at", daemon.get("ts", 0)) or 0)
            if (
                daemon.get("state") == expected
                and pid == expected_pid
                and updated_at > updated_after
                and time.time() - updated_at < 15
            ):
                return daemon
        time.sleep(0.2)
    raise LifecycleError(
        f"daemon {expected_pid} stopped publishing {expected}; last status={last!r}"
    )


def _wait_for_rearm(
    expected_reason: str,
    *,
    expected_pid: int,
    previous_count: int,
    timeout: float = 20,
) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _read_status()
        daemon = _daemon_status(last)
        recovery = _recovery_status(last)
        if daemon and recovery:
            pid = int(daemon.get("pid") or 0)
            updated_at = float(daemon.get("updated_at", daemon.get("ts", 0)) or 0)
            count = int(recovery.get("count") or 0)
            if (
                daemon.get("state") == "active"
                and pid == expected_pid
                and time.time() - updated_at < 15
                and count > previous_count
                and recovery.get("last_action") == expected_reason
            ):
                return last
        time.sleep(0.2)
    raise LifecycleError(
        f"daemon did not record {expected_reason} rearm; last status={last!r}"
    )


def _process_command_for_pid(pid: int) -> str:
    result = subprocess.run(
        ("/bin/ps", "-p", str(pid), "-o", "command="),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def _process_identity_for_pid(pid: int) -> tuple[int, str] | None:
    result = subprocess.run(
        ("/bin/ps", "-p", str(pid), "-o", "uid=", "-o", "command="),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    line = result.stdout.strip() if result.returncode == 0 else ""
    parts = line.split(None, 1)
    if len(parts) != 2:
        return None
    try:
        return int(parts[0]), parts[1]
    except ValueError:
        return None


def _assert_owned_tray_pid(executable: Path, pid: int, uid: int) -> None:
    identity = _process_identity_for_pid(pid)
    try:
        expected = str(executable.resolve(strict=True))
    except OSError as exc:
        raise LifecycleError(f"packaged tray executable disappeared: {executable}") from exc
    owned = False
    if identity is not None:
        actual_uid, command = identity
        owned = actual_uid == uid and (
            command == expected or command.startswith(expected + " ")
        )
    if not owned:
        raise LifecycleError(
            f"refusing to signal unowned tray pid {pid}: identity={identity!r}"
        )


def _user_environment(uid: int) -> tuple[dict[str, str], Path]:
    try:
        account = pwd.getpwuid(uid)
    except KeyError as exc:
        raise LifecycleError(f"cannot resolve original user id {uid}") from exc
    environment = {
        "HOME": account.pw_dir,
        "USER": account.pw_name,
        "LOGNAME": account.pw_name,
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": os.environ.get("LANG", "en_US.UTF-8"),
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "SLIPSTREAM_DISPOSABLE_CI": "1",
    }
    if os.environ.get("TMPDIR"):
        environment["TMPDIR"] = os.environ["TMPDIR"]
    return environment, Path(account.pw_dir)


class PackagedTrayProcess:
    def __init__(self, executable: Path, uid: int, gid: int) -> None:
        self.executable = executable.resolve(strict=True)
        self.uid = uid
        self.gid = gid
        self.process: subprocess.Popen | None = None
        self.log = None

    def _log_tail(self) -> str:
        if self.log is None:
            return ""
        self.log.flush()
        self.log.seek(0)
        return self.log.read().decode("utf-8", errors="replace")[-2000:]

    def start(self) -> int:
        if self.process is not None:
            raise LifecycleError("packaged tray is already running")
        environment, home = _user_environment(self.uid)
        self.log = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            (str(self.executable),),
            cwd=home,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=self.log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            user=self.uid,
            group=self.gid,
            extra_groups=(),
        )
        deadline = time.monotonic() + TRAY_START_TIMEOUT
        owned_since = None
        last_error = ""
        while time.monotonic() < deadline:
            returncode = self.process.poll()
            if returncode is not None:
                detail = self._log_tail()
                self._close_handles()
                raise LifecycleError(
                    f"packaged tray exited during startup ({returncode}): {detail}"
                )
            try:
                _assert_owned_tray_pid(self.executable, self.process.pid, self.uid)
                owned_since = owned_since or time.monotonic()
                if time.monotonic() - owned_since >= 2:
                    return self.process.pid
            except LifecycleError as exc:
                last_error = str(exc)
                owned_since = None
            time.sleep(0.2)
        detail = self._log_tail()
        self.stop()
        raise LifecycleError(
            f"packaged tray did not remain active: {last_error}; log={detail}"
        )

    def crash(self) -> None:
        if self.process is None:
            raise LifecycleError("packaged tray is not running")
        _assert_owned_tray_pid(self.executable, self.process.pid, self.uid)
        os.kill(self.process.pid, signal.SIGKILL)
        self.process.wait(timeout=5)
        self._close_handles()

    def stop(self) -> None:
        if self.process is None:
            self._close_handles()
            return
        if self.process.poll() is None:
            _assert_owned_tray_pid(self.executable, self.process.pid, self.uid)
            os.kill(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _assert_owned_tray_pid(self.executable, self.process.pid, self.uid)
                os.kill(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=5)
        self._close_handles()

    def _close_handles(self) -> None:
        self.process = None
        if self.log is not None:
            self.log.close()
            self.log = None


def _probe_suffix(label: str) -> str:
    return re.sub(r"[^a-z0-9-]", "-", label.lower()).strip("-") or "probe"


def _https_probe_command(label: str) -> tuple[str, ...]:
    suffix = _probe_suffix(label)
    return (
        "/usr/bin/curl",
        "--silent",
        "--show-error",
        "--fail",
        "--location",
        "--ipv4",
        "--http1.1",
        "--noproxy",
        "*",
        "--connect-timeout",
        "10",
        "--max-time",
        "30",
        "--header",
        "Cache-Control: no-cache",
        f"{HTTPS_PROBE_URL}?slipstream-lifecycle={suffix}",
    )


def _run_https_probe(uid: int, gid: int, label: str) -> int:
    environment, home = _user_environment(uid)
    result = subprocess.run(
        _https_probe_command(label),
        cwd=home,
        env=environment,
        capture_output=True,
        check=False,
        timeout=35,
        user=uid,
        group=gid,
        extra_groups=(),
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")[-1000:]
        raise LifecycleError(f"HTTPS client probe {label} failed: {detail}")
    if len(result.stdout) < HTTPS_PROBE_MIN_BYTES:
        raise LifecycleError(
            f"HTTPS client probe {label} returned only {len(result.stdout)} bytes"
        )
    return len(result.stdout)


def _chrome_probe_command(
    executable: Path,
    profile_dir: Path,
    label: str,
) -> tuple[str, ...]:
    suffix = _probe_suffix(label)
    return (
        str(executable),
        "--headless",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-features=MediaRouter,OptimizationHints,Translate",
        "--disable-quic",
        "--disable-sync",
        "--metrics-recording-only",
        "--no-default-browser-check",
        "--no-first-run",
        "--no-proxy-server",
        "--password-store=basic",
        f"--user-data-dir={profile_dir}",
        f"--timeout={CHROME_PAGE_TIMEOUT_MS}",
        "--dump-dom",
        f"{HTTPS_PROBE_URL}?slipstream-chrome={suffix}",
    )


@contextmanager
def _chrome_operation(operation: str) -> Iterator[None]:
    try:
        yield
    except ProcessLookupError:
        raise
    except LifecycleError:
        raise
    except OSError as exc:
        raise LifecycleError(
            f"Chrome operation {operation} failed: {type(exc).__name__}: {exc}"
        ) from exc


def _read_capture(capture, *, tail: bool = False) -> bytes:
    operation = "capture-read-tail" if tail else "capture-read"
    with _chrome_operation(operation):
        size = os.fstat(capture.fileno()).st_size
        length = min(size, CHROME_CAPTURE_LIMIT)
        offset = max(0, size - length) if tail else 0
        return os.pread(capture.fileno(), length, offset)


def _chrome_process_group_members(
    process_group: int,
) -> tuple[ChromeProcessGroupMember, ...]:
    result = subprocess.run(
        ("/bin/ps", "-axo", "pid=,pgid=,uid=,stat=,comm="),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        timeout=CHROME_PROCESS_STOP_TIMEOUT,
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")[-1000:].strip()
        raise LifecycleError(
            f"Chrome process-group inspection failed ({result.returncode}): {detail}"
        )

    members = []
    for raw_line in result.stdout.decode("utf-8", errors="replace").splitlines():
        fields = raw_line.strip().split(None, 4)
        if len(fields) != 5:
            if raw_line.strip():
                raise LifecycleError(
                    f"invalid Chrome process-group row: {raw_line!r}"
                )
            continue
        try:
            pid = int(fields[0])
            observed_group = int(fields[1])
            uid = int(fields[2])
        except ValueError as exc:
            raise LifecycleError(
                f"invalid Chrome process-group row: {raw_line!r}"
            ) from exc
        if observed_group == process_group:
            members.append(
                ChromeProcessGroupMember(
                    pid=pid,
                    uid=uid,
                    state=fields[3],
                    executable=fields[4],
                )
            )
    return tuple(sorted(members, key=lambda member: member.pid))


def _signal_owned_chrome_processes(
    process_group: int,
    signal_number: int,
    *,
    uid: int | None,
    gid: int | None,
) -> bool:
    identity = {}
    if uid is None:
        uid = os.geteuid()
    else:
        if gid is None:
            raise LifecycleError("Chrome signal helper requires a group ID")
        # Signals require the exact browser UID, not directory group membership.
        identity = {
            "user": uid,
            "group": gid,
            "extra_groups": (),
        }

    members = _chrome_process_group_members(process_group)
    owned_pids = tuple(member.pid for member in members if member.uid == uid)
    if not owned_pids:
        return False

    result = subprocess.run(
        (
            sys.executable,
            "-I",
            "-c",
            CHROME_PID_SIGNAL_HELPER,
            str(process_group),
            str(signal_number),
            *(str(pid) for pid in owned_pids),
        ),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        timeout=CHROME_PROCESS_STOP_TIMEOUT,
        **identity,
    )
    if result.returncode == 0:
        return True

    detail = result.stderr.decode("utf-8", errors="replace")[-1000:].strip()
    message = (
        f"owned-PID signal helper exited {result.returncode}"
        f" for pgid={process_group} signal={signal_number} pids={owned_pids}"
    )
    if detail:
        message = f"{message}: {detail}"
    if result.returncode == CHROME_SIGNAL_PERMISSION_EXIT:
        raise PermissionError(errno.EPERM, message)
    raise OSError(errno.EIO, message)


def _stop_owned_chrome_process_group(
    process: subprocess.Popen,
    process_group: int,
    *,
    uid: int | None = None,
    gid: int | None = None,
) -> None:
    if process_group != process.pid:
        with _chrome_operation("process-leader-kill-after-group-mismatch"):
            process.kill()
        with _chrome_operation("process-leader-wait-after-group-mismatch"):
            process.wait(timeout=CHROME_PROCESS_STOP_TIMEOUT)
        raise LifecycleError(
            "Chrome process group mismatch: "
            f"pid={process.pid} pgid={process_group}"
        )

    with _chrome_operation("process-group-term"):
        _signal_owned_chrome_processes(
            process_group,
            signal.SIGTERM,
            uid=uid,
            gid=gid,
        )
    try:
        with _chrome_operation("process-leader-wait-after-term"):
            process.wait(timeout=CHROME_PROCESS_STOP_TIMEOUT)
    except subprocess.TimeoutExpired:
        with _chrome_operation("process-group-kill-after-timeout"):
            _signal_owned_chrome_processes(
                process_group,
                signal.SIGKILL,
                uid=uid,
                gid=gid,
            )
        with _chrome_operation("process-leader-wait-after-kill"):
            process.wait(timeout=CHROME_PROCESS_STOP_TIMEOUT)
    else:
        # Chrome helpers inherit the dedicated process group. The browser can
        # exit before a helper that still owns a capture descriptor.
        with _chrome_operation("process-group-kill-after-leader-exit"):
            _signal_owned_chrome_processes(
                process_group,
                signal.SIGKILL,
                uid=uid,
                gid=gid,
            )


def _capture_chrome_output(
    command: Sequence[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    uid: int | None,
    gid: int | None,
    timeout: float = CHROME_PROBE_TIMEOUT,
    completion_probe=None,
) -> ChromeCapture:
    with _chrome_operation("capture-files-create"):
        stdout_capture = tempfile.TemporaryFile()
        stderr_capture = tempfile.TemporaryFile()
    process = None
    process_group = None
    loaded = False
    timed_out = False
    try:
        identity = {}
        if uid is not None:
            # Profiles belong to this UID; basic password storage needs no extra
            # groups. Match the tray/worker probes and never inherit root groups.
            identity = {
                "user": uid,
                "group": gid,
                "extra_groups": (),
            }
        with _chrome_operation("spawn"):
            process = subprocess.Popen(
                tuple(command),
                cwd=cwd,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout_capture,
                stderr=stderr_capture,
                start_new_session=True,
                **identity,
            )
        process_group = process.pid
        try:
            with _chrome_operation("process-group-verify"):
                actual_process_group = os.getpgid(process.pid)
        except ProcessLookupError:
            process.wait(timeout=CHROME_PROCESS_STOP_TIMEOUT)
        else:
            if actual_process_group != process_group:
                _stop_owned_chrome_process_group(
                    process,
                    actual_process_group,
                    uid=uid,
                    gid=gid,
                )
        deadline = time.monotonic() + timeout
        while True:
            stdout = _read_capture(stdout_capture)
            loaded = bool(completion_probe and completion_probe()) or (
                completion_probe is None
                and len(stdout) >= CHROME_PROBE_MIN_BYTES
                and CHROME_PROBE_MARKER in stdout
            )
            if loaded:
                break
            if process.poll() is not None:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            time.sleep(min(0.1, remaining))
    finally:
        try:
            if process is not None and process_group is not None:
                _stop_owned_chrome_process_group(
                    process,
                    process_group,
                    uid=uid,
                    gid=gid,
                )
        finally:
            stdout = _read_capture(stdout_capture)
            stderr = _read_capture(stderr_capture, tail=True)
            with _chrome_operation("capture-files-close"):
                stdout_capture.close()
                stderr_capture.close()

    if process is None:
        raise LifecycleError("Chrome process did not start")
    loaded = loaded or bool(completion_probe and completion_probe()) or (
        completion_probe is None
        and len(stdout) >= CHROME_PROBE_MIN_BYTES
        and CHROME_PROBE_MARKER in stdout
    )
    return ChromeCapture(
        loaded=loaded,
        timed_out=timed_out,
        returncode=process.returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _run_chrome_probe(
    uid: int,
    gid: int,
    label: str,
    executable: Path = CHROME_EXECUTABLE,
) -> int:
    with _chrome_operation("executable-preflight"):
        try:
            executable = executable.resolve(strict=True)
        except FileNotFoundError as exc:
            raise LifecycleError(
                f"Chrome executable is unavailable: {executable}"
            ) from exc
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise LifecycleError(f"Chrome executable is not runnable: {executable}")

    with _chrome_operation("user-identity"):
        environment, home = _user_environment(uid)
    with _chrome_operation("profile-create"):
        profile_dir = Path(tempfile.mkdtemp(prefix="slipstream-chrome-"))
    try:
        with _chrome_operation("profile-ownership"):
            os.chown(profile_dir, uid, gid)
            profile_dir.chmod(0o700)
        result = _capture_chrome_output(
            _chrome_probe_command(executable, profile_dir, label),
            cwd=home,
            environment=environment,
            timeout=CHROME_PROBE_TIMEOUT,
            uid=uid,
            gid=gid,
        )
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)

    if result.loaded:
        return len(result.stdout)
    detail = (result.stdout + b"\n" + result.stderr).decode(
        "utf-8", errors="replace"
    )[-2000:]
    if result.timed_out:
        raise LifecycleError(f"Chrome probe {label} timed out: {detail}")
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")[-2000:]
        raise LifecycleError(f"Chrome probe {label} failed: {detail}")
    if len(result.stdout) < CHROME_PROBE_MIN_BYTES:
        raise LifecycleError(
            f"Chrome probe {label} returned only {len(result.stdout)} bytes"
        )
    if CHROME_PROBE_MARKER not in result.stdout:
        detail = result.stdout.decode("utf-8", errors="replace")[-1000:]
        raise LifecycleError(
            f"Chrome probe {label} did not load the expected page: {detail}"
        )
    return len(result.stdout)


def _validated_safaridriver_url(value: str | None) -> str | None:
    if value is None:
        return None
    parsed = urllib.parse.urlsplit(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise LifecycleError("SafariDriver URL has an invalid port") from exc
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or port is None
        or not 1 <= port <= 65535
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise LifecycleError(
            "SafariDriver URL must be an uncredentialed http://127.0.0.1:<port> endpoint"
        )
    return f"http://127.0.0.1:{port}"


def _webdriver_request(
    base_url: str,
    method: str,
    path: str,
    payload: dict | None = None,
    *,
    timeout: float = SAFARI_COMMAND_TIMEOUT,
) -> dict:
    base_url = _validated_safaridriver_url(base_url)
    if base_url is None:
        raise LifecycleError("SafariDriver URL is required")
    port = urllib.parse.urlsplit(base_url).port
    if port is None:
        raise LifecycleError("SafariDriver URL has no port")
    if not path.startswith("/") or ".." in path:
        raise LifecycleError(f"invalid WebDriver path: {path!r}")
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        body = response.read(WEBDRIVER_RESPONSE_LIMIT + 1)
    except (OSError, TimeoutError, http.client.HTTPException) as exc:
        raise WebDriverRequestError(
            f"SafariDriver {method} {path} failed: {exc}"
        ) from exc
    finally:
        connection.close()
    if len(body) > WEBDRIVER_RESPONSE_LIMIT:
        raise WebDriverRequestError(
            f"SafariDriver {method} {path} response is too large", http_status=response.status
        )
    if response.status >= 400:
        detail = body[:4000].decode("utf-8", errors="replace")
        try:
            parsed_error = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_error = None
        value = parsed_error.get("value") if isinstance(parsed_error, dict) else None
        code = value.get("error") if isinstance(value, dict) else None
        raise WebDriverRequestError(
            f"SafariDriver {method} {path} returned HTTP {response.status}: {detail}",
            http_status=response.status, webdriver_error=code,
        )
    try:
        result = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        detail = body[:1000].decode("utf-8", errors="replace")
        raise WebDriverRequestError(
            f"SafariDriver {method} {path} returned invalid JSON: {detail}",
            http_status=response.status,
        ) from exc
    if not isinstance(result, dict):
        raise WebDriverRequestError(
            f"SafariDriver {method} {path} returned a non-object", http_status=response.status
        )
    value = result.get("value")
    if isinstance(value, dict) and value.get("error"):
        raise WebDriverRequestError(
            f"SafariDriver {method} {path} failed: "
            f"{value.get('error')}: {value.get('message', '')}",
            http_status=response.status, webdriver_error=value.get("error"),
        )
    return result


def _assert_safaridriver_ready(base_url: str) -> None:
    result = _webdriver_request(base_url, "GET", "/status", timeout=5)
    value = result.get("value")
    if not isinstance(value, dict) or value.get("ready") is not True:
        raise LifecycleError(f"SafariDriver is not ready: {result!r}")


def _safari_pid_candidates() -> tuple[int, ...]:
    result = subprocess.run(
        ("/usr/bin/pgrep", "-x", SAFARI_PROCESS_NAME),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    if result.returncode == 1:
        return ()
    if result.returncode != 0:
        detail = result.stderr.strip()[-1000:]
        raise LifecycleError(f"cannot inspect Safari processes: {detail}")
    pids = []
    for line in result.stdout.splitlines():
        try:
            pid = int(line.strip())
        except ValueError as exc:
            raise LifecycleError(f"invalid Safari pid from pgrep: {line!r}") from exc
        if pid > 0:
            pids.append(pid)
    return tuple(sorted(set(pids)))


def _safari_process_identity_for_pid(pid: int) -> tuple[int, str, str] | None:
    result = subprocess.run(
        ("/bin/ps", "-p", str(pid), "-o", "uid=", "-o", "stat=", "-o", "command="),
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    line = result.stdout.strip() if result.returncode == 0 else ""
    parts = line.split(None, 2)
    if len(parts) != 3:
        return None
    try:
        return int(parts[0]), parts[1], parts[2]
    except ValueError:
        return None


def _safari_identity_is_terminal(
    identity: tuple[int, str, str] | None,
    uid: int,
) -> bool:
    if identity is None:
        return False
    actual_uid, state, _command = identity
    return actual_uid == uid and (state.startswith("Z") or "E" in state)


def _safari_identity_matches(
    identity: tuple[int, str, str] | None,
    uid: int,
) -> bool:
    if identity is None:
        return False
    actual_uid, _state, command = identity
    try:
        arguments = tuple(shlex.split(command))
    except ValueError:
        arguments = ()
    return bool(
        actual_uid == uid
        and arguments
        and _same_executable(arguments[0], str(SAFARI_EXECUTABLE))
    )


def _owned_safari_pids(uid: int) -> tuple[int, ...]:
    if not SAFARI_EXECUTABLE.is_file() or not os.access(SAFARI_EXECUTABLE, os.X_OK):
        raise LifecycleError(f"Safari executable is unavailable: {SAFARI_EXECUTABLE}")
    owned = []
    conflicts = []
    for pid in _safari_pid_candidates():
        identity = _safari_process_identity_for_pid(pid)
        if identity is None:
            continue
        if _safari_identity_is_terminal(identity, uid):
            continue
        if _safari_identity_matches(identity, uid):
            owned.append(pid)
        else:
            conflicts.append((pid, *identity))
    if conflicts:
        raise LifecycleError(
            f"refusing Safari process control with unexpected identities: {conflicts!r}"
        )
    return tuple(owned)


def _assert_no_safari_process(uid: int, label: str) -> None:
    if not SAFARI_EXECUTABLE.is_file() or not os.access(SAFARI_EXECUTABLE, os.X_OK):
        raise LifecycleError(f"Safari executable is unavailable: {SAFARI_EXECUTABLE}")
    # Absence is not established when pgrep observed a candidate but ps could
    # not identify it. Do not infer ownership or signal such a process.
    for pid in _safari_pid_candidates():
        identity = _safari_process_identity_for_pid(pid)
        if identity is not None and _safari_identity_is_terminal(identity, uid):
            continue
        if identity is None and not _safari_pid_candidates():
            # The process can exit between pgrep and ps. A successful fresh
            # empty snapshot proves absence; an unreadable/nonempty one does not.
            return
        raise LifecycleError(f"Safari probe {label} process absence is not verified")


def _wait_for_safari_process(uid: int, label: str) -> int:
    deadline = time.monotonic() + SAFARI_PROCESS_START_TIMEOUT
    while time.monotonic() < deadline:
        pids = _owned_safari_pids(uid)
        if len(pids) == 1:
            return pids[0]
        if len(pids) > 1:
            raise LifecycleError(
                f"Safari probe {label} started multiple browser processes: {pids}"
            )
        time.sleep(0.1)
    raise LifecycleError(f"Safari probe {label} did not start Safari")


def _safari_pid_is_owned(pid: int, uid: int) -> bool:
    identity = _safari_process_identity_for_pid(pid)
    if identity is None:
        return False
    if _safari_identity_is_terminal(identity, uid):
        return False
    if not _safari_identity_matches(identity, uid):
        raise LifecycleError(
            f"refusing to signal unowned Safari pid {pid}: identity={identity!r}"
        )
    return True


def _stop_owned_safari_process(pid: int, uid: int, label: str) -> None:
    deadline = time.monotonic() + SAFARI_PROCESS_STOP_TIMEOUT
    while time.monotonic() < deadline:
        if not _safari_pid_is_owned(pid, uid):
            return
        time.sleep(0.1)

    for stop_signal in (signal.SIGTERM, signal.SIGKILL):
        if not _safari_pid_is_owned(pid, uid):
            return
        try:
            os.kill(pid, stop_signal)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + SAFARI_PROCESS_STOP_TIMEOUT
        while time.monotonic() < deadline:
            if not _safari_pid_is_owned(pid, uid):
                return
            time.sleep(0.1)
    raise LifecycleError(f"Safari probe {label} could not stop owned pid {pid}")


def _run_safari_probe(base_url: str, label: str, uid: int) -> int:
    session_id = None
    safari_pid = None
    failure = None
    size = 0
    try:
        _assert_no_safari_process(uid, label)
        created = _webdriver_request(
            base_url,
            "POST",
            "/session",
            {
                "capabilities": {
                    "alwaysMatch": {
                        "browserName": "safari",
                        "pageLoadStrategy": "normal",
                    }
                }
            },
        )
        value = created.get("value")
        if isinstance(value, dict):
            session_id = value.get("sessionId")
        session_id = session_id or created.get("sessionId")
        if not isinstance(session_id, str) or not session_id:
            raise LifecycleError(
                f"SafariDriver did not return a session id: {created!r}"
            )
        safari_pid = _wait_for_safari_process(uid, label)
        encoded_session = urllib.parse.quote(session_id, safe="")
        _webdriver_request(
            base_url,
            "POST",
            f"/session/{encoded_session}/timeouts",
            {"pageLoad": 20_000, "script": 10_000},
        )
        suffix = _probe_suffix(label)
        _webdriver_request(
            base_url,
            "POST",
            f"/session/{encoded_session}/url",
            {"url": f"{HTTPS_PROBE_URL}?slipstream-safari={suffix}"},
        )
        source = _webdriver_request(
            base_url,
            "GET",
            f"/session/{encoded_session}/source",
        ).get("value")
        if not isinstance(source, str):
            raise LifecycleError("SafariDriver page source is not text")
        size = len(source.encode("utf-8"))
        if size < SAFARI_PROBE_MIN_BYTES:
            raise LifecycleError(
                f"Safari probe {label} returned only {size} bytes"
            )
        if SAFARI_PROBE_MARKER not in source:
            raise LifecycleError(
                f"Safari probe {label} did not load the expected page: {source[-1000:]}"
            )
        protocol = _webdriver_request(
            base_url,
            "POST",
            f"/session/{encoded_session}/execute/sync",
            {
                "script": (
                    "const entry = performance.getEntriesByType('navigation')[0]; "
                    "return entry ? entry.nextHopProtocol : '';"
                ),
                "args": [],
            },
        ).get("value")
        if protocol not in SAFARI_TCP_PROTOCOLS:
            raise LifecycleError(
                f"Safari probe {label} did not prove a TCP route: "
                f"nextHopProtocol={protocol!r}"
            )
    except BaseException as exc:
        failure = exc
    finally:
        cleanup_errors = []
        if session_id:
            encoded_session = urllib.parse.quote(session_id, safe="")
            try:
                _webdriver_request(
                    base_url,
                    "DELETE",
                    f"/session/{encoded_session}",
                    timeout=10,
                )
            except BaseException as exc:
                cleanup_errors.append(exc)
        if safari_pid is not None:
            try:
                _stop_owned_safari_process(safari_pid, uid, label)
            except BaseException as exc:
                cleanup_errors.append(exc)
        try:
            _assert_no_safari_process(uid, f"{label} cleanup")
        except BaseException as exc:
            cleanup_errors.append(exc)
        if cleanup_errors:
            cleanup_detail = "; ".join(str(error) for error in cleanup_errors)
            if failure is not None:
                raise LifecycleError(
                    f"{failure}; Safari cleanup failed: {cleanup_detail}"
                ) from failure
            raise LifecycleError(f"Safari cleanup failed: {cleanup_detail}")
    if failure is not None:
        raise failure
    return size


def _process_arguments_for_pid(pid: int) -> tuple[str, ...]:
    try:
        return tuple(shlex.split(_process_command_for_pid(pid)))
    except ValueError:
        return ()


def _same_executable(left: str, right: str) -> bool:
    if left == right:
        return True
    try:
        return os.path.samefile(left, right)
    except OSError:
        return False


def _assert_owned_daemon_pid(target: LifecycleTarget, pid: int) -> None:
    command = _process_command_for_pid(pid)
    try:
        arguments = tuple(shlex.split(command))
    except ValueError:
        arguments = ()
    expected = target.installed_program_prefix
    executable_matches = False
    if arguments and expected:
        executable_matches = _same_executable(arguments[0], expected[0])
        source_install = (
            len(expected) >= 2 and expected[1] == str(INSTALLED_DAEMON)
        )
        if source_install and not executable_matches:
            harness_arguments = _process_arguments_for_pid(os.getpid())
            executable_matches = bool(harness_arguments) and _same_executable(
                arguments[0], harness_arguments[0]
            )
    owned = (
        executable_matches
        and len(arguments) >= len(expected)
        and arguments[1:len(expected)] == expected[1:]
    )
    if not owned:
        raise LifecycleError(
            f"refusing to signal unowned pid {pid}: command={command!r}"
        )


def _assert_no_baseline_resolver_helpers(target: LifecycleTarget) -> None:
    result = subprocess.run(
        ("/bin/ps", "-axo", "pid=,command="),
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if result.returncode != 0:
        raise LifecycleError("cannot inspect baseline resolver helper processes")
    expected = target.installed_program_prefix
    survivors = []
    for raw_line in result.stdout.splitlines():
        raw_pid, separator, command = raw_line.strip().partition(" ")
        if not separator or not raw_pid.isdigit():
            continue
        try:
            arguments = tuple(shlex.split(command.strip()))
        except ValueError:
            continue
        if "--baseline-resolve" not in arguments or not arguments or not expected:
            continue
        executable_matches = _same_executable(arguments[0], expected[0])
        prefix_matches = (
            len(arguments) >= len(expected)
            and arguments[1:len(expected)] == expected[1:]
        )
        if executable_matches and prefix_matches:
            survivors.append(int(raw_pid))
    if survivors:
        raise LifecycleError(
            f"baseline resolver helper survived its timeout: pids={survivors}"
        )


def _signal_owned_daemon(
    target: LifecycleTarget,
    pid: int,
    signum: int,
) -> None:
    _assert_owned_daemon_pid(target, pid)
    try:
        os.kill(pid, signum)
    except ProcessLookupError as exc:
        raise LifecycleError(f"owned daemon pid {pid} disappeared") from exc


def _qualification_wake_marker_payload(sequence: int) -> bytes:
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
        raise LifecycleError("qualification wake marker sequence is invalid")
    return f"{{ sec = {sequence}, usec = 0 }} slipstream lifecycle\n".encode("ascii")


def _validate_qualification_wake_marker_path(path: Path) -> Path:
    candidate = Path(path)
    if (
        not candidate.is_absolute()
        or candidate.parent != DISPOSABLE_WAKE_MARKER_DIRECTORY
        or not candidate.name.startswith(DISPOSABLE_WAKE_MARKER_PREFIX)
    ):
        raise LifecycleError("qualification wake marker path is outside /var/run")
    return candidate


def _create_qualification_wake_marker() -> Path:
    _require_disposable_ci()
    descriptor, raw_path = tempfile.mkstemp(
        prefix=DISPOSABLE_WAKE_MARKER_PREFIX,
        dir=DISPOSABLE_WAKE_MARKER_DIRECTORY,
    )
    path = _validate_qualification_wake_marker_path(Path(raw_path))
    try:
        os.fchmod(descriptor, 0o600)
        os.fchown(descriptor, 0, 0)
        os.write(descriptor, _qualification_wake_marker_payload(0))
        os.fsync(descriptor)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    finally:
        os.close(descriptor)
    return path


def _advance_qualification_wake_marker(path: Path, sequence: int) -> None:
    _require_disposable_ci()
    path = _validate_qualification_wake_marker_path(path)
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise LifecycleError("qualification wake marker disappeared") from exc
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_gid != 0
        or stat.S_IMODE(metadata.st_mode) != 0o600
    ):
        raise LifecycleError("qualification wake marker ownership changed")
    descriptor, raw_temporary = tempfile.mkstemp(
        prefix=f".{DISPOSABLE_WAKE_MARKER_PREFIX}",
        dir=DISPOSABLE_WAKE_MARKER_DIRECTORY,
    )
    temporary = Path(raw_temporary)
    try:
        os.fchmod(descriptor, 0o600)
        os.fchown(descriptor, 0, 0)
        os.write(descriptor, _qualification_wake_marker_payload(sequence))
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.replace(temporary, path)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)


def _recovery_count(status: dict | None) -> int:
    recovery = _recovery_status(status)
    return int(recovery.get("count") or 0) if recovery else 0


def _daemon_updated_at(status: dict | None) -> float:
    daemon = _daemon_status(status)
    if not daemon:
        return 0.0
    return float(daemon.get("updated_at", daemon.get("ts", 0)) or 0)


def _wait_for_path(path: Path, *, present: bool, timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() == present:
            return
        time.sleep(0.2)
    state = "appear" if present else "disappear"
    raise LifecycleError(f"{path} did not {state}")


def _patch_launchd_for_qualification(
    plist_path: Path,
    browser_environment: dict[str, str] | None = None,
    wake_marker_path: Path | None = None,
) -> None:
    with plist_path.open("rb") as handle:
        data = plistlib.load(handle)
    environment = dict(data.get("EnvironmentVariables") or {})
    if wake_marker_path is not None:
        _require_disposable_ci()
        wake_marker_path = _validate_qualification_wake_marker_path(
            wake_marker_path
        )
        environment.update(
            {
                "CI": "true",
                "GITHUB_ACTIONS": "true",
                "SLIPSTREAM_DISPOSABLE_CI": "1",
                DISPOSABLE_WAKE_MARKER_ENV: str(wake_marker_path),
            }
        )
    browser_environment = dict(browser_environment or {})
    if browser_environment:
        composed.require_disposable_ci()
        if set(browser_environment) != (
            composed.DISPOSABLE_QUALIFICATION_ENVIRONMENT_KEYS
        ):
            raise LifecycleError(
                "composed browser qualification environment is incomplete"
            )
        environment.update(browser_environment)
    data["EnvironmentVariables"] = environment
    arguments = list(data.get("ProgramArguments") or [])
    if "--no-voice" not in arguments:
        arguments.append("--no-voice")
    data["ProgramArguments"] = arguments
    fd, temporary = tempfile.mkstemp(prefix="slipstream-lifecycle-", suffix=".plist")
    try:
        with os.fdopen(fd, "wb") as handle:
            plistlib.dump(data, handle, sort_keys=True)
        os.chmod(temporary, 0o644)
        os.replace(temporary, plist_path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _acquire_test_pf_reference(runner: pf.PfctlRunner) -> str:
    result = runner.run("-E", check=True)
    match = TOKEN_RE.search(result.stdout + "\n" + result.stderr)
    if not match:
        raise LifecycleError("pfctl -E did not return a releasable token")
    return match.group(1)


def _release_pf_reference(runner: pf.PfctlRunner, token: str | None) -> None:
    if not token:
        return
    runner.run("-X", token, check=True)


def _sentinel_state_lines(runner: pf.PfctlRunner) -> tuple[str, ...]:
    states = runner.run("-s", "states", check=True).stdout
    return tuple(
        sorted(
            line.strip()
            for line in states.splitlines()
            if str(SENTINEL_TARGET_PORT) in line or str(SENTINEL_PROXY_PORT) in line
        )
    )


def _assert_sentinel_state(
    runner: pf.PfctlRunner,
    expected: tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    lines = _sentinel_state_lines(runner)
    if not lines:
        info = runner.run("-s", "info", check=True).stdout
        references = runner.run("-s", "References", check=True).stdout
        reference_count = sum(
            1 for line in references.splitlines() if line.strip() and "TOKEN" not in line.upper()
        )
        enabled = "Status: Enabled" in info
        raise LifecycleError(
            "sentinel PF state disappeared; "
            f"pf_enabled={enabled}; reference_rows={reference_count}"
        )
    if expected is not None and lines != expected:
        raise LifecycleError(
            f"sentinel PF state changed; before={expected!r}; after={lines!r}"
        )
    return lines


def _daemon_pf_log_tail() -> tuple[str, ...]:
    try:
        lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ()
    selected = [
        line[-500:]
        for line in lines
        if any(
            word in line.lower()
            for word in (
                "baseline",
                "resolver",
                "probe",
                "worker",
                " pf ",
                "anchor",
                "legacy",
                "cleanup",
            )
        )
    ]
    return tuple(selected[-20:])


def _lifecycle_failure(stage: str, exc: BaseException) -> LifecycleError:
    return LifecycleError(
        f"stage={stage}; {type(exc).__name__}: {exc}; "
        f"daemon_pf_log={_daemon_pf_log_tail()!r}"
    )


def _rule_has_port(rules: str, port: int) -> bool:
    return bool(re.search(rf"\bport\s*(?:=\s*)?{port}\b", rules))


def _assert_anchor_active(runner: pf.PfctlRunner) -> None:
    nat, rules = pf._anchor_snapshot(runner, pf.SLIPSTREAM_ANCHOR)
    if (
        not _rule_has_port(nat, 443)
        or not _rule_has_port(nat, 1080)
        or "-> 127.0.0.1" not in nat
        or "inet6" not in nat
        or "-> ::1" not in nat
        or "route-to (lo0 127.0.0.1)" not in rules
        or "route-to (lo0 ::1)" not in rules
        or "inet6" not in rules
    ):
        raise LifecycleError(
            "installed daemon did not arm the production private anchor: "
            f"nat={nat!r}, rules={rules!r}"
        )


def _assert_local_routing_without_geph() -> None:
    status = _read_status()
    if not isinstance(status, dict) or status.get("schema_version") != 2:
        raise LifecycleError(f"clean install did not publish StatusV2: {status!r}")
    backends = status.get("backends")
    if not isinstance(backends, dict):
        raise LifecycleError(f"clean install omitted backend status: {status!r}")
    local_engine = backends.get("local_engine")
    geph = backends.get("geph")
    if not isinstance(local_engine, dict) or local_engine.get("state") != "ready":
        raise LifecycleError(
            f"clean install local engine is not ready: {local_engine!r}"
        )
    if not isinstance(geph, dict):
        raise LifecycleError(f"clean install omitted Geph status: {geph!r}")
    if (
        geph.get("state") != "off"
        or bool(geph.get("owned"))
        or bool(geph.get("port_conflict"))
    ):
        raise LifecycleError(
            "clean install unexpectedly depends on a Geph listener: "
            f"{geph!r}"
        )


def _assert_private_raw_log(path: Path, expected_uid: int = 0) -> None:
    try:
        log_stat = path.lstat()
    except OSError as exc:
        raise LifecycleError(f"installed daemon log is unavailable: {exc}") from exc
    if not stat.S_ISREG(log_stat.st_mode):
        raise LifecycleError(f"installed daemon log is not a regular file: {path}")
    if stat.S_IMODE(log_stat.st_mode) != 0o600:
        raise LifecycleError(
            f"installed daemon log mode is not 0600: {stat.S_IMODE(log_stat.st_mode):04o}"
        )
    if log_stat.st_uid != expected_uid:
        raise LifecycleError(
            f"installed daemon log has unexpected owner: uid={log_stat.st_uid}"
        )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _assert_install_attestation_runtime(evidence: dict, status: dict) -> None:
    launchd = evidence.get("launchd")
    listener = evidence.get("listener")
    if not all(isinstance(item, dict) for item in (launchd, listener)):
        raise LifecycleError("install attestation omitted required runtime records")
    if (
        launchd.get("label") != "dev.slipstream.tproxy"
        or launchd.get("pid") != status.get("pid")
        or not isinstance(launchd.get("pid"), int)
        or launchd.get("pid") <= 0
    ):
        raise LifecycleError(f"launchd attestation mismatch: {launchd!r}")
    if listener != {
        "host": "127.0.0.1",
        "hosts": ["127.0.0.1", "::1"],
        "port": 1080,
    }:
        raise LifecycleError(f"listener attestation mismatch: {listener!r}")
    state = evidence.get("state")
    if state not in {"active", "dormant"}:
        raise LifecycleError(f"daemon state attestation mismatch: {state!r}")
    if evidence.get("pf_active") != (state == "active"):
        raise LifecycleError("install attestation PF state mismatch")


def _assert_install_attestation(target: LifecycleTarget) -> None:
    installed = target.attested_installed_path
    source = target.attestation_source_path
    expected_mode = target.attested_mode
    if installed is None or source is None or expected_mode is None:
        raise LifecycleError(f"{target.name} omitted its attestation contract")
    try:
        evidence_stat = INSTALL_ATTESTATION_PATH.lstat()
        evidence = json.loads(INSTALL_ATTESTATION_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LifecycleError(f"install attestation is unavailable: {exc}") from exc
    if not stat.S_ISREG(evidence_stat.st_mode):
        raise LifecycleError("install attestation is not a regular file")
    if evidence_stat.st_uid != 0 or stat.S_IMODE(evidence_stat.st_mode) != 0o644:
        raise LifecycleError(
            "install attestation owner/mode mismatch: "
            f"uid={evidence_stat.st_uid}, mode={stat.S_IMODE(evidence_stat.st_mode):04o}"
        )
    daemon = evidence.get("daemon")
    witness = evidence.get("witness")
    launchd = evidence.get("launchd")
    listener = evidence.get("listener")
    if not all(
        isinstance(item, dict)
        for item in (daemon, witness, launchd, listener)
    ):
        raise LifecycleError("install attestation omitted required records")
    source_sha256 = _sha256_file(source)
    expected_path = str(installed.resolve(strict=True))
    if evidence.get("schema_version") != INSTALL_ATTESTATION_SCHEMA_VERSION:
        raise LifecycleError("install attestation schema mismatch")
    if evidence.get("source_sha256") != source_sha256:
        raise LifecycleError("install attestation source SHA-256 mismatch")
    if (
        daemon.get("path") != expected_path
        or daemon.get("sha256") != source_sha256
        or daemon.get("uid") != 0
        or daemon.get("mode") != expected_mode
    ):
        raise LifecycleError(f"installed daemon attestation mismatch: {daemon!r}")
    expected_witness = Path(f"{INSTALL_ATTESTATION_PATH}.daemon")
    try:
        installed_stat = installed.stat()
        witness_stat = expected_witness.lstat()
    except OSError as exc:
        raise LifecycleError(
            f"install attestation witness is unavailable: {exc}"
        ) from exc
    if (
        witness.get("path") != str(expected_witness)
        or witness.get("dev") != witness_stat.st_dev
        or witness.get("ino") != witness_stat.st_ino
        or witness.get("size") != witness_stat.st_size
        or witness.get("mtime") != int(witness_stat.st_mtime)
        or witness.get("mtime_nsec")
        != witness_stat.st_mtime_ns % 1_000_000_000
        or not stat.S_ISREG(witness_stat.st_mode)
        or witness_stat.st_uid != 0
        or stat.S_IMODE(witness_stat.st_mode) != expected_mode
        or witness_stat.st_dev != installed_stat.st_dev
        or witness_stat.st_ino != installed_stat.st_ino
        or witness_stat.st_nlink < 2
    ):
        raise LifecycleError(
            f"install attestation witness mismatch: {witness!r}"
        )
    status = _daemon_status(_read_status()) or {}
    _assert_install_attestation_runtime(evidence, status)


def _install_attestation_artifacts() -> tuple[Path, ...]:
    parent = INSTALL_ATTESTATION_PATH.parent
    name = INSTALL_ATTESTATION_PATH.name
    if not parent.exists():
        return ()
    return tuple(
        path
        for path in parent.iterdir()
        if path.name == name or path.name.startswith(f"{name}.")
    )


def _remove_install_attestation_artifacts() -> None:
    for path in _install_attestation_artifacts():
        path.unlink(missing_ok=True)
    try:
        INSTALL_ATTESTATION_DIR.rmdir()
    except FileNotFoundError:
        pass
    except OSError:
        if not INSTALL_ATTESTATION_DIR.exists():
            raise


def _assert_installed_payload(target: LifecycleTarget) -> None:
    for path in target.required_installed_paths:
        if not path.is_file():
            raise LifecycleError(f"{target.name} install omitted required payload: {path}")
    if not os.access(target.required_installed_paths[0], os.X_OK):
        raise LifecycleError(
            f"{target.name} installed daemon is not executable: "
            f"{target.required_installed_paths[0]}"
        )

    _assert_private_raw_log(LOG_PATH)
    _assert_install_attestation(target)

    try:
        with LAUNCHD_PLIST.open("rb") as handle:
            data = plistlib.load(handle)
    except (OSError, plistlib.InvalidFileException) as exc:
        raise LifecycleError(f"cannot read installed LaunchDaemon plist: {exc}") from exc
    arguments = tuple(map(str, data.get("ProgramArguments") or ()))
    expected = target.installed_program_prefix
    if arguments[: len(expected)] != expected:
        raise LifecycleError(
            f"{target.name} LaunchDaemon does not use the installed payload: "
            f"expected prefix={expected!r}, actual={arguments!r}"
        )


def _assert_clean_install_state(runner: pf.PfctlRunner) -> None:
    pf._assert_empty_anchor(runner, pf.SLIPSTREAM_ANCHOR)
    for path in (
        LAUNCHD_PLIST,
        STATUS_PATH,
        AUTO_GEPH_STATE_PATH,
        PF_TOKEN_PATH,
        PF_SKIP_LEASE_PATH,
        TGWS_LINK_PATH,
        INSTALL_ATTESTATION_PATH,
        composed.PRODUCTION_BROKER_SOCKET,
        INSTALLED_DAEMON,
        INSTALLED_PRIMES,
        INSTALLED_FROZEN_DAEMON,
    ):
        if path.exists():
            raise LifecycleError(f"installed lifecycle residue remains: {path}")
    if INSTALL_DIR.exists() and any(INSTALL_DIR.iterdir()):
        raise LifecycleError(f"installed lifecycle residue remains: {INSTALL_DIR}")
    if composed.PRODUCTION_WORKER_RUNTIME.exists():
        if any(composed.PRODUCTION_WORKER_RUNTIME.iterdir()):
            raise LifecycleError(
                "installed lifecycle browser-worker residue remains: "
                f"{composed.PRODUCTION_WORKER_RUNTIME}"
            )
        raise LifecycleError(
            "installed lifecycle browser-worker runtime root remains: "
            f"{composed.PRODUCTION_WORKER_RUNTIME}"
        )
    artifacts = _install_attestation_artifacts()
    if artifacts:
        raise LifecycleError(
            f"installed lifecycle attestation residue remains: {artifacts!r}"
        )
    if INSTALL_ATTESTATION_DIR.exists():
        raise LifecycleError(
            "installed lifecycle attestation directory remains: "
            f"{INSTALL_ATTESTATION_DIR}"
        )


def _preflight(runner: pf.PfctlRunner) -> tuple[pf.PfSnapshot, int, int]:
    _require_disposable_ci()
    uid, gid = pf._original_user()
    for path in (
        LAUNCHD_PLIST,
        STATUS_PATH,
        AUTO_GEPH_STATE_PATH,
        PF_TOKEN_PATH,
        PF_SKIP_LEASE_PATH,
        TGWS_LINK_PATH,
        INSTALL_ATTESTATION_PATH,
        composed.PRODUCTION_BROKER_SOCKET,
        composed.PRODUCTION_WORKER_RUNTIME,
    ):
        if path.exists():
            raise LifecycleError(f"refusing existing Slipstream state: {path}")
    if INSTALL_DIR.exists():
        raise LifecycleError(f"refusing existing install directory: {INSTALL_DIR}")
    artifacts = _install_attestation_artifacts()
    if artifacts:
        raise LifecycleError(f"refusing existing install attestation: {artifacts!r}")
    if INSTALL_ATTESTATION_DIR.exists():
        raise LifecycleError(
            "refusing existing install attestation directory: "
            f"{INSTALL_ATTESTATION_DIR}"
        )
    pf._assert_empty_anchor(runner, pf.SLIPSTREAM_ANCHOR)
    pf._assert_empty_anchor(runner, pf.SENTINEL_ANCHOR)
    return pf._pf_snapshot(runner), uid, gid


def _fallback_uninstall(
    system: SystemRunner,
    runner: pf.PfctlRunner,
    target: LifecycleTarget,
) -> list[str]:
    errors = []
    if target.required_installed_paths[0].exists():
        try:
            system.run(target.uninstall_command)
        except Exception as exc:
            errors.append(f"product uninstall: {exc}")
    disabled_ok = False
    try:
        disabled = system.run(
            ("/bin/launchctl", "disable", LAUNCHD_LABEL),
            check=False,
        )
        disabled_ok = disabled.returncode == 0
        if not disabled_ok:
            errors.append("launchctl disable: durable stop intent was not recorded")
    except Exception as exc:
        errors.append(f"launchctl disable: {exc}")
    anchor_cleared = False
    try:
        pf._flush_anchor(runner, pf.SLIPSTREAM_ANCHOR)
        anchor_cleared = True
    except Exception as exc:
        errors.append(f"production anchor cleanup before bootout: {exc}")
    if not disabled_ok or not anchor_cleared:
        return errors
    try:
        bootout = (
            ("/bin/launchctl", "bootout", "system", str(LAUNCHD_PLIST))
            if LAUNCHD_PLIST.exists()
            else ("/bin/launchctl", "bootout", LAUNCHD_LABEL)
        )
        system.run(bootout, check=False)
    except Exception as exc:
        errors.append(f"launchctl bootout: {exc}")
    try:
        loaded = system.run(
            ("/bin/launchctl", "print", LAUNCHD_LABEL),
            check=False,
        )
        launchd_quiesced = launchd_job_absent(loaded)
    except Exception as exc:
        errors.append(f"launchctl verification: {exc}")
        launchd_quiesced = False
    if not launchd_quiesced:
        errors.append("launchctl verification: daemon job remains loaded")
        try:
            pf._flush_anchor(runner, pf.SLIPSTREAM_ANCHOR)
        except Exception as exc:
            errors.append(f"production anchor cleanup after failed bootout: {exc}")
        return errors
    if PF_SKIP_LEASE_PATH.exists() and launchd_quiesced:
        try:
            recovered = system.run(recovery_command(target), check=False)
            if recovered.returncode != 0:
                raise LifecycleError("owned network recovery returned an error")
        except Exception as exc:
            errors.append(f"PF loopback recovery: {exc}")
    elif PF_SKIP_LEASE_PATH.exists():
        errors.append("PF loopback recovery: launchd is not quiescent")
    skip_restored = not PF_SKIP_LEASE_PATH.exists()
    if not skip_restored:
        errors.append("PF loopback recovery: skip lease remains")
    anchor_cleared = False
    try:
        pf._flush_anchor(runner, pf.SLIPSTREAM_ANCHOR)
        anchor_cleared = True
    except Exception as exc:
        errors.append(f"production anchor cleanup: {exc}")
    token_released = not PF_TOKEN_PATH.exists()
    if launchd_quiesced and anchor_cleared and skip_restored and PF_TOKEN_PATH.exists():
        try:
            token = PF_TOKEN_PATH.read_text(encoding="ascii").strip()
            if not token.isdigit():
                raise LifecycleError("invalid production PF token")
            runner.run("-X", token, check=True)
            PF_TOKEN_PATH.unlink()
            token_released = True
        except Exception as exc:
            errors.append(f"production token cleanup: {exc}")
    cleanup_proven = all((
        launchd_quiesced,
        anchor_cleared,
        skip_restored,
        token_released,
    ))
    if cleanup_proven:
        for path in (
            LAUNCHD_PLIST,
            STATUS_PATH,
            TGWS_LINK_PATH,
        ):
            path.unlink(missing_ok=True)
        _remove_install_attestation_artifacts()
        shutil.rmtree(INSTALL_DIR, ignore_errors=True)
    return errors


def _run_composed_navigation(
    fixture: composed.ComposedHttpsFixture,
    uid: int,
    gid: int,
    chrome_executable: Path,
) -> dict[str, object]:
    try:
        executable = chrome_executable.expanduser().resolve(strict=True)
    except OSError as exc:
        raise LifecycleError(
            f"composed Chrome executable is unavailable: {chrome_executable}"
        ) from exc
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise LifecycleError(
            f"composed Chrome executable is not runnable: {executable}"
        )

    environment, home = _user_environment(uid)
    profile_dir = Path(tempfile.mkdtemp(prefix="slipstream-composed-chrome-"))
    started_at = time.monotonic()
    try:
        os.chown(profile_dir, uid, gid)
        profile_dir.chmod(0o700)
        result = _capture_chrome_output(
            composed.original_navigation_command(executable, profile_dir),
            cwd=home,
            environment=environment,
            timeout=composed.MAX_COMPOSED_NAVIGATION_SECONDS,
            uid=uid,
            gid=gid,
            completion_probe=fixture.ready,
        )
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)
    elapsed_ms = int((time.monotonic() - started_at) * 1000)

    if result.timed_out:
        detail = (result.stdout + b"\n" + result.stderr).decode(
            "utf-8", errors="replace"
        )[-2000:]
        raise LifecycleError(
            "composed original Chrome navigation timed out: "
            f"records={fixture.records!r}; "
            f"worker={composed.worker_diagnostics(uid)!r}; chrome={detail}"
        )
    if not result.loaded and result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")[-2000:]
        raise LifecycleError(
            f"composed original Chrome navigation failed: {detail}"
        )
    if not result.loaded:
        raise LifecycleError(
            "composed original navigation missed its styled ready callback: "
            f"records={fixture.records!r}"
        )
    evidence = fixture.report()
    composed.assert_worker_clean(uid)
    return {
        **evidence,
        "elapsed_ms": elapsed_ms,
        "extension": "disabled",
        "manual_reload": False,
        "worker_cleanup": "clean",
    }


def _run_active_worker_uninstall(
    fixture: composed.ComposedHttpsFixture,
    uid: int,
    gid: int,
    chrome_executable: Path,
    system: SystemRunner,
    target: LifecycleTarget,
    runner: pf.PfctlRunner,
) -> dict[str, object]:
    """Uninstall while one correlated packaged browser worker is live."""
    try:
        executable = chrome_executable.expanduser().resolve(strict=True)
    except OSError as exc:
        raise LifecycleError(
            f"active-worker Chrome executable is unavailable: {chrome_executable}"
        ) from exc
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise LifecycleError(
            f"active-worker Chrome executable is not runnable: {executable}"
        )

    environment, home = _user_environment(uid)
    profile_dir = Path(tempfile.mkdtemp(prefix="slipstream-uninstall-chrome-"))
    stop_capture = threading.Event()
    captures: list[ChromeCapture] = []
    capture_failures: list[BaseException] = []

    def capture_original_navigation() -> None:
        try:
            captures.append(_capture_chrome_output(
                composed.original_navigation_command(executable, profile_dir),
                cwd=home,
                environment=environment,
                timeout=composed.MAX_COMPOSED_NAVIGATION_SECONDS,
                uid=uid,
                gid=gid,
                completion_probe=stop_capture.is_set,
            ))
        except BaseException as exc:
            capture_failures.append(exc)

    capture_thread = threading.Thread(
        target=capture_original_navigation,
        name="slipstream-active-worker-uninstall",
        daemon=True,
    )
    active_evidence = None
    active_profiles: tuple[Path, ...] = ()
    try:
        os.chown(profile_dir, uid, gid)
        profile_dir.chmod(0o700)
        capture_thread.start()
        fixture.wait_for_second_root()
        roots = tuple(
            record for record in fixture.records if record["path"] == "/"
        )
        if [record["channel"] for record in roots] != ["original", "worker"]:
            raise LifecycleError(
                f"active-worker request composition is wrong: {roots!r}"
            )
        active_evidence, active_profiles = composed.assert_worker_active(uid)
        system.run(target.uninstall_command)
        _wait_for_path(LAUNCHD_PLIST, present=False)
        _assert_clean_install_state(runner)
        composed.assert_worker_clean(uid)
        surviving_profiles = tuple(
            profile for profile in active_profiles if os.path.lexists(profile)
        )
        if surviving_profiles:
            raise LifecycleError(
                "active-worker uninstall left its exact Chrome profile: "
                f"{tuple(profile.name for profile in surviving_profiles)!r}"
            )
    finally:
        stop_capture.set()
        if capture_thread.ident is not None:
            capture_thread.join(timeout=CHROME_PROCESS_STOP_TIMEOUT * 3 + 2)
        shutil.rmtree(profile_dir, ignore_errors=True)

    if capture_thread.is_alive():
        raise LifecycleError(
            "active-worker uninstall left the original Chrome capture running"
        )
    if capture_failures:
        raise LifecycleError(
            f"active-worker original Chrome cleanup failed: {capture_failures[0]}"
        ) from capture_failures[0]
    if len(captures) != 1 or active_evidence is None:
        raise LifecycleError("active-worker original Chrome capture was incomplete")
    if os.path.lexists(profile_dir):
        raise LifecycleError(
            "active-worker uninstall left the qualification Chrome profile"
        )
    return {
        **active_evidence,
        "root_channels_before_uninstall": ["original", "worker"],
        "worker_cleanup": "clean",
        "original_capture_cleanup": "clean",
        "installed_state": "absent",
    }


def _verify_stale_pf_receipt_stop(
    runner: pf.PfctlRunner, system: SystemRunner, target: LifecycleTarget,
) -> dict:
    """Exercise real failed token release before acquiring any fixture references.

    An empty kernel reference list proves this synthetic receipt is already dead.
    No PF enable/disable or reference acquisition is needed to produce the case.
    The normal --stop CLI takes the production installer lock and runs all native
    service/process/listener guards. It must leave global PF exactly as found.
    """
    _require_disposable_ci()
    _assert_clean_install_state(runner)
    absent = system.run(("/bin/launchctl", "print", LAUNCHD_LABEL), check=False)
    if not launchd_job_absent(absent):
        raise LifecycleError("stale receipt fixture requires an absent owned job")
    references = runner.run("-s", "References", check=True)
    if references.stdout.strip() != "No pf starter references held":
        raise LifecycleError("stale receipt fixture requires an empty PF reference list")
    before = pf._pf_snapshot(runner)
    receipt = b"18446744073709551615\n"
    rejected = runner.run("-X", receipt.decode("ascii").strip())
    if rejected.returncode == 0:
        raise LifecycleError("kernel did not reject the nonexistent PF reference")
    descriptor = os.open(PF_TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    owned = os.fstat(descriptor)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(receipt)
            handle.flush()
            os.fsync(handle.fileno())
        system.run(source_stop_command(target), timeout=60)
        if os.path.lexists(PF_TOKEN_PATH):
            raise LifecycleError("normal stop retained the dead PF receipt")
        _assert_clean_install_state(runner)
        pf._assert_same_snapshot(before, pf._pf_snapshot(runner))
        return {
            "result": "pass", "global_pf": "unchanged",
            "initial_pf_enabled": before.enabled,
            "invalid_release_exit_code": rejected.returncode,
        }
    finally:
        # A failed regression must not contaminate the remaining CI cleanup.
        # Remove only this fixture's unchanged dead record, never a replacement.
        if os.path.lexists(PF_TOKEN_PATH):
            current = PF_TOKEN_PATH.lstat()
            if ((current.st_dev, current.st_ino) != (owned.st_dev, owned.st_ino)
                    or not stat.S_ISREG(current.st_mode)
                    or PF_TOKEN_PATH.read_bytes() != receipt):
                raise LifecycleError("stale receipt fixture changed; preserving it")
            PF_TOKEN_PATH.unlink()


def run_lifecycle(
    target: LifecycleTarget | None = None,
    safaridriver_url: str | None = None,
    chrome_executable: Path = CHROME_EXECUTABLE,
) -> dict:
    target = target or script_target()
    safaridriver_url = _validated_safaridriver_url(safaridriver_url)
    runner = pf.PfctlRunner()
    system = SystemRunner(target)
    before, uid, gid = _preflight(runner)
    if target.tray_executable is not None:
        if safaridriver_url is None:
            raise LifecycleError(
                "packaged lifecycle requires a disposable SafariDriver endpoint"
            )
        _assert_safaridriver_ready(safaridriver_url)
    elif safaridriver_url is not None:
        raise LifecycleError("SafariDriver is only valid for packaged lifecycle")
    test_token: str | None = None
    sentinel: PersistentSentinelConnection | None = None
    sentinel_snapshot: tuple[str, str] | None = None
    sentinel_states: tuple[str, ...] | None = None
    tray: PackagedTrayProcess | None = None
    tray_events: list[str] = []
    https_client_probes: list[str] = []
    chrome_probes: list[str] = []
    safari_probes: list[str] = []
    stalled_resolver_result = "not_applicable"
    composed_navigation: dict[str, object] | str = "not_applicable"
    browser_worker_idle: dict[str, object] | str = "not_applicable"
    active_worker_uninstall: dict[str, object] | str = "not_applicable"
    stale_pf_receipt_stop: dict[str, object] | str = "not_run"
    wake_marker_path: Path | None = None
    stage = "acquire-pf-reference"
    failure: BaseException | None = None
    cleanup_errors: list[str] = []

    def record_client_probes(label: str) -> None:
        nonlocal stage
        stage = f"{label}:https"
        https_client_probes.append(f"{label}:{_run_https_probe(uid, gid, label)}")
        stage = f"{label}:chrome"
        chrome_probes.append(f"{label}:{_run_chrome_probe(uid, gid, label)}")
        if safaridriver_url is not None:
            stage = f"{label}:safari"
            safari_probes.append(
                f"{label}:{_run_safari_probe(safaridriver_url, label, uid)}"
            )

    def interrupt(_signum, _frame):
        raise KeyboardInterrupt

    previous_handlers = {
        sig: signal.signal(sig, interrupt) for sig in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        if target.name == "packaged-app":
            stage = "attestation-failure-rollback"
            failure_env = os.environ.copy()
            failure_env["SLIPSTREAM_CI_FORCE_INSTALL_ATTESTATION_FAILURE"] = "1"
            rejected = system.run(
                target.install_command,
                check=False,
                env=failure_env,
            )
            if rejected.returncode == 0:
                raise LifecycleError(
                    "injected install attestation failure unexpectedly committed"
                )
            _assert_clean_install_state(runner)
            pf._assert_same_snapshot(before, pf._pf_snapshot(runner))
        stage = "stale-pf-receipt-stop"
        stale_pf_receipt_stop = _verify_stale_pf_receipt_stop(runner, system, target)
        test_token = _acquire_test_pf_reference(runner)
        stage = "sentinel-anchor"
        rules = pf.build_redirect_rules(
            target_port=SENTINEL_TARGET_PORT,
            proxy_port=SENTINEL_PROXY_PORT,
        ).replace("user != root\n", "user != root keep state\n")
        pf._load_anchor(runner, pf.SENTINEL_ANCHOR, rules)
        sentinel_snapshot = pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR)
        stage = "sentinel-connection"
        sentinel = PersistentSentinelConnection(
            SENTINEL_TARGET_PORT,
            SENTINEL_PROXY_PORT,
            uid,
            gid,
        )
        sentinel.start()
        sentinel_states = _assert_sentinel_state(runner)

        stage = "cold-install"
        with stalled_system_resolver(target.name == "packaged-app") as resolver:
            system.run(target.install_command)
            if resolver is not None:
                stage = "cold-install:stalled-resolver-status"
                resolver.assert_observed()
            stage = "cold-install:active"
            cold = _wait_for_status("active", timeout=90)
            if resolver is not None:
                _assert_no_baseline_resolver_helpers(target)
                stalled_resolver_result = "dormant_before_query_then_active"
        _assert_anchor_active(runner)
        _assert_local_routing_without_geph()
        _assert_installed_payload(target)
        if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
            raise LifecycleError("cold install changed the sentinel anchor")
        sentinel.check("cold-install")
        _assert_sentinel_state(runner, sentinel_states)

        stage = "reinstall"
        system.run(target.install_command)
        reinstalled = _wait_for_status(
            "active",
            previous_pid=int(cold["pid"]),
            timeout=90,
        )
        _assert_anchor_active(runner)
        _assert_local_routing_without_geph()
        _assert_installed_payload(target)
        if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
            raise LifecycleError("reinstall changed the sentinel anchor")
        sentinel.check("reinstall")
        _assert_sentinel_state(runner, sentinel_states)

        stage = "qualification-wake-marker"
        wake_marker_path = _create_qualification_wake_marker()
        stage = "qualification-runtime-options"
        fixture = None
        try:
            browser_environment = None
            if target.name == "packaged-app":
                fixture = composed.ComposedHttpsFixture()
                fixture.start()
                browser_environment = fixture.qualification_environment(
                    chrome_executable
                )
            system.run(("/bin/launchctl", "bootout", "system", str(LAUNCHD_PLIST)))
            _wait_for_path(STATUS_PATH, present=False)
            _patch_launchd_for_qualification(
                LAUNCHD_PLIST,
                browser_environment,
                wake_marker_path,
            )
            system.run(("/bin/launchctl", "bootstrap", "system", str(LAUNCHD_PLIST)))
            active = _wait_for_status(
                "active",
                previous_pid=int(reinstalled["pid"]),
                timeout=60,
            )
            _assert_anchor_active(runner)
            _assert_local_routing_without_geph()
            sentinel.check("active-start")
            _assert_sentinel_state(runner, sentinel_states)
            if fixture is not None:
                stage = "pending-navigation:idle"
                browser_worker_idle = composed.assert_worker_idle(
                    uid,
                    int(active["pid"]),
                    read_status=_read_status,
                )
                stage = "pending-navigation:composed-original"
                composed_navigation = _run_composed_navigation(
                    fixture,
                    uid,
                    gid,
                    chrome_executable,
                )
        finally:
            if fixture is not None:
                fixture.close()

        stage = "daemon-restart"
        system.run(("/bin/launchctl", "kickstart", "-k", LAUNCHD_LABEL))
        restarted = _wait_for_status(
            "active",
            previous_pid=int(active["pid"]),
            timeout=60,
        )
        _assert_anchor_active(runner)
        if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
            raise LifecycleError("daemon restart changed the sentinel anchor")
        _assert_sentinel_state(runner, sentinel_states)
        sentinel.check("daemon-restart")

        if target.tray_executable is not None:
            record_client_probes("before-tray-start")

            stage = "tray-start"
            baseline = _daemon_updated_at(_read_status())
            tray = PackagedTrayProcess(target.tray_executable, uid, gid)
            tray_pid = tray.start()
            _wait_for_same_daemon(
                "active",
                expected_pid=int(restarted["pid"]),
                updated_after=baseline,
            )
            tray_events.append("started")
            _assert_anchor_active(runner)
            if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
                raise LifecycleError("tray start changed the sentinel anchor")
            sentinel.check("tray-start")
            _assert_sentinel_state(runner, sentinel_states)
            if tray.executable != Path("/Applications/Slipstream.app/Contents/MacOS/slipstream"):
                stage = "portable-update-menu"
                environment, home = _user_environment(uid)
                subprocess.run(
                    [sys.executable, ROOT / "scripts/portable_update_menu_smoke.py", tray.executable, str(tray_pid)],
                    cwd=home, env=environment, user=uid, group=gid, extra_groups=(), check=True, timeout=40,
                )
                tray_events.append("portable-update-hidden")
            record_client_probes("tray-running")

            stage = "tray-crash"
            baseline = _daemon_updated_at(_read_status())
            tray.crash()
            tray_events.append("crashed")
            _wait_for_same_daemon(
                "active",
                expected_pid=int(restarted["pid"]),
                updated_after=baseline,
            )
            _assert_anchor_active(runner)
            if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
                raise LifecycleError("tray crash changed the sentinel anchor")
            sentinel.check("tray-crash")
            _assert_sentinel_state(runner, sentinel_states)
            record_client_probes("after-tray-crash")

            stage = "tray-restart"
            baseline = _daemon_updated_at(_read_status())
            tray.start()
            _wait_for_same_daemon(
                "active",
                expected_pid=int(restarted["pid"]),
                updated_after=baseline,
            )
            tray_events.append("restarted")
            _assert_anchor_active(runner)
            if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
                raise LifecycleError("tray restart changed the sentinel anchor")
            sentinel.check("tray-restart")
            _assert_sentinel_state(runner, sentinel_states)
            record_client_probes("after-tray-restart")
            stage = "tray-stop"
            baseline = _daemon_updated_at(_read_status())
            tray.stop()
            _wait_for_same_daemon(
                "active",
                expected_pid=int(restarted["pid"]),
                updated_after=baseline,
            )
            tray_events.append("stopped")
            _assert_anchor_active(runner)
            if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
                raise LifecycleError("tray stop changed the sentinel anchor")
            sentinel.check("tray-stop")
            _assert_sentinel_state(runner, sentinel_states)

        lifecycle_rearms = []
        daemon_pid = int(restarted["pid"])
        current_status = _read_status()
        previous_rearm_count = _recovery_count(current_status)
        for cycle in range(1, LIFECYCLE_SOAK_CYCLES + 1):
            if wake_marker_path is None:
                raise LifecycleError("qualification wake marker is unavailable")
            stage = f"wake:{cycle}:inject-system-marker"
            _advance_qualification_wake_marker(wake_marker_path, cycle)
            stage = f"wake:{cycle}:verify"
            current_status = _wait_for_rearm(
                "wake",
                expected_pid=daemon_pid,
                previous_count=previous_rearm_count,
                timeout=30,
            )
            previous_rearm_count = _recovery_count(current_status)
            lifecycle_rearms.append(f"system_wake_marker:{cycle}")
            _assert_anchor_active(runner)
            if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
                raise LifecycleError("wake recovery changed the sentinel anchor")
            sentinel.check(f"wake-{cycle}")
            _assert_sentinel_state(runner, sentinel_states)

            stage = f"network-change:{cycle}"
            _signal_owned_daemon(target, daemon_pid, RUNTIME_REARM_SIGNAL)
            current_status = _wait_for_rearm(
                "network_change",
                expected_pid=daemon_pid,
                previous_count=previous_rearm_count,
            )
            previous_rearm_count = _recovery_count(current_status)
            lifecycle_rearms.append(f"network_change:{cycle}")
            _assert_anchor_active(runner)
            if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
                raise LifecycleError(
                    "network-change recovery changed the sentinel anchor"
                )
            sentinel.check(f"network-change-{cycle}")
            _assert_sentinel_state(runner, sentinel_states)

        stage = "uninstall"
        if target.name == "packaged-app":
            uninstall_fixture = composed.ComposedHttpsFixture()
            try:
                uninstall_fixture.start()
                uninstall_environment = uninstall_fixture.qualification_environment(
                    chrome_executable
                )
                stage = "active-worker-uninstall:restart"
                system.run((
                    "/bin/launchctl",
                    "bootout",
                    "system",
                    str(LAUNCHD_PLIST),
                ))
                _wait_for_path(STATUS_PATH, present=False)
                _patch_launchd_for_qualification(
                    LAUNCHD_PLIST,
                    uninstall_environment,
                    wake_marker_path,
                )
                system.run((
                    "/bin/launchctl",
                    "bootstrap",
                    "system",
                    str(LAUNCHD_PLIST),
                ))
                uninstall_active = _wait_for_status(
                    "active",
                    previous_pid=daemon_pid,
                    timeout=60,
                )
                daemon_pid = int(uninstall_active["pid"])
                _assert_anchor_active(runner)
                sentinel.check("active-worker-uninstall-start")
                _assert_sentinel_state(runner, sentinel_states)
                stage = "active-worker-uninstall:active"
                active_worker_uninstall = _run_active_worker_uninstall(
                    uninstall_fixture,
                    uid,
                    gid,
                    chrome_executable,
                    system,
                    target,
                    runner,
                )
            finally:
                uninstall_fixture.close()
        else:
            system.run(target.uninstall_command)
        _wait_for_path(LAUNCHD_PLIST, present=False)
        _assert_clean_install_state(runner)
        if pf._anchor_snapshot(runner, pf.SENTINEL_ANCHOR) != sentinel_snapshot:
            raise LifecycleError("uninstall changed the sentinel anchor")
        sentinel.check("uninstall")
        _assert_sentinel_state(runner, sentinel_states)
    except BaseException as exc:
        failure = _lifecycle_failure(stage, exc)
    finally:
        for sig in previous_handlers:
            signal.signal(sig, signal.SIG_IGN)
        if tray is not None:
            try:
                tray.stop()
            except Exception as exc:
                cleanup_errors.append(f"packaged tray cleanup: {exc}")
        cleanup_errors.extend(_fallback_uninstall(system, runner, target))
        if sentinel is not None:
            sentinel.close()
        try:
            pf._flush_anchor(runner, pf.SENTINEL_ANCHOR)
        except Exception as exc:
            cleanup_errors.append(f"sentinel cleanup: {exc}")
        try:
            _release_pf_reference(runner, test_token)
        except Exception as exc:
            cleanup_errors.append(f"test PF token cleanup: {exc}")
        if wake_marker_path is not None:
            try:
                _validate_qualification_wake_marker_path(wake_marker_path).unlink(
                    missing_ok=True
                )
            except Exception as exc:
                cleanup_errors.append(f"wake marker cleanup: {exc}")
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)

    if cleanup_errors:
        raise LifecycleError("; ".join(cleanup_errors)) from failure
    pf._assert_empty_anchor(runner, pf.SLIPSTREAM_ANCHOR)
    pf._assert_empty_anchor(runner, pf.SENTINEL_ANCHOR)
    pf._assert_same_snapshot(before, pf._pf_snapshot(runner))
    if failure is not None:
        raise failure
    return {
        "result": "pass",
        "target": target.name,
        "privileged_attestation": (
            "commit_and_daemon_free_rollback"
            if target.name == "packaged-app"
            else "commit"
        ),
        "cold_install": "active_local_routing_without_geph",
        "reinstall": "new_pid_and_payload_replaced",
        "active_start": "private_anchor_loaded",
        "restart": "new_pid_and_anchor_loaded",
        "packaged_tray": tray_events or ["not_applicable"],
        "https_client_probes": https_client_probes or ["not_applicable"],
        "chrome_probes": chrome_probes or ["not_applicable"],
        "safari_probes": safari_probes or ["not_applicable"],
        "stalled_system_resolver": stalled_resolver_result,
        "browser_worker_idle": browser_worker_idle,
        "composed_original_navigation": composed_navigation,
        "active_worker_uninstall": active_worker_uninstall,
        "stale_pf_receipt_stop": stale_pf_receipt_stop,
        "lifecycle_rearms": lifecycle_rearms,
        "wake_event_source": "disposable_explicit_system_marker",
        "uninstall": "clean",
        "sentinel_connection": "preserved",
        "sentinel_state": "preserved",
        "global_pf": "unchanged",
        "system_commands": system.audit_log(),
        "pf_commands": runner.audit_log(),
    }


def dry_run(target_name: str = "script") -> dict:
    return {
        "result": "dry-run",
        "target": target_name,
        "restricted_to": "disposable GitHub Actions macOS runner",
        "stale_pf_receipt_stop": "normal stop retires a dead receipt without changing global PF",
        "privileged_attestation": (
            "commit and injected-failure daemon-free rollback"
            if target_name == "packaged-app"
            else "commit"
        ),
        "cold_install": "Geph unavailable; local routing and private PF stay active",
        "active_phase": (
            "production Geph state with an explicit disposable wake marker "
            "and voice disabled"
        ),
        "packaged_tray": (
            "start, crash, restart, and stop exact user-owned process"
            if target_name == "packaged-app"
            else "not applicable"
        ),
        "https_client_probes": (
            "fresh non-root HTTPS client before and after tray crash"
            if target_name == "packaged-app"
            else "not applicable"
        ),
        "chrome_probes": (
            "fresh-profile Chrome process before and after tray crash"
            if target_name == "packaged-app"
            else "not applicable"
        ),
        "safari_probes": (
            "fresh Safari process with an isolated WebDriver session before and "
            "after tray crash"
            if target_name == "packaged-app"
            else "not applicable"
        ),
        "stalled_system_resolver": (
            "first neutral DNS target stalls after safe status; a later target activates"
            if target_name == "packaged-app"
            else "not applicable"
        ),
        "browser_worker_idle": (
            "owner-only broker with no worker process/profile and bounded CPU"
            if target_name == "packaged-app"
            else "not applicable"
        ),
        "composed_original_navigation": (
            "original Chrome -> daemon -> lazy worker -> exact retry -> styled page"
            if target_name == "packaged-app"
            else "not applicable"
        ),
        "active_worker_uninstall": (
            "uninstall while the exact LaunchAgent worker and browser are live"
            if target_name == "packaged-app"
            else "not applicable"
        ),
        "lifecycle_rearms": (
            f"{LIFECYCLE_SOAK_CYCLES} explicit system-marker and "
            "network-change cycles"
        ),
        "wake_event_source": "disposable explicit system-marker fixture",
        "sentinel_connection": "must survive install, reinstall, restart, and uninstall",
        "intercepts_tcp_443": "only briefly on the disposable runner",
        "workstation_allowed": False,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--app-bundle",
        type=Path,
        help="test the frozen daemon embedded in this built Slipstream.app",
    )
    parser.add_argument(
        "--safaridriver-url",
        help="localhost SafariDriver endpoint prepared by disposable CI",
    )
    parser.add_argument(
        "--chrome-executable",
        type=Path,
        default=CHROME_EXECUTABLE,
        help="Chrome executable used only by the disposable packaged gate",
    )
    args = parser.parse_args(argv)
    try:
        target = packaged_app_target(args.app_bundle) if args.app_bundle else script_target()
        report = (
            dry_run(target.name)
            if args.dry_run
            else run_lifecycle(
                target,
                args.safaridriver_url,
                args.chrome_executable,
            )
        )
    except (LifecycleError, pf.SmokeError, KeyboardInterrupt) as exc:
        print(json.dumps({"result": "fail", "error": str(exc)}, indent=2))
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
