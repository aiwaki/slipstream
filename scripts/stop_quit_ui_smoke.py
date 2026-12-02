#!/usr/bin/env python3
"""Actual tray menu/admin Stop-Quit qualification, disposable macOS CI only.

Uses the unmodified packaged application. Geph is intentionally disabled: this
qualifies the native UI, root stop, cleanup failure and reopen path, not an
account-backed Geph tunnel. An inert native child exercises real private owned
process cleanup before any listener. No credentials or full accessibility trees
are logged.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from geph_owned_lifecycle_smoke import ExternalListenerSentinel

ROOT_LABEL = "dev.slipstream.tproxy"
ROOT_TARGET = "system/" + ROOT_LABEL
ROOT_PLIST = Path("/Library/LaunchDaemons/dev.slipstream.tproxy.plist")
INSTALL_DIR = Path("/usr/local/slipstream")
STATUS = Path("/var/run/slipstream.status")
ATTESTATION = Path("/Library/Application Support/dev.slipstream.tray/install-attestation.json")
LOCK = "/var/db/dev.slipstream-update/installer.lock"
STOP_LABELS = ["Stop Slipstream and Quit", "Остановить Slipstream и выйти"]
STOP_PROMPT = "Stopping Slipstream background service"
START_PROMPT = "Starting Slipstream background service"
STOP_RESIDUE = tuple(Path(path) for path in (
    "/var/run/slipstream.status", "/var/run/slipstream.status.tmp",
    "/var/run/slipstream-pf.token", "/var/run/slipstream-pf-lo0-skip.json",
    "/var/run/slipstream-semantic.sock", "/var/run/slipstream-browser-probe.sock",
    "/var/run/slipstream-browser-probe-workers",
))


class QualificationError(RuntimeError):
    pass


class PrivateOperationError(QualificationError):
    """A private command failure with a numeric status, never arguments/output."""

    def __init__(self, message, returncode):
        super().__init__(message)
        self.returncode = returncode


class FixtureAdminError(QualificationError):
    """Closed, compact evidence that survives the public reason's 512-byte cap."""

    def __init__(self, primary, cleanup, create_native=None):
        self.diagnostic = {"primary": primary, "cleanup": cleanup}
        if create_native is not None:
            self.diagnostic["create_native"] = create_native
        super().__init__("fixture_admin " + json.dumps(self.diagnostic, separators=(",", ":")))


class PrivateOperationTimeout(QualificationError):
    """A safe timeout classification without subprocess arguments or output."""


def run(args, *, input=None, check=True, timeout=30, sensitive=False):
    try:
        result = subprocess.run(args, input=input, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        if sensitive:
            raise PrivateOperationTimeout(f"{Path(args[0]).name} timed out during private fixture operation") from None
        raise error
    if check and result.returncode:
        # Never echo command arguments: fixture authorization uses a random secret.
        detail = "" if sensitive else result.stderr.decode(errors="replace")[-500:]
        message = f"{Path(args[0]).name} failed ({result.returncode}): {detail}"
        if sensitive:
            raise PrivateOperationError(message, result.returncode)
        raise QualificationError(message)
    return result


def require_disposable():
    expected = {"CI": "true", "GITHUB_ACTIONS": "true", "SLIPSTREAM_DISPOSABLE_CI": "1"}
    if any(os.environ.get(k) != v for k, v in expected.items()):
        raise QualificationError("native Stop-Quit is restricted to disposable GitHub Actions")
    if sys.platform != "darwin" or os.geteuid() == 0:
        raise QualificationError("native Stop-Quit must run as the macOS login user")
    console = run(["/usr/bin/stat", "-f", "%u", "/dev/console"]).stdout.strip()
    if console != str(os.getuid()).encode():
        raise QualificationError("runner is not the GUI console user")


def wait(predicate, message, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(.2)
    raise QualificationError(message)


AUTH_STAGES = frozenset({"lookup", "window_shape", "focus", "inventory", "inventory_shape",
                         "element_read", "prompt_match", "form_shape", "write_username",
                         "write_password", "confirm", "cancel"})
AUTH_RETRY_STAGES = frozenset({"lookup", "focus", "inventory", "element_read",
                               "write_username", "write_password"})
# Missing AX object / AX cannot complete: eligibility for a bounded fresh read,
# not evidence of the historical failure's cause. Permission errors fail closed.
AUTH_RETRY_CODES = frozenset({-1728, -25204})


def authorize_until(done, observe_auth, *, result, prompt=STOP_PROMPT, timeout=90, require_submission=False):
    """Retry only known pre-click AX failures; never replay an uncertain click."""
    started = time.monotonic()
    deadline = started + timeout
    attempt = {"state": "waiting", "submitted": False, "submission_attempted": False,
               "submission_uncertain": False, "prompt_disappeared": False,
               "operation_completed": False, "transient_errors": 0}
    result.setdefault("authorization_attempts", []).append(attempt)

    def failure(message):
        now = time.monotonic()
        attempt["elapsed_ms"] = min(600_000, max(0, round((now - started) * 1000)))
        attempt["remaining_ms"] = min(600_000, max(0, round((deadline - now) * 1000)))
        attempt["deadline_expired"] = now >= deadline
        detail = attempt.get("submission_error", attempt.get("last_error"))
        if detail:
            message += f'; stage={detail["stage"]} code={detail["code"]}'
        if attempt["submission_uncertain"]:
            message += "; submission outcome uncertain"
        return QualificationError(message)

    while time.monotonic() < deadline:
        submit = not attempt["submission_attempted"]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            response = observe_auth(prompt, submit=submit,
                                    timeout=min(15, remaining))
        except QualificationError as error:
            # Compile/transport/timeout or malformed output has no certified
            # stage. A click may already have happened; never retry this action.
            attempt["last_state"] = attempt["state"]
            attempt["state"] = "unobserved"
            attempt["last_error"] = {"stage": "script", "code": None}
            if submit:
                attempt["submission_attempted"] = attempt["submission_uncertain"] = True
            if isinstance(error, PrivateOperationTimeout):
                expired = time.monotonic() >= deadline
                attempt["failure_kind"] = "authorization_deadline" if expired else "observer_timeout"
                raise failure("native authorization deadline expired" if expired
                              else "native authorization observation timed out") from None
            attempt["failure_kind"] = "observer_unavailable"
            raise failure("native authorization observation unavailable") from None
        if isinstance(response, dict):
            if (set(response) != {"state", "stage", "code"} or response["state"] != "ax_error"
                    or response["stage"] not in AUTH_STAGES or type(response["code"]) is not int
                    or not -(2**31) <= response["code"] < 2**31):
                raise QualificationError("unexpected native authorization observation")
            attempt["state"] = "ax_error"
            detail = {"stage": response["stage"], "code": response["code"]}
            attempt["last_error"] = detail
            if response["stage"] == "confirm" and submit:
                attempt["submission_attempted"] = attempt["submission_uncertain"] = True
                attempt["submission_error"] = detail
            elif (response["stage"] in AUTH_RETRY_STAGES and response["code"] in AUTH_RETRY_CODES):
                attempt["transient_errors"] += 1
            else:
                raise failure("native authorization action failed")
        elif isinstance(response, str) and response in {"absent", "submitted", "pending", "rejected"}:
            attempt["state"] = response
        else:
            raise QualificationError("unexpected native authorization observation")
        if response == "submitted":
            if not submit:
                raise QualificationError("read-only authorization observer reported submission")
            attempt["submission_attempted"] = True
            attempt["submitted"] = True
        if time.monotonic() >= deadline:
            raise failure("native authorization observation arrived after its deadline")
        if response == "rejected":
            # Do not retry credentials or infer why SecurityAgent rejected them.
            raise failure("native authorization was rejected; no resubmission attempted")
        elif response == "absent":
            if attempt["submission_attempted"]:
                attempt["prompt_disappeared"] = True
            # Dismissal alone may also mean cancellation. Only the caller's
            # fresh operation-specific state can prove successful completion.
            if (attempt["submission_attempted"] or not require_submission) and done():
                if time.monotonic() >= deadline:
                    raise failure("native authorization completion arrived after its deadline")
                attempt["operation_completed"] = True
                if attempt["submission_uncertain"]:
                    raise failure("operation completed without confirmed native submission")
                return attempt["submitted"]
        time.sleep(min(.2, max(0, deadline - time.monotonic())))
    raise failure("authorized native operation did not reach its expected state")


def apple_string(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def applescript(script, *, sensitive=False, check=True, timeout=15):
    return run(["/usr/bin/osascript", "-"], input=script.encode(),
               sensitive=sensitive, check=check, timeout=timeout).stdout.decode().strip()


# Query the specific app's menu bars instead of assuming menu bar 2. All menu
# interaction belongs to the verified process; no global mouse coordinates.
def menu_action(pid, labels=None, *, observe_enabled=False):
    label_list = "{" + ",".join(map(apple_string, labels or [])) + "}"
    script = f'''
    tell application "System Events"
      set p to first application process whose unix id is {int(pid)}
      tell p
        set frontmost to true
        repeat with mb in menu bars
          repeat with itemRef in menu bar items of mb
            try
              click itemRef
              delay 0.2
              if exists menu 1 of itemRef then
                set labelsFound to name of every menu item of menu 1 of itemRef
                repeat with wanted in {label_list}
                  if labelsFound contains (contents of wanted) then
                    if {str(observe_enabled).lower()} then
                      set itemEnabled to enabled of menu item (contents of wanted) of menu 1 of itemRef
                      key code 53
                      if itemEnabled then return "enabled:" & (contents of wanted)
                      return "disabled:" & (contents of wanted)
                    end if
                    if not (enabled of menu item (contents of wanted) of menu 1 of itemRef) then return "disabled:" & (contents of wanted)
                    click menu item (contents of wanted) of menu 1 of itemRef
                    return "clicked:" & (contents of wanted)
                  end if
                end repeat
                if {str(not labels).lower()} then
                  if labelsFound contains "Stop Slipstream and Quit" or labelsFound contains "Остановить Slipstream и выйти" then
                    key code 53
                    return labelsFound
                  end if
                end if
              end if
            end try
            key code 53
          end repeat
        end repeat
      end tell
    end tell
    if {str(observe_enabled).lower()} then return "absent"
    error "Slipstream status menu/action unavailable"
    '''
    response = applescript(script)
    if not observe_enabled and response.startswith("disabled:"):
        raise QualificationError("native Stop menu item was disabled before click")
    return response


AUTH_WINDOW_ELEMENTS = '''
    set elements to {w} & (entire contents of w)
    set elementLimit to count of elements
    if elementLimit > 256 then set elementLimit to 256
'''
AUTH_PROMPT_COLLECTION = '''
    if r is "AXStaticText" or r is "AXWindow" then
      try
        set valueText to valueText & " " & (value of e as text)
      end try
      try
        set nameText to nameText & " " & (name of e as text)
      end try
      try
        set descriptionText to descriptionText & " " & (description of e as text)
      end try
    end if
'''


def auth_action(prompt, *, cancel=False, username="", password="", submit=True, timeout=15):
    # A native Cancel is proven only after finding this operation's prompt.
    # After submission this is a read-only observer: no focus change or field
    # writes. Read static text only, never credentials or secure field values.
    action = '''
        set authStage to "form_shape"
        if (count of cancelButtons) is not 1 then error number -2700
        set authStage to "cancel"
        click item 1 of cancelButtons
        return "cancelled"
    ''' if cancel else ('''return "pending"''' if not submit else f'''
        set authStage to "form_shape"
        if (count of userFields) is not 1 or (count of secretFields) is not 1 then
          error number -2700
        end if
        if (count of confirmButtons) is not 1 then error number -2700
        set authStage to "write_username"
        set value of item 1 of userFields to {apple_string(username)}
        set authStage to "write_password"
        set value of item 1 of secretFields to {apple_string(password)}
        set authStage to "confirm"
        click item 1 of confirmButtons
        return "submitted"
    ''')
    script = f'''
    set authStage to "lookup"
    try
    tell application "System Events"
      if not (exists application process "SecurityAgent") then return "absent"
      set agent to application process "SecurityAgent"
      set windowCount to count of windows of agent
      if windowCount is 0 then return "absent"
      set authStage to "window_shape"
      if windowCount is not 1 then error number -2700
      set authStage to "focus"
      {"set frontmost of agent to true" if cancel or submit else ""}
      set authStage to "inventory"
      set w to window 1 of agent
          {AUTH_WINDOW_ELEMENTS}
          set authStage to "inventory_shape"
          if (count of elements) > 256 then error number -2700
          set valueText to ""
          set nameText to ""
          set descriptionText to ""
          set userFields to {{}}
          set secretFields to {{}}
          set cancelButtons to {{}}
          set confirmButtons to {{}}
          set authStage to "element_read"
          repeat with elementIndex from 1 to elementLimit
            set e to item elementIndex of elements
            -- Stop at the failing operation: retain its numeric error, do not
            -- combine multiple AX failures into an unclassified count.
            set r to role of e
            {AUTH_PROMPT_COLLECTION}
            if r is "AXTextField" or r is "AXComboBox" then
              if subrole of e is "AXSecureTextField" then
                set end of secretFields to e
              else
                set end of userFields to e
              end if
            end if
            if r is "AXButton" then
              set buttonName to name of e
              if buttonName is "Cancel" or buttonName is "Отмена" then set end of cancelButtons to e
              if buttonName is "OK" or buttonName is "Allow" or buttonName is "ОК" then set end of confirmButtons to e
            end if
          end repeat
          set authStage to "prompt_match"
          if (valueText contains {apple_string(prompt)}) or (nameText contains {apple_string(prompt)}) then
            -- Return only a classification, never the dialog's accessible text.
            if {str(not cancel).lower()} then
              set rejectionText to valueText & " " & nameText & " " & descriptionText
              if (rejectionText contains "password is incorrect") or (rejectionText contains "password you entered is incorrect") or (rejectionText contains "incorrect password") or (rejectionText contains "user name or password is incorrect") or (rejectionText contains "неверный пароль") or (rejectionText contains "неправильный пароль") or (rejectionText contains "пароль введён неверно") then return "rejected"
            end if
            {action}
          end if
    end tell
    return "absent"
    on error number errorCode
      return "ax_error|" & authStage & "|" & errorCode
    end try
    '''
    response = applescript(script, sensitive=True, timeout=timeout)
    if response in {"absent", "cancelled", "submitted", "pending", "rejected"}:
        return response
    match = re.fullmatch(r"ax_error\|([a-z_]+)\|(-?[0-9]{1,10})", response)
    if match and match[1] in AUTH_STAGES and -(2**31) <= int(match[2]) < 2**31:
        stage, code = match[1], int(match[2])
        if cancel:
            raise QualificationError(f"native Cancel action failed; stage={stage} code={code}")
        return {"state": "ax_error", "stage": stage, "code": code}
    # Unknown output may contain accessible text; never include it in evidence.
    raise QualificationError("unexpected native authorization observation")


AUTH_PROCESS_NAMES = ("SecurityAgent", "SecurityAgentHelper-arm64", "SecurityAgentHelper-x86_64")


def auth_snapshot(prompt):
    """Diagnostic-only: never click helper UI or return any accessible text."""
    names = "{" + ",".join(map(apple_string, AUTH_PROCESS_NAMES)) + "}"
    script = f'''
    set reportText to ""
    tell application "System Events"
      repeat with expectedName in {names}
        set processName to contents of expectedName
        try
        if exists application process processName then
          set agent to application process processName
          set windowCount to count of windows of agent
          set reportText to reportText & "process=" & processName & "|present=1|windows=" & windowCount & linefeed
          set windowLimit to windowCount
          if windowLimit > 3 then set windowLimit to 3
          repeat with windowIndex from 1 to windowLimit
            set w to window windowIndex of agent
            {AUTH_WINDOW_ELEMENTS}
            set staticCount to 0
            set textCount to 0
            set comboCount to 0
            set secureCount to 0
            set buttonCount to 0
            set cancelCount to 0
            set confirmCount to 0
            set readErrors to 0
            set valueText to ""
            set nameText to ""
            set descriptionText to ""
            repeat with elementIndex from 1 to elementLimit
              set e to item elementIndex of elements
              try
                set r to role of e
                if r is "AXStaticText" then set staticCount to staticCount + 1
                if r is "AXTextField" then set textCount to textCount + 1
                if r is "AXComboBox" then set comboCount to comboCount + 1
                if r is "AXTextField" or r is "AXComboBox" then
                  if subrole of e is "AXSecureTextField" then set secureCount to secureCount + 1
                end if
                if r is "AXButton" then
                  set buttonCount to buttonCount + 1
                  set buttonName to name of e
                  if buttonName is "Cancel" or buttonName is "Отмена" then set cancelCount to cancelCount + 1
                  if buttonName is "OK" or buttonName is "Allow" or buttonName is "ОК" then set confirmCount to confirmCount + 1
                end if
                {AUTH_PROMPT_COLLECTION}
              on error
                set readErrors to readErrors + 1
              end try
            end repeat
            set pv to (valueText contains {apple_string(prompt)}) as integer
            set pn to (nameText contains {apple_string(prompt)}) as integer
            set pd to (descriptionText contains {apple_string(prompt)}) as integer
            set slipstreamText to ((valueText & nameText & descriptionText) contains "Slipstream") as integer
            set reportText to reportText & "process=" & processName & "|window=" & windowIndex & "|elements=" & (count of elements) & "|static=" & staticCount & "|text=" & textCount & "|combo=" & comboCount & "|secure=" & secureCount & "|buttons=" & buttonCount & "|cancel=" & cancelCount & "|confirm=" & confirmCount & "|prompt_value=" & pv & "|prompt_name=" & pn & "|prompt_description=" & pd & "|slipstream=" & slipstreamText & "|read_errors=" & readErrors & linefeed
          end repeat
        else
          set reportText to reportText & "process=" & processName & "|present=0|windows=0" & linefeed
        end if
        on error
          set reportText to reportText & "process=" & processName & "|query_error=1" & linefeed
        end try
      end repeat
    end tell
    return reportText
    '''
    raw = applescript(script, sensitive=True, timeout=10)
    rows = []
    allowed = {"present", "windows", "window", "elements", "static", "text", "combo", "secure", "buttons", "cancel", "confirm",
               "prompt_value", "prompt_name", "prompt_description", "slipstream", "read_errors", "query_error"}
    for line in raw.splitlines()[:15]:
        row = {}
        for item in line.split("|"):
            key, value = item.split("=", 1)
            if key == "process" and value in AUTH_PROCESS_NAMES:
                row[key] = value
            elif key in allowed and value.isdecimal():
                row[key] = int(value)
            else:
                raise QualificationError("unexpected authorization diagnostic shape")
        rows.append(row)
    return rows


def redacted_text(raw, secrets_to_hide=()):
    text = raw.decode(errors="replace") if isinstance(raw, bytes) else str(raw)
    for secret in secrets_to_hide:
        if secret:
            text = text.replace(secret, "[redacted]")
    lines = []
    for line in text.splitlines():
        if re.search(r"(?i)(?:password|secret|token|credentials?|authorization)\s*[:=]|://[^ /:]+:[^ /@]+@|BEGIN .*PRIVATE KEY", line):
            line = "[redacted credential-bearing line]"
        lines.append(line)
    return "\n".join(lines)


def redacted_error_excerpt(raw, secrets_to_hide=()):
    lines = [line[:400] for line in redacted_text(raw, secrets_to_hide).splitlines()
             if re.search(r"(?i)error|fail|cancel|authoriz|service lifecycle|service action|redacted", line)]
    return "\n".join(lines[-8:])[-2000:]


def owned_operation_snapshot(pid, prompt):
    census = run(["/bin/ps", "-axww", "-o", "uid=,pid=,ppid=,command="], check=False)
    if census.returncode or census.stderr.strip() or not census.stdout.strip():
        return {"observation": "unknown"}
    children = scripts = operations = 0
    for line in census.stdout.decode().splitlines():
        fields = line.split(None, 3)
        if len(fields) != 4:
            return {"observation": "unknown"}
        if fields[0] == str(os.getuid()) and fields[2] == str(pid):
            children += 1
            if fields[3].startswith("/usr/bin/osascript "):
                scripts += 1
                operations += int(prompt in fields[3] and "do shell script" in fields[3])
    return {"observation": "known", "children": children, "osascript_children": scripts, "operation_prompt_children": operations}


def root_readiness_snapshot():
    """Failure-only fixed fields; never serialize source JSON or runtime paths."""
    def read(path, limit):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
                raise ValueError("bounded regular file required")
            raw = os.read(fd, limit + 1)
            if len(raw) > limit:
                raise ValueError("bounded file required")
            return raw, {"uid": meta.st_uid, "mode": stat.S_IMODE(meta.st_mode), "nlink": meta.st_nlink}
        finally:
            os.close(fd)
    def fields(raw):
        if not isinstance(raw, dict):
            return {}
        allowed = {"active", "dormant", "starting", "recovering", "stopping", "off", "conflict"}
        values = {key: value if isinstance(value, str) and value in allowed else "unknown"
                  for key in ("state", "phase") if (value := raw.get(key)) is not None}
        values.update({key: raw[key] for key in ("pid", "heartbeat_seq")
                       if type(raw.get(key)) is int and 0 <= raw[key] <= (2**64 - 1)})
        if type(raw.get("pf_active")) is bool:
            values["pf_active"] = raw["pf_active"]
        return values
    result = {}
    for label, path, limit in (("status", STATUS, 262144), ("attestation", ATTESTATION, 4096)):
        try:
            meta = path.lstat()
            result[label] = {"metadata": {"uid": meta.st_uid, "mode": stat.S_IMODE(meta.st_mode), "nlink": meta.st_nlink}}
            raw, metadata = read(path, limit)
            result[label] = {"metadata": metadata}
            raw = json.loads(raw)
            selected = raw.get("daemon", {}) if label == "status" else raw
            result[label] = {**fields(selected), "metadata": metadata}
            if label == "attestation" and type(raw.get("launchd", {}).get("pid")) is int and 0 <= raw["launchd"]["pid"] <= (2**63 - 1):
                result[label]["pid"] = raw["launchd"]["pid"]
        except (OSError, ValueError, TypeError, AttributeError):
            result.setdefault(label, {})["observation"] = "unavailable"
    try:
        meta = Path(str(ATTESTATION) + ".daemon").lstat()
        result["witness"] = {"regular": stat.S_ISREG(meta.st_mode), "uid": meta.st_uid,
                             "mode": stat.S_IMODE(meta.st_mode), "nlink": meta.st_nlink}
    except OSError:
        result["witness"] = {"observation": "unavailable"}
    return result


def failure_snapshot(tray, intent, prompt, secrets_to_hide):
    snapshot = {"prompt": prompt}
    def collect(key, operation):
        try:
            snapshot[key] = operation()
        except Exception as error:
            snapshot[key] = {"observation": "unavailable", "reason": redacted_text(str(error), secrets_to_hide)[:400]}
    collect("intent", lambda: {b"v1 stopping\n": "stopping", b"v1 stopped\n": "stopped"}.get(intent.read_bytes(), "unrecognized") if intent.exists() else "absent")
    collect("root_readiness", root_readiness_snapshot)
    if tray:
        collect("tray_alive_owned", tray.alive)
        collect("tray_returncode", lambda: tray.process.poll() if tray.process else None)
        if tray.process:
            collect("owned_operation", lambda: owned_operation_snapshot(tray.process.pid, prompt))
        def log_excerpt():
            size = os.fstat(tray.log.fileno()).st_size
            offset = max(0, size - 16384)
            raw = os.pread(tray.log.fileno(), 16384, offset)
            if offset:
                raw = raw.partition(b"\n")[2]  # never expose a partial first credential
            return redacted_error_excerpt(raw, secrets_to_hide)
        collect("tray_error_excerpt", log_excerpt)
    collect("authorization_ui", lambda: auth_snapshot(prompt))
    return snapshot


def record_failure_snapshot(result, capture, stage):
    # The first observation belongs to the failing operation. A later context
    # exit may delete its account or release its lock; never overwrite it then.
    if "diagnostics" in result:
        return
    result["diagnostics_capture"] = {"stage": stage, "phase": result.get("phase")}
    try:
        result["diagnostics"] = capture()
    except Exception:
        result["diagnostics"] = {"observation": "unavailable"}


def record_failure(result, error, secrets_to_hide):
    if isinstance(error, FixtureAdminError):
        result["fixture_admin"] = error.diagnostic
    elif getattr(error, "_fixture_admin_cleanup_confirmed", False) is True:
        result["fixture_admin"] = {
            "primary": _fixture_admin_issue("body", error), "cleanup": {"status": "confirmed"},
        }
        create_native = getattr(error, "_fixture_admin_create_native", None)
        if create_native is not None:
            result["fixture_admin"]["create_native"] = create_native
    detail = redacted_text(str(error), secrets_to_hide)[:1000]
    if "failure" not in result:
        result["failure"] = detail
    elif detail != result["failure"]:
        result["fixture_unwind_failure"] = detail


@contextmanager
def capture_failure_before_cleanup(result, capture, *, secrets_to_hide=()):
    try:
        yield
    except BaseException as error:
        record_failure(result, error, secrets_to_hide)
        record_failure_snapshot(result, capture, "before_fixture_cleanup")
        raise


def status_observation():
    try:
        status = json.loads(STATUS.read_bytes())
        daemon = status["daemon"]
        pid = daemon["pid"]
        sequence = daemon["heartbeat_seq"]
        if (status.get("schema_version") != 2 or not isinstance(pid, int) or pid <= 1
                or not isinstance(sequence, int) or sequence <= 0
                or daemon.get("state") not in {"active", "dormant"}
                or daemon.get("phase") != "active"
                or time.time() - float(daemon["updated_at"]) > 15):
            return None
        return pid, sequence
    except (OSError, ValueError, KeyError, TypeError):
        return None


def wait_progress(previous=None, timeout=60):
    baseline = previous
    def progressing():
        nonlocal baseline
        observed = status_observation()
        if not observed:
            baseline = None
            return False
        old, baseline = baseline, observed
        if old and old[0] == observed[0] and observed[1] > old[1]:
            # A status file alone cannot witness the root service.
            result = run(["/bin/launchctl", "print", ROOT_TARGET], check=False)
            pids = re.findall(rb"^\s*pid\s*=\s*([0-9]+)\s*$", result.stdout, re.MULTILINE)
            return observed if result.returncode == 0 and len(pids) == 1 and int(pids[0]) == observed[0] else False
        return False
    return wait(progressing, "fresh owned root heartbeat did not advance", timeout)


def continued_root(previous):
    observed = wait_progress(previous)
    if observed[0] != previous[0]:
        raise QualificationError("failed/cancelled stop unexpectedly restarted the root daemon")
    return observed


def routing_residue_clear():
    if any(path.exists() or path.is_symlink() for path in STOP_RESIDUE):
        return False
    for selector in ("-sn", "-sr"):
        result = run(["/usr/bin/sudo", "-n", "/sbin/pfctl", "-a", "com.apple/slipstream", selector], check=False)
        known_warnings = {b"No ALTQ support in kernel", b"ALTQ related functions disabled"}
        if (result.returncode or result.stdout.strip()
                or any(line.strip() not in known_warnings for line in result.stderr.splitlines() if line.strip())):
            return False
    return True


def root_stopped():
    result = run(["/bin/launchctl", "print", ROOT_TARGET], check=False)
    missing = f'Could not find service "{ROOT_LABEL}" in domain for system'.encode()
    if result.returncode == 0 or missing not in result.stderr:
        return False
    disabled = run(["/bin/launchctl", "print-disabled", "system"]).stdout
    pattern = rb'"' + ROOT_LABEL.encode() + rb'"\s*=>\s*(?:true|disabled)\s*,?\s*$'
    if not any(re.search(pattern, line) for line in disabled.splitlines()):
        return False
    listener = run(["/usr/bin/sudo", "-n", "/usr/sbin/lsof", "-nP", "-iTCP:1080", "-sTCP:LISTEN", "-t"], check=False)
    if listener.returncode != 1 or listener.stdout.strip() or listener.stderr.strip():
        return False
    census = run(["/bin/ps", "-axww", "-o", "uid=,pid=,command="], check=False)
    if census.returncode or not census.stdout.strip() or census.stderr.strip():
        return False
    for line in census.stdout.decode().splitlines():
        fields = line.split(None, 2)
        if len(fields) != 3:
            return False
        if fields[0] == "0" and (fields[2] == str(INSTALL_DIR / "slipstreamd") or fields[2].startswith(str(INSTALL_DIR / "slipstreamd") + " ")):
            return False
        if "--pending-navigation-browser-probe" in fields[2].split():
            return False
    return routing_residue_clear()


class NativeHostSnapshot:
    def __init__(self, home, executable):
        self.path = home / "Library/Application Support/Google/Chrome/NativeMessagingHosts/dev.slipstream.semantic.json"
        self.executable = executable
        self.before = None
        if self.path.exists() or self.path.is_symlink():
            metadata = self.path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_size > 65536:
                raise QualificationError("unsafe existing native-host manifest")
            self.before = (self.path.read_bytes(), stat.S_IMODE(metadata.st_mode))

    def restore(self):
        if self.path.exists() or self.path.is_symlink():
            metadata = self.path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_size > 65536:
                raise QualificationError("native-host manifest ownership changed")
            current = self.path.read_bytes()
            if self.before and current == self.before[0]:
                self.path.chmod(self.before[1])
                return
            manifest = json.loads(current)
            if manifest.get("name") != "dev.slipstream.semantic" or manifest.get("path") != str(self.executable):
                raise QualificationError("native-host manifest is not this fixture's registration")
            self.path.unlink()
        if self.before:
            self.path.write_bytes(self.before[0])
            self.path.chmod(self.before[1])


class OwnedPrelistenerFixture:
    """Inert native child at the real ownership boundary; never opens a socket."""
    def __init__(self, config_dir):
        self.directory = config_dir
        self.executable = config_dir / "runtime/geph5-client"
        self.config = config_dir / "geph-active.yaml"
        self.record = config_dir / "geph-owned.json"
        self.process = None

    def start(self):
        require_disposable()
        for directory in (self.directory, self.executable.parent):
            metadata = directory.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
                raise QualificationError("inert owned fixture requires owner-private directories")
        if any(path.exists() or path.is_symlink() for path in (self.executable, self.config, self.record)):
            raise QualificationError("refusing to replace existing owned fixture paths")
        source = b'''#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 3 || strcmp(argv[1], "--config") || access(argv[2], R_OK)) return 64;
    puts("ready"); fflush(stdout);
    for (;;) pause();
}
'''
        run(["/usr/bin/cc", "-x", "c", "-", "-o", str(self.executable)], input=source, timeout=60)
        self.executable.chmod(0o700)
        with self.config.open("xb") as handle:
            handle.write(b"# inert Stop-Quit fixture: no credentials or network\n")
        self.config.chmod(0o600)
        self.process = subprocess.Popen([str(self.executable), "--config", str(self.config)],
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            if not selector.select(10) or self.process.stdout.readline().strip() != b"ready":
                raise QualificationError("inert owned process did not become ready")
        if not self.identity():
            raise QualificationError("inert owned process identity unconfirmed")
        listener = run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(self.process.pid), "-i", "-t"], check=False)
        if listener.returncode != 1 or listener.stdout.strip() or listener.stderr.strip():
            raise QualificationError("inert owned process unexpectedly has network sockets")
        record = {"pid": self.process.pid, "uid": os.getuid(), "executable": str(self.executable),
                  "config": str(self.config), "launchd_label": "dev.slipstream.geph"}
        with self.record.open("xb") as handle:
            handle.write((json.dumps(record) + "\n").encode())
        self.record.chmod(0o600)

    def identity(self):
        if not self.process or self.process.poll() is not None:
            return False
        observed = run(["/bin/ps", "-ww", "-p", str(self.process.pid), "-o", "uid=,command="], check=False)
        parts = observed.stdout.decode().strip().split(None, 1)
        return (observed.returncode == 0 and not observed.stderr.strip() and len(parts) == 2
                and parts[0] == str(os.getuid()) and parts[1] == f"{self.executable} --config {self.config}")

    def assert_stopped(self):
        # Waiting reaps this direct child; it does not send a signal.
        if self.process.wait(timeout=10) not in (-signal.SIGTERM, -signal.SIGKILL):
            raise QualificationError("owned fixture did not exit through the real stop signal")
        observed = run(["/bin/ps", "-p", str(self.process.pid), "-o", "uid=,command="], check=False)
        if (observed.returncode != 1 or observed.stdout.strip() or observed.stderr.strip()
                or self.record.exists() or self.record.is_symlink()):
            raise QualificationError("owned fixture absence was not confirmed after Quit")

    def close(self):
        if not self.process:
            return
        if self.process.poll() is None:
            if not self.identity():
                raise QualificationError("refusing cleanup of unowned inert fixture")
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                if not self.identity():
                    raise QualificationError("inert fixture identity changed before cleanup")
                self.process.kill()
                self.process.wait(timeout=5)
        self.process.stdout.close()


def preserved(settings, expected, retained):
    if settings.read_bytes() != expected or retained.read_bytes() != b"retained runtime\n":
        raise QualificationError("Stop/reopen changed settings or retained runtime")


class Tray:
    def __init__(self, executable, log):
        self.executable, self.log, self.process = executable, log, None

    def start(self, *args):
        if self.process and self.process.poll() is None:
            raise QualificationError("tray is already running")
        self.process = subprocess.Popen([str(self.executable), *args], stdin=subprocess.DEVNULL,
                                        stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        wait(lambda: self.process.poll() is None and self.identity(), "tray identity unavailable", 20)
        return self.process.pid

    def identity(self):
        if self.process is None:
            return False
        result = run(["/bin/ps", "-p", str(self.process.pid), "-o", "uid=,command="], check=False)
        parts = result.stdout.decode().strip().split(None, 1)
        return len(parts) == 2 and parts[0] == str(os.getuid()) and (
            parts[1] == str(self.executable) or parts[1].startswith(str(self.executable) + " "))

    def checkpoint(self):
        return os.fstat(self.log.fileno()).st_size

    def error_since(self, offset, text):
        return text.encode() in os.pread(self.log.fileno(), 65536, offset)

    def alive(self):
        return self.process is not None and self.process.poll() is None and self.identity()

    def close(self):
        if self.process and self.process.poll() is None:
            if not self.identity():
                raise QualificationError("refusing cleanup of unowned tray")
            if os.getpgid(self.process.pid) != self.process.pid:
                raise QualificationError("tray cleanup process group changed")
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if not self.identity():
                    raise QualificationError("tray identity changed before cleanup")
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=10)


@contextmanager
def installer_lock():
    code = '''import fcntl,os,stat,sys
fd=os.open(sys.argv[1],os.O_RDWR|os.O_NOFOLLOW)
m=os.fstat(fd)
assert stat.S_ISREG(m.st_mode) and m.st_uid==0 and stat.S_IMODE(m.st_mode)==0o600
fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
print("locked",flush=True)
sys.stdin.buffer.read()
os.close(fd)
'''
    child = subprocess.Popen(["/usr/bin/sudo", "-n", sys.executable, "-c", code, LOCK],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            if not selector.select(15):
                raise QualificationError("installer lock fixture did not start")
        if child.stdout.readline().strip() != b"locked":
            raise QualificationError("could not establish real installer lock contention")
        yield
    finally:
        child.stdin.close()
        child.wait(timeout=10)


def account_names():
    result = run(["/usr/bin/dscl", ".", "-list", "/Users"], sensitive=True)
    names = result.stdout.decode().splitlines()
    if "root" not in names or any(not name or any(ch.isspace() for ch in name) for name in names):
        raise QualificationError("local account inventory is incomplete")
    return set(names)


def _fixture_admin_native(stage, stdout, stderr):
    """Closed output classification, never a credential or acceptance decision."""
    def result(status, error=None, code=None):
        return {"status": status, "error": error, "code": code}

    if type(stdout) is not bytes or type(stderr) is not bytes:
        return result("unrecognized")
    if len(stdout) + len(stderr) > 8192:
        return result("oversized")
    try:
        lines = (stdout.decode("utf-8") + "\n" + stderr.decode("utf-8")).splitlines()
    except UnicodeDecodeError:
        return result("unrecognized")
    if not any(line.strip() for line in lines):
        return result("absent")
    # Apple DS enums are recognized only with their exact numeric pairing.
    ds_errors = {
        ("-14090", "eDSAuthFailed"): -14090,
        ("-14096", "eDSAuthBadPassword"): -14096,
        ("-14098", "eDSAuthUnknownUser"): -14098,
        ("-14120", "eDSPermissionError"): -14120,
    }
    found, unknown_marker = set(), False
    for line in lines:
        if stage == "authenticate" and "<dscl_cmd> DS Error:" in line:
            match = re.fullmatch(r"<dscl_cmd> DS Error: (-?[0-9]+) \((eDS[A-Za-z0-9]+)\)", line.strip())
            pair = match.groups() if match else None
            if pair in ds_errors:
                found.add((pair[1], ds_errors[pair]))
            else:
                unknown_marker = True
        elif stage == "create" and "New account password error." in line:
            match = re.search(r"New account password error\. [^\r\n]* \((540[0-6])\)$", line)
            if match:
                # sysadminctl's NSError domain is unknown. Record only its fixed
                # marker and this closed code set, not an OD cause inference.
                found.add(("sysadminctl_password_error", int(match[1])))
            else:
                unknown_marker = True
    if len(found) > 1:
        return result("conflicting")
    if unknown_marker or not found:
        return result("unrecognized")
    error, code = found.pop()
    return result("recognized", error, code)


def _fixture_admin_command(stage, args, native, *, timeout):
    # Same single private command and return-code policy as run(check=True).
    # Inspect only completed create/auth outputs before run would discard them.
    result = run(args, check=False, sensitive=True, timeout=timeout)
    try:
        native[stage] = _fixture_admin_native(stage, result.stdout, result.stderr)
    except Exception:
        # Optional observation must not change command acceptance or its error.
        native[stage] = {"status": "unrecognized", "error": None, "code": None}
    if result.returncode:
        raise PrivateOperationError(f"{Path(args[0]).name} failed ({result.returncode}): ",
                                    result.returncode) from None
    return result


def _fixture_admin_issue(stage, error, native=None):
    # Never inspect exception text, arguments, filenames or process output.
    code = None
    if isinstance(error, PrivateOperationError):
        kind, code = "command_failed", error.returncode
    elif isinstance(error, (PrivateOperationTimeout, subprocess.TimeoutExpired, TimeoutError)):
        kind = "timeout"
    elif isinstance(error, OSError):
        kind, code = "os_error", error.errno
    elif isinstance(error, QualificationError):
        kind = "refused"
    else:
        kind = "operation_failed"
    if type(code) is not int or not -(2 ** 31) <= code < 2 ** 31:
        code = None
    issue = {"stage": stage, "kind": kind, "code": code}
    if native is not None:
        issue["native"] = native
    return issue


@contextmanager
def fixture_admin():
    require_disposable()
    username = "slipstop" + secrets.token_hex(4)
    password = secrets.token_urlsafe(32)
    user_home = Path("/Users") / username
    attempted = False
    primary = primary_issue = None
    cleanup = {"status": "not_needed"}
    cleanup_control = None
    native = {}
    stage = "inventory_before"
    try:
        if username in account_names() or user_home.exists() or user_home.is_symlink():
            raise QualificationError("temporary admin identity is not fresh")
        # An unknown command result may already have created the account.
        attempted = True
        stage = "create"
        _fixture_admin_command(stage, ["/usr/bin/sudo", "-n", "/usr/sbin/sysadminctl", "-addUser", username,
                                       "-password", password, "-admin"], native, timeout=60)
        stage = "membership"
        membership = run(["/usr/sbin/dseditgroup", "-o", "checkmember", "-m", username, "admin"], sensitive=True)
        stage = "inventory_after"
        if username not in account_names():
            raise QualificationError("temporary administrator creation was not confirmed")
        stage = "membership"
        if not membership.stdout.startswith(b"yes "):
            raise QualificationError("temporary administrator creation was not confirmed")
        # Membership does not prove that the random fixture password is usable.
        # Authenticate once against the local node before any native UI action.
        stage = "authenticate"
        _fixture_admin_command(stage, ["/usr/bin/dscl", ".", "-authonly", username, password],
                               native, timeout=15)
        stage = "body"
        yield username, password
    except BaseException as error:
        primary = error
        primary_issue = _fixture_admin_issue(stage, error, native.get(stage))
    finally:
        if attempted:
            cleanup_stage = "cleanup_inventory_before"
            try:
                if username in account_names():
                    cleanup_stage = "delete"
                    run(["/usr/bin/sudo", "-n", "/usr/sbin/sysadminctl", "-deleteUser", username],
                        sensitive=True, timeout=60)
                cleanup_stage = "cleanup_inventory_after"
                if username in account_names() or user_home.exists() or user_home.is_symlink():
                    raise QualificationError("temporary administrator cleanup was not confirmed")
                cleanup = {"status": "confirmed"}
            except BaseException as error:
                cleanup = {"status": "failed", **_fixture_admin_issue(cleanup_stage, error)}
                if not isinstance(error, Exception):
                    cleanup_control = error
    # Keep a completed create observation only when reporting a later failure.
    create_native = native.get("create") if stage != "create" else None
    control = cleanup_control
    if control is None and primary is not None and not isinstance(primary, Exception):
        control = primary
    if control is not None:
        # Preserve cancellation/exit semantics and retain only the safe outcomes.
        try:
            control.add_note(str(FixtureAdminError(primary_issue, cleanup, create_native)))
        except Exception:
            pass
        raise control
    if cleanup["status"] == "failed" or (primary is not None and stage != "body"):
        raise FixtureAdminError(primary_issue, cleanup, create_native) from None
    if primary is not None:
        # Keep the caller's exception identity when cleanup succeeded. The marker
        # adds only a closed outcome to Stop-Quit's later failure report.
        try:
            primary._fixture_admin_cleanup_confirmed = True
            primary._fixture_admin_create_native = create_native
        except Exception:
            pass
        raise primary


def run_qualification(bundle, report):
    require_disposable()
    bundle = bundle.resolve(strict=True)
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if runner_temp not in bundle.parents or bundle.suffix != ".app":
        raise QualificationError("expected the immutable candidate unpacked under RUNNER_TEMP")
    executable = bundle / "Contents/MacOS/slipstream"
    daemon = bundle / "Contents/Resources/slipstreamd/slipstreamd"
    if not executable.is_file() or not daemon.is_file():
        raise QualificationError("packaged executables unavailable")
    if INSTALL_DIR.exists() or ROOT_PLIST.exists():
        raise QualificationError("prior root fixture was not cleaned up")
    if applescript('tell application "System Events" to return UI elements enabled') != "true":
        raise QualificationError("runner Accessibility UI automation is unavailable")
    name = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())["CFBundleName"]
    home = Path.home()
    native_host = NativeHostSnapshot(home, executable)
    config = home / "Library/Application Support/dev.slipstream.tray"
    login = home / "Library/LaunchAgents" / f"{name}.plist"
    if login.exists() or login.is_symlink():
        raise QualificationError("unexpected pre-existing login registration")
    geph_plist = home / "Library/LaunchAgents/dev.slipstream.geph.plist"
    if geph_plist.exists():
        raise QualificationError("unexpected pre-existing owned Geph job")
    cases, cleanup_errors = [], []
    backup = runner_temp / ("stop-ui-user-state-" + secrets.token_hex(6))
    if config.is_symlink() or (config.exists() and config.stat().st_uid != os.getuid()):
        raise QualificationError("refusing unsafe existing user state")
    settings = config / "geph.json"
    preferences = b'{"enabled":"0","exit":"auto"}\n'
    retained = config / "runtime/stop-ui-retained"
    intent = config / "service-lifecycle-v1"
    ownership = config / "geph-owned.json"
    log = tray = sentinel = owned_fixture = None
    redactions = []
    active_prompt = STOP_PROMPT
    config_created = login_created = root_attempted = False
    result = {"result": "fail", "scope": "native menu/admin/root and inert owned-process stop, reopen; Geph tunnel intentionally disabled",
              "commit": os.environ.get("GITHUB_SHA"), "app_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(), "phase": "preparing", "cases": cases}
    def click_stop(pid):
        result["last_menu_action"] = menu_action(pid, STOP_LABELS)
        result["last_menu_item_enabled"] = True
    def observe_auth(prompt, **kwargs):
        response = auth_action(prompt, **kwargs)
        category = "ax_error" if isinstance(response, dict) else response
        counts = result.setdefault("authorization_results", {})
        counts[category] = counts.get(category, 0) + 1
        return response
    def capture_diagnostics():
        return failure_snapshot(tray, intent, active_prompt, redactions)
    try:
        if config.exists():
            config.rename(backup)
        config.mkdir(mode=0o700, parents=True)
        config_created = True
        settings.write_bytes(preferences)
        settings.chmod(0o600)
        (config / "runtime").mkdir(mode=0o700)
        retained.write_bytes(b"retained runtime\n")
        login.parent.mkdir(exist_ok=True)
        with login.open("xb") as handle:
            login_created = True
            handle.write(plistlib.dumps({"Label": name, "ProgramArguments": [str(executable)], "RunAtLoad": True}))
        login.chmod(0o600)
        log = tempfile.TemporaryFile()
        tray = Tray(executable, log)
        sentinel = ExternalListenerSentinel()
        with fixture_admin() as (username, password), \
                capture_failure_before_cleanup(result, capture_diagnostics, secrets_to_hide=redactions):
            redactions.extend((username, password))
            result["fixture_admin_credentials_verified"] = True
            root_attempted = True
            run(["/usr/bin/sudo", "-n", str(daemon), "--install"], timeout=180)
            initial = wait_progress()
            pid = tray.start()
            def visible_menu():
                try:
                    return menu_action(pid)
                except QualificationError:
                    return False
            wait(visible_menu, "native status menu unavailable", 20)
            result["phase"] = "native_cancel"
            checkpoint = tray.checkpoint()
            click_stop(pid)
            wait(lambda: observe_auth(STOP_PROMPT, cancel=True) == "cancelled", "native Cancel was not observed", 30)
            wait(lambda: intent.exists() and intent.read_bytes() == b"v1 stopping\n", "cancel lost durable stop intent")
            wait(lambda: tray.error_since(checkpoint, "administrator action failed") and "administrator action failed" in menu_action(pid), "cancel phase error not visible")
            if not tray.alive():
                raise QualificationError("tray exited after native cancellation")
            continued_root(initial)
            sentinel.check()
            cases.append({"case": "native_cancel", "result": "pass", "root_continued": True, "ui_error_visible": True})

            def operation_auth(prompt, *, submit=True, timeout=15):
                if submit:
                    return observe_auth(prompt, username=username, password=password, timeout=timeout)
                return observe_auth(prompt, submit=False, timeout=timeout)

            with installer_lock(), \
                    capture_failure_before_cleanup(result, capture_diagnostics, secrets_to_hide=redactions):
                result["phase"] = "root_lock_failure"
                before = wait_progress()
                checkpoint = tray.checkpoint()
                click_stop(pid)
                submitted = authorize_until(lambda: tray.error_since(checkpoint, "administrator action failed") and "administrator action failed" in menu_action(pid), observe_auth=operation_auth, result=result, require_submission=True)
                # The old error may still be rendered for one status tick. The
                # waiter requires prompt dismissal and the fresh operation error.
                if not submitted:
                    raise QualificationError("root failure did not exercise native submission")
                time.sleep(2.5)
                if not tray.alive() or intent.read_bytes() != b"v1 stopping\n":
                    raise QualificationError("root failure lost UI or pending intent")
                continued_root(before)
            cases.append({"case": "root_lock_failure", "result": "pass", "native_submission": True, "operation_completed": True})

            ownership.write_bytes(b"unreadable cleanup fixture\n")
            ownership.chmod(0)
            result["phase"] = "partial_geph_cleanup_failure"
            checkpoint = tray.checkpoint()
            click_stop(pid)
            authorize_until(lambda: root_stopped() and tray.error_since(checkpoint, "Geph stop unconfirmed") and "Geph stop unconfirmed" in menu_action(pid), observe_auth=operation_auth, result=result)
            if not tray.alive() or intent.read_bytes() != b"v1 stopping\n":
                raise QualificationError("partial stop exited or claimed completion")
            preserved(settings, preferences, retained)
            sentinel.check()
            cases.append({"case": "partial_geph_cleanup_failure", "result": "pass", "root_stopped": True, "ui_retained": True})
            ownership.chmod(0o600)
            ownership.unlink()

            owned_fixture = OwnedPrelistenerFixture(config)
            owned_fixture.start()
            result["phase"] = "menu_stop_and_quit"
            if not owned_fixture.identity():
                raise QualificationError("owned pre-listener process disappeared before actual Quit")
            click_stop(pid)
            authorize_until(lambda: tray.process.poll() is not None, observe_auth=operation_auth, result=result)
            if tray.process.returncode != 0 or not root_stopped() or intent.read_bytes() != b"v1 stopped\n":
                raise QualificationError("successful menu Quit was not fully confirmed")
            owned_fixture.assert_stopped()
            run(["/usr/bin/sudo", "-n", "/bin/test", "-f", str(INSTALL_DIR / "slipstreamd")])
            args = plistlib.loads(login.read_bytes())["ProgramArguments"]
            if args != [str(executable), "--autostart"]:
                raise QualificationError("legacy enabled login registration was not refreshed")
            preserved(settings, preferences, retained)
            sentinel.check()
            cases.append({"case": "menu_stop_and_quit", "result": "pass", "retained_runtime": True, "legacy_login_refreshed": True})
            cases.append({"case": "owned_prelistener_process_cleanup", "result": "pass", "native_process_absent": True,
                          "external_sentinel_preserved": True, "fixture_opens_network_sockets": False, "geph_account_used": False})

            result["phase"] = "login_keeps_stopped"
            tray.start("--autostart")
            time.sleep(6)
            if not tray.alive() or not root_stopped() or intent.read_bytes() != b"v1 stopped\n":
                raise QualificationError("login launch resumed stopped services")
            tray.close()
            cases.append({"case": "login_keeps_stopped", "result": "pass"})

            result["phase"] = "ordinary_reopen"
            active_prompt = START_PROMPT
            checkpoint = tray.checkpoint()
            tray.start()
            def resumed():
                if tray.error_since(checkpoint, "Slipstream service lifecycle: Resume:"):
                    raise QualificationError("ordinary reopen was rejected by production readiness; see diagnostics")
                return not intent.exists()
            authorize_until(resumed, observe_auth=operation_auth, result=result, prompt=START_PROMPT, timeout=150)
            resumed = wait_progress()
            if not tray.alive() or resumed[0] == initial[0]:
                raise QualificationError("ordinary reopen did not establish a new owned daemon")
            preserved(settings, preferences, retained)
            sentinel.check()
            cases.append({"case": "ordinary_reopen", "result": "pass", "fresh_daemon": True, "preferences_preserved": True})
            result["result"] = "pass"
            result["phase"] = "complete"
    except BaseException as error:
        result["result"] = "fail"
        record_failure(result, error, redactions)
        record_failure_snapshot(result, capture_diagnostics, "after_fixture_cleanup")
        raise
    finally:
        def restore_user_state():
            if config_created:
                if ownership.exists():
                    ownership.chmod(0o600)
                shutil.rmtree(config)
            if backup.exists():
                backup.rename(config)
        cleanups = [
            ("tray", lambda: tray.close() if tray else None),
            ("owned inert process", lambda: owned_fixture.close() if owned_fixture else None),
            ("root", lambda: run(["/usr/bin/sudo", "-n", str(daemon), "--uninstall"], timeout=180) if root_attempted else None),
            ("sentinel", lambda: sentinel.close() if sentinel else None),
            ("user state", restore_user_state),
            ("login fixture", lambda: login.unlink(missing_ok=True) if login_created else None),
            ("native-host manifest", native_host.restore),
            ("log", lambda: log.close() if log else None),
        ]
        for label, cleanup in cleanups:
            try:
                cleanup()
            except BaseException as error:
                cleanup_errors.append(f"{label}: {error}")
        result["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            result["result"] = "fail"
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps(result, indent=2) + "\n")
    if cleanup_errors:
        raise QualificationError("native fixture cleanup failed; see report")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-bundle", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        run_qualification(args.app_bundle, args.report)
    except (QualificationError, OSError, subprocess.SubprocessError) as error:
        if not args.report.exists():
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps({"result": "fail", "phase": "preflight", "failure": str(error), "cases": []}, indent=2) + "\n")
        print(f"Stop-Quit qualification failed: {error}", file=sys.stderr)
        return 1
    print(f"Native Stop-Quit qualification passed: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
