"""Hermetic public-path admission, real-initiator binding and bounded UI fixtures."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import time
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import public_update_observer as public
import public_update_menu_smoke as menu
import public_update_pair_smoke as driver
from native_root_update import Refused
from test_packaged_update_observer import (journal, IDENTITY, EXPECTED, STATUSES, UID, START,
                                          private, ack_for, Clock, bare_observer)


@pytest.fixture(autouse=True)
def no_native(monkeypatch):
    python_process = SimpleNamespace(start=subprocess.Popen, kill=os.kill)
    def forbidden(*_args, **_kwargs):
        pytest.fail("native command/signal forbidden in public fixture")
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "kill", forbidden)
    return python_process  # Only the explicit inert-Python launch regression uses this.


def original(target):
    return {"pid": 111, "uid": UID, "started": START, "state": "S",
            "command": str(target / "Contents/MacOS/slipstream")}


def public_backend(journal, tmp_path):
    value = public.PublicObserver.__new__(public.PublicObserver)
    value.__dict__.update(bare_observer(journal).__dict__)
    value.args = SimpleNamespace(output_dir=tmp_path, mode="commit")
    value.uid = UID
    value.target = Path(journal["target"])
    value.state = Path(journal["helper"]).parent.parent
    value.journal_path = value.state / "app-update-transaction-v1.json"
    value.ack_path = value.journal_path.with_suffix(".ack.json")
    value.root = tmp_path / "root"
    value.identity = value.manifest = value.initiator = value.last_journal = value.receipt = None
    value.events, value.last_event = [], {}
    value.expected = copy.deepcopy(EXPECTED)
    value.menu = SimpleNamespace(check_click=lambda: None)
    value.tproxy = SimpleNamespace(_daemon_update_identity=lambda item: item,
        _daemon_update_tree=lambda *_a, **_k: EXPECTED["old"]["bundle_tree_sha256"])
    (tmp_path / "normal-old-tray.log").touch()
    (tmp_path / "normal-old-tray.log").chmod(0o600)
    return value


def test_capture_binds_normal_app_and_schema2_without_trigger_receipt(journal, tmp_path, monkeypatch):
    value = public_backend(journal, tmp_path)
    process = original(value.target)
    value.process_snapshot = lambda _pid: process
    monkeypatch.setattr(public, "digest", lambda path: "9" * 64 if "watchdog" in path.name else EXPECTED["old"]["app_executable_sha256"])
    value.capture_original(SimpleNamespace(pid=111))
    assert value.initiator == process
    assert value.receipt is None
    value.bind(journal)
    assert value.last_journal == journal and value.identity == IDENTITY
    assert not hasattr(value.args, "trigger_dir")
    changed = copy.deepcopy(journal)
    changed["initiator_pid"] += 1
    with pytest.raises(Refused, match="initiator changed"):
        value.bind(changed)


@pytest.mark.parametrize("change", ["uid", "argv", "hash", "tree", "prior_journal"])
def test_capture_refuses_unproven_original(journal, tmp_path, monkeypatch, change):
    value = public_backend(journal, tmp_path)
    process = original(value.target)
    if change == "uid":
        process["uid"] += 1
    if change == "argv":
        process["command"] += " --prepare"
    if change == "prior_journal":
        private(value.journal_path, journal)
    if change == "tree":
        value.tproxy._daemon_update_tree = lambda *_a, **_k: "wrong"
    value.process_snapshot = lambda _pid: process
    monkeypatch.setattr(public, "digest", lambda _p: "wrong" if change == "hash" else EXPECTED["old"]["app_executable_sha256"])
    with pytest.raises(Refused):
        value.capture_original(SimpleNamespace(pid=111))


def exited_fixture(journal, tmp_path, code=0, current=None):
    value = public_backend(journal, tmp_path)
    value.initiator = original(value.target)
    value.identity = copy.deepcopy(IDENTITY)
    value.original_exited = False
    value.original_process = SimpleNamespace(poll=lambda: code)
    value.process_snapshot = lambda _pid: current
    value.observe_authorization = lambda: None
    return value


def test_normal_exit_uses_owned_waitpid_and_absence_not_synthetic_receipt(journal, tmp_path):
    value = exited_fixture(journal, tmp_path)
    value.read_receipt()
    assert value.original_exited and value.receipt is None
    event = value.events[-1]
    assert event["kind"] == "normal_old_exit" and event["value"]["returncode"] == 0
    assert event["value"]["signal_sent_by_driver"] is False


@pytest.mark.parametrize("code,current,identity", [(-15, None, True), (1, None, True),
    (0, {"pid": 111}, True), (0, None, False)])
def test_exit_rejects_signal_error_reused_pid_and_unobserved_transaction(journal, tmp_path, code, current, identity):
    value = exited_fixture(journal, tmp_path, code, current)
    if not identity:
        value.identity = None
    with pytest.raises(Refused):
        value.read_receipt()
    assert value.original_exited is False


def test_exit_between_waitpid_and_ps_is_observed_without_false_failure(journal, tmp_path):
    value = exited_fixture(journal, tmp_path)
    codes = iter([None, 0])
    value.original_process = SimpleNamespace(poll=lambda: next(codes))
    value.read_receipt()
    assert value.original_exited


@pytest.mark.parametrize("exited,ack,watchdog,authorized", [(False, True, True, True), (True, False, True, True), (True, True, False, True), (True, True, True, False)])
def test_commit_does_not_infer_old_exit_ack_cleanup_or_authorization(journal, tmp_path, exited, ack, watchdog, authorized):
    value = exited_fixture(journal, tmp_path)
    value.original_exited = exited
    value.authorization_confirmed = authorized
    value.root_status = copy.deepcopy(STATUSES["committed"])
    value.ack = ack_for(journal) if ack else None
    value.observe_once = lambda: None
    value.status = lambda: value.root_status
    value.watchdog_finished = lambda: watchdog
    value.deadline = 90.1
    diagnostics = []
    value.retain_public_diagnostic = lambda: diagnostics.append(True)
    clock = Clock()
    with pytest.raises(Refused):
        value.wait_transaction(clock=clock, sleep=clock.sleep)
    if exited and watchdog and (not ack or not authorized):
        assert not diagnostics  # Missing ACK/authorization is immediately terminal.
    else:
        assert diagnostics == [True] and clock.now >= .1


def test_commit_accepts_complete_real_evidence(journal, tmp_path):
    value = exited_fixture(journal, tmp_path)
    value.authorization_confirmed = True
    value.original_exited = True
    value.root_status = copy.deepcopy(STATUSES["committed"])
    value.ack = ack_for(journal)
    value.observe_once = lambda: None
    value.status = lambda: value.root_status
    value.watchdog_finished = lambda: True
    value.deadline = 100
    assert value.wait_transaction(clock=lambda: 0)["decision"] == "commit"


def test_no_journal_timeout_preserves_actual_failure_and_useful_diagnostic(journal, tmp_path):
    value = public_backend(journal, tmp_path)
    value.original_process = SimpleNamespace(poll=lambda: None)
    value.deadline = 90
    with pytest.raises(Refused, match="normal public update deadline exhausted"):
        value.wait_transaction(clock=lambda: 1)
    completion = next(event["value"] for event in value.events if event["kind"] == "completion_diagnostic")
    assert completion == {"journal_observed": False,
        "paths_present": {"journal": False, "ack": False}, "watchdog": "not_checked_before_journal"}
    assert value.events[-1]["kind"] == "public_completion"
    assert value.events[-1]["value"]["app_phase"] is None
    assert value.events[-1]["value"]["root_phase"] is None


def ax_report(process, executable, *, pressed=False):
    title = f"Install Slipstream {menu.VERSION}…"
    return {"status": "update_pressed" if pressed else "inspected",
        "identity": {"pid": process["pid"], "uid": process["uid"], "started": process["started"],
                     "executable": str(executable), "executable_sha256": "a" * 64},
        "actions": [{"kind": "press_update", "attempted": True, "ax_error": 0, "title": title}] if pressed else [],
        "installation_attempted": pressed,
        "update_items": [{"title": title, "enabled": True}]}


@pytest.mark.parametrize("change", [None, "pid", "birth", "hash", "version", "double_click", "ax_error"])
def test_exact_single_menu_action_binding(change, tmp_path):
    process = original(tmp_path)
    executable = tmp_path / "Contents/MacOS/slipstream"
    report = ax_report(process, executable, pressed=True)
    if change in {"pid", "birth", "hash"}:
        report["identity"][{"pid": "pid", "birth": "started", "hash": "executable_sha256"}[change]] = "wrong"
    if change == "version":
        report["actions"][0]["title"] = "Install Slipstream 0.1.9-preview.31…"
    if change == "double_click":
        report["actions"].append(copy.deepcopy(report["actions"][0]))
    if change == "ax_error":
        report["actions"][0]["ax_error"] = -1
    if change is None:
        menu.validate_ax(report, process, executable, "a" * 64, pressed=True)
    else:
        with pytest.raises(Refused):
            menu.validate_ax(report, process, executable, "a" * 64, pressed=True)


def test_helper_environment_never_carries_tokens_or_updater_overrides(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "not-a-real-token")
    monkeypatch.setenv("GITHUB_TOKEN", "not-a-real-token")
    monkeypatch.setenv("SLIPSTREAM_UPDATE_URL", "https://invalid.example")
    for key in ("GITHUB_ACTIONS", "SLIPSTREAM_DISPOSABLE_CI", "RUNNER_OS", "RUNNER_TEMP",
                "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("CI", "true")
    env = menu.helper_environment(SimpleNamespace(env={"HOME": "/fixture", "PATH": "/usr/bin"}))
    assert env == {"HOME": "/fixture", "PATH": "/usr/bin", "CI": "true"}


def test_launch_is_ordinary_executable_with_no_flags_or_ci_env(journal, tmp_path):
    value = public_backend(journal, tmp_path)
    value.env = {"HOME": "/fixture", "PATH": "/usr/bin"}
    captured = []
    value.capture_original = lambda child: captured.append(child.pid)
    ui = menu.PublicMenu(value)
    calls = []
    def start(argv, **kwargs):
        calls.append((argv, kwargs["env"], kwargs["umask"]))
        return SimpleNamespace(pid=111)
    (tmp_path / "normal-old-tray.log").unlink()
    ui.launch(start=start)
    ui.close()
    assert calls == [([str(value.target / "Contents/MacOS/slipstream")], value.env, 0o022)]
    assert captured == [111]


def test_normal_launch_child_permissions_do_not_inherit_private_driver_umask(tmp_path, no_native):
    # Isolate the private umask in an inert Python driver, not the pytest process.
    # It invokes the real PublicMenu.launch/Popen boundary with a Python fixture
    # executable at the expected relative path; no Slipstream payload is used.
    script = textwrap.dedent("""
        import json, os, stat, sys
        from pathlib import Path
        from types import SimpleNamespace
        sys.path.insert(0, sys.argv[1])
        from public_update_menu_smoke import PublicMenu
        root = Path(sys.argv[2])
        executable = root / "inert-python/Contents/MacOS/slipstream"
        executable.parent.mkdir(parents=True)
        executable.write_text("#!" + sys.executable + "\\n"
            "import os\\nfrom pathlib import Path\\n"
            "p = Path(os.environ['FIXTURE_ROOT']) / 'child-dir'\\np.mkdir()\\n"
            "(p / 'data').write_text('inert')\\n")
        executable.chmod(0o755)
        os.umask(0o077)
        backend = SimpleNamespace(target=root / "inert-python",
            args=SimpleNamespace(output_dir=root),
            env={"FIXTURE_ROOT": str(root)}, capture_original=lambda child: None)
        menu = PublicMenu(backend)
        child = menu.launch()
        try:
            assert child.wait(timeout=5) == 0
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            menu.close()
        parent_umask = os.umask(0o077)
        (root / "parent-report").write_text("private")
        modes = {name: stat.S_IMODE((root / name).stat().st_mode)
                 for name in ("child-dir", "child-dir/data", "normal-old-tray.log", "parent-report")}
        print(json.dumps({"parent_umask": parent_umask, "modes": modes}))
    """)
    child = no_native.start([sys.executable, "-c", script, str(REPO / "scripts"), str(tmp_path)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        stdout, stderr = child.communicate(timeout=15)
    finally:
        if child.poll() is None:
            no_native.kill(child.pid, 9)
            child.wait(timeout=5)
    assert child.returncode == 0, stderr.decode()
    assert json.loads(stdout) == {"parent_umask": 0o077, "modes": {
        "child-dir": 0o755, "child-dir/data": 0o644,
        "normal-old-tray.log": 0o600, "parent-report": 0o600}}


def test_click_is_async_one_shot_and_outcome_required(journal, tmp_path):
    value = public_backend(journal, tmp_path)
    value.initiator = original(value.target)
    value.process_snapshot = lambda _pid: value.initiator
    value.click_attempted = False
    value.env = {}
    ui = menu.PublicMenu(value)
    child = SimpleNamespace(pid=999, poll=lambda: None)
    calls = []
    def start(argv, **kwargs):
        calls.append(argv)
        return child
    ui.press(start=start)
    assert value.click_attempted and len(calls) == 1 and "--press-update" in calls[0]
    assert not ui.click_verified
    with pytest.raises(Refused, match="only once"):
        ui.press(start=start)
    ui.close()


def test_unknown_postclick_cannot_use_preclick_cleanup():
    with pytest.raises(Refused, match="pending public action"):
        driver.cleanup_before_click(SimpleNamespace(click_attempted=True))


def published_pair(tmp_path, monkeypatch):
    import make_release_manifest
    specs = copy.deepcopy(driver.PUBLIC_RELEASES)
    public_root = tmp_path / "public"
    candidates = {}
    for side, spec in specs.items():
        folder = public_root / side
        assets = folder / "assets"
        candidate = tmp_path / (side + "-candidate")
        assets.mkdir(parents=True); candidate.mkdir()
        candidates[side] = candidate
        names = ["Slipstream-macos-arm64.zip", "Slipstream.app.tar.gz", "Slipstream.app.tar.gz.sig",
                 "Slipstream.spdx.json", "dependency-audit.json", f"Slipstream_{spec['version']}_aarch64.dmg"]
        for name in spec["assets"]:
            (assets / name).write_text(name + side)
        (assets / "release-candidate-manifest.json").write_text(json.dumps({"artifacts": [{"name": n} for n in names]}))
        (assets / "latest.json").write_text(json.dumps({"version": spec["version"], "platforms": {
            "darwin-aarch64": {"url": f"https://github.com/aiwaki/slipstream/releases/download/v{spec['version']}/Slipstream.app.tar.gz",
                                "signature": (assets / "Slipstream.app.tar.gz.sig").read_text()}}}))
        release_manifest = {
            "schema_version": make_release_manifest.MANIFEST_SCHEMA_VERSION,
            "generator": make_release_manifest.MANIFEST_GENERATOR,
            "product": "Slipstream", "repository": "aiwaki/slipstream",
            "version": spec["version"], "tag": "v" + spec["version"], "channel": "preview",
            "source": {"commit": driver.PAIR[side]["source_commit"]},
            "build": {"target": "aarch64-apple-darwin"},
            "artifacts": [{"name": name, "sha256": driver.digest(assets / name),
                           "size": (assets / name).stat().st_size}
                          for name in spec["assets"] if name != "artifact-manifest.json"],
        }
        (assets / "artifact-manifest.json").write_text(json.dumps(release_manifest))
        rows = []
        for name, (asset_id, _size, _sha) in spec["assets"].items():
            payload = (assets / name).read_bytes()
            spec["assets"][name] = [asset_id, len(payload), hashlib.sha256(payload).hexdigest()]
            rows.append({"name": name, "id": asset_id, "size": len(payload), "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
                         "state": "uploaded", "browser_download_url": f"https://github.com/aiwaki/slipstream/releases/download/v{spec['version']}/{name}"})
        (folder / "release.json").write_text(json.dumps({"assets": rows, "id": spec["release_id"],
            "tag_name": "v" + spec["version"], "target_commitish": driver.PAIR[side]["source_commit"],
            "name": spec["release_name"], "draft": False, "prerelease": True,
            "published_at": "2026-10-30T10:47:09Z", "body": "Public fixture notes"}))
        (folder / "tag.json").write_text(json.dumps({"ref": "refs/tags/v" + spec["version"],
            "object": {"type": "commit", "sha": driver.PAIR[side]["source_commit"]}}))
        (folder / "tauri.conf.json").write_text(json.dumps({"version": spec["version"]}))
        spec["tauri_config_sha256"] = driver.digest(folder / "tauri.conf.json")
        for name in ["release-candidate-manifest.json", *names]:
            (candidate / name).write_bytes((assets / name).read_bytes())
    monkeypatch.setattr(driver, "PUBLIC_RELEASES", specs)
    commands = []
    def run(command, **_kwargs):
        commands.append([str(x) for x in command])
        return SimpleNamespace(returncode=0, stdout=b'{"verified":true}', stderr=b'')
    return SimpleNamespace(args=SimpleNamespace(repo=tmp_path, repository="aiwaki/slipstream",
        public_root=public_root, old_candidate_dir=candidates["old"], new_candidate_dir=candidates["new"]), run=run, env={"PATH": "/usr/bin:/bin"}), commands


def test_both_public_releases_use_frozen_inventory_and_source_specific_signature_config(tmp_path, monkeypatch):
    backend, commands = published_pair(tmp_path, monkeypatch)
    result = driver.public_binding(backend)
    assert set(result) == {"old", "new"} and all(v["origin"] == "published release" for v in result.values())
    assert len(commands) == 4
    for index, side in enumerate(("old", "new")):
        public, signature = commands[index * 2:index * 2 + 2]
        assert public[1].endswith("verify_published_release.py")
        assert public[public.index("--source-commit") + 1] == driver.PAIR[side]["source_commit"]
        assert public[public.index("--release-id") + 1] == str(driver.PUBLIC_RELEASES[side]["release_id"])
        assert signature[1].endswith("verify_updater_artifacts.py")
        assert signature[signature.index("--tauri-config") + 1] == str(backend.args.public_root / side / "tauri.conf.json")
    assert all("verify_release_artifacts.py" not in " ".join(command) for command in commands)


@pytest.mark.parametrize("side", ["old", "new"])
@pytest.mark.parametrize("mutation", ["candidate", "asset_id", "digest", "size", "url", "duplicate", "missing", "source_config", "extra_candidate"])
def test_public_binding_rejects_drift_on_either_published_side(tmp_path, monkeypatch, side, mutation):
    backend, _ = published_pair(tmp_path, monkeypatch)
    root = backend.args.public_root / side
    candidate = getattr(backend.args, side + "_candidate_dir")
    metadata = json.loads((root / "release.json").read_text())
    row = metadata["assets"][0]
    if mutation == "candidate": (candidate / "Slipstream.app.tar.gz").write_text("different")
    elif mutation == "source_config": (root / "tauri.conf.json").write_text("wrong version or key")
    elif mutation == "extra_candidate": (candidate / "latest.json").write_text("{}")
    elif mutation == "asset_id": row["id"] += 1
    elif mutation == "digest": row["digest"] = "sha256:" + "0" * 64
    elif mutation == "size": row["size"] = True
    elif mutation == "url": row["browser_download_url"] = "https://example.test/redirect"
    elif mutation == "duplicate": metadata["assets"][-1] = row
    elif mutation == "missing": metadata["assets"].pop()
    (root / "release.json").write_text(json.dumps(metadata))
    with pytest.raises(Refused): driver.public_binding(backend)


def test_authorization_observation_records_no_script_argv(journal, tmp_path):
    value = exited_fixture(journal, tmp_path)
    value.last_authorization_poll = 0
    replies = iter([SimpleNamespace(returncode=0, stdout=b"432\n"),
        SimpleNamespace(returncode=0, stdout=f"432 111 {UID} {START} /usr/bin/osascript\n".encode())])
    value.run = lambda *_a, **_k: next(replies)
    public.PublicInitiator.observe_authorization(value, clock=lambda: 2)
    record = value.events[-1]["value"]
    assert record["dialog_interaction_qualified"] is False
    assert record["processes"] == [{"pid": 432, "ppid": 111, "uid": UID, "started": START, "executable": "/usr/bin/osascript"}]


@pytest.mark.parametrize("mode", ["commit", "kill-successor-before-ack"])
def test_public_driver_order_reuses_real_menu_actual_authorization_and_transaction(monkeypatch, mode):
    from contextlib import contextmanager
    events = []
    backend = SimpleNamespace(args=SimpleNamespace(mode=mode), transaction_observed=False,
                              original_exited=True, authorization_confirmed=True)
    class FakeMenu:
        def __init__(self, owner): assert owner is backend
        def launch(self): events.append("normal_launch")
        def discover(self): events.append("public_offer")
        def press(self): events.append("real_axpress")
        def finish_click(self): events.append("axpress_completed")
    class Visibility:
        def start(self): events.append("visibility_start")
        def set_phase(self, phase): events.append(phase)
    @contextmanager
    def admin():
        assert "GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ
        events.append("admin_fixture")
        yield "fixture", "private-value"
        events.append("admin_removed")
    backend.configure_authorization = lambda username, password, mode: events.append("authorize_" + mode)
    backend.wait_cancelled = lambda: events.append("cancel_proven") or {"native_cancel_qualified": True}
    backend.reset_after_cancel = lambda: events.append("cancel_reset")
    def qualify():
        assert events[-2:] == ["authorize_confirm", "real_axpress"]
        events.append("actual_transaction")
        return {"side": "new" if mode == "commit" else "old"}
    backend.qualify_app = qualify
    monkeypatch.setattr(driver, "fixture_admin", admin)
    monkeypatch.setenv("GH_TOKEN", "fake-orchestration-token")
    monkeypatch.setattr(driver, "install_old", lambda _backend: events.append("install_old"))
    monkeypatch.setattr(driver, "PublicMenu", FakeMenu)
    import public_update_visibility
    monkeypatch.setattr(public_update_visibility, "PublicUpdateVisibility", Visibility)
    report = driver.drive(backend)
    expected = ["install_old", "visibility_start", "discovery", "normal_launch", "public_offer", "admin_fixture", "interaction"]
    if mode == "commit":
        expected += ["authorize_cancel", "real_axpress", "cancel_proven", "axpress_completed", "cancel_reset", "public_offer"]
    expected += ["authorize_confirm", "real_axpress", "actual_transaction", "axpress_completed", "admin_removed", "terminal"]
    assert events == expected
    assert os.environ["GH_TOKEN"] == "fake-orchestration-token"
    assert report["public_update_transaction_qualified"] and not report["public_pair_qualified"]
    assert report["administrator_dialog_interaction_qualified"] and not report["notification_delivery_qualified"]
    assert report["native_cancel"] == ({"native_cancel_qualified": True} if mode == "commit" else None)
    assert "private-value" not in json.dumps(report)


def test_background_discovery_is_readonly_until_interaction_before_menu_press(journal, tmp_path, monkeypatch):
    value = public_backend(journal, tmp_path)
    value.uid = os.getuid()
    value.initiator = original(value.target)
    value.original_process = SimpleNamespace(poll=lambda: None)
    value.process_snapshot = lambda _pid: value.initiator
    value.deadline = 720
    value.env = {}
    events = []
    value.visibility = SimpleNamespace(set_phase=lambda phase: events.append(phase))
    state = {"version": 1, "channel": "preview", "highest_seen_version": menu.VERSION, "last_notified_version": None}
    path = value.state / "app-update-state-v1.json"
    clock = Clock()
    def sleep(seconds):
        events.append("readonly_wait")
        private(path, state)
        clock.sleep(seconds)
    def run(command, **_kwargs):
        assert events[-1] == "interaction"
        assert "--open-menu" in command and "--press-update" not in command
        events.append("open_menu")
        output = Path(command[command.index("--output") + 1])
        report = ax_report(value.initiator, value.target / "Contents/MacOS/slipstream")
        report["identity"]["executable_sha256"] = value.expected["old"]["app_executable_sha256"]
        private(output, report)
        return SimpleNamespace(returncode=0)
    value.run = run
    ui = menu.PublicMenu(value)
    ui.discover(clock=clock, sleep=sleep)
    assert events == ["readonly_wait", "interaction", "open_menu"]
    assert value.events[-1]["kind"] == "public_discovery"


def cancel_rediscovery_fixture(journal, tmp_path, observed_state):
    value = public_backend(journal, tmp_path)
    value.uid = os.getuid()
    value.initiator = original(value.target)
    value.original_process = SimpleNamespace(poll=lambda: None)
    value.process_snapshot = lambda _pid: value.initiator
    value.deadline, value.env = 720, {}
    value.visibility = SimpleNamespace(set_phase=lambda _phase: None)
    private(value.state / "app-update-state-v1.json", {"version": 1, "channel": "preview",
        "highest_seen_version": menu.VERSION, "last_notified_version": menu.VERSION})
    clock, actions = Clock(), []
    def run(command, **_kwargs):
        kind = "check" if "--press-check" in command else "open" if "--open-menu" in command else "inspect"
        assert "--press-update" not in command, "discovery must never install"
        title, enabled = observed_state(clock, actions, kind)
        if kind == "open":
            assert enabled and title in {f"Install Slipstream {menu.VERSION}…", "Check for Updates…"}, \
                "must observe ready menu before opening after Cancel"
        actions.append(kind)
        report = ax_report(value.initiator, value.target / "Contents/MacOS/slipstream")
        report["identity"]["executable_sha256"] = value.expected["old"]["app_executable_sha256"]
        report["update_items"] = [{"title": title, "enabled": enabled}]
        if kind in {"open", "check"}:
            report["status"] = "menu_opened" if kind == "open" else "check_pressed"
            report["actions"] = [{"kind": "open_menu" if kind == "open" else "press_check",
                                  "attempted": True, "ax_error": 0, "title": "" if kind == "open" else title}]
        private(Path(command[command.index("--output") + 1]), report)
        return SimpleNamespace(returncode=0)
    value.run = run
    ui = menu.PublicMenu(value)
    ui.retry_discovery = True  # Only reset_after_cancel enables this production state.
    return value, ui, clock, actions


def test_cancel_rediscovery_accepts_automatic_offer_without_manual_check(journal, tmp_path):
    value, ui, clock, actions = cancel_rediscovery_fixture(journal, tmp_path,
        lambda *_a: (f"Install Slipstream {menu.VERSION}…", True))
    ui.discover(clock=clock, sleep=clock.sleep)
    assert actions == ["inspect", "open"]
    assert ui.retry_discovery is False
    assert value.events[-1]["value"]["method"] == "unmodified_normal_app_automatic_rediscovery_after_cancel"


def test_cancel_rediscovery_only_observes_disabled_install_and_busy_until_ready(journal, tmp_path):
    def state(clock, _actions, _kind):
        if clock.now < 3:
            return f"Install Slipstream {menu.VERSION}…", False
        if clock.now < 6:
            return "Updating…", False
        return f"Install Slipstream {menu.VERSION}…", True
    value, ui, clock, actions = cancel_rediscovery_fixture(journal, tmp_path, state)
    ui.discover(clock=clock, sleep=clock.sleep)
    assert actions == ["inspect", "inspect", "inspect", "open"]
    assert clock.now == 6 and value.events[-1]["kind"] == "public_discovery"


def test_cancel_rediscovery_manual_check_once_then_readonly_offer_wait(journal, tmp_path):
    def state(clock, actions, _kind):
        if "check" not in actions:
            return "Check for Updates…", True
        if clock.now < 6:
            return "Updating…", False
        return f"Install Slipstream {menu.VERSION}…", True
    value, ui, clock, actions = cancel_rediscovery_fixture(journal, tmp_path, state)
    ui.discover(clock=clock, sleep=clock.sleep)
    assert actions == ["inspect", "open", "check", "inspect", "inspect", "open"]
    assert actions.count("check") == 1
    assert value.events[-1]["value"]["method"] == "unmodified_normal_app_manual_rediscovery_after_cancel"


def test_cancel_rediscovery_disabled_menu_expires_without_open_or_check(journal, tmp_path):
    value, ui, clock, actions = cancel_rediscovery_fixture(journal, tmp_path,
        lambda *_a: (f"Install Slipstream {menu.VERSION}…", False))
    value.deadline = 429  # Keep the existing deadline-minus-420 reserve.
    with pytest.raises(Refused, match="discovery bound"):
        ui.discover(clock=clock, sleep=clock.sleep)
    assert actions == ["inspect"] * 3 and clock.now == 9


def test_cancel_rediscovery_refuses_late_readiness_before_any_action(journal, tmp_path):
    def late(clock, _actions, _kind):
        clock.sleep(121)
        return f"Install Slipstream {menu.VERSION}…", True
    _value, ui, clock, actions = cancel_rediscovery_fixture(journal, tmp_path, late)
    with pytest.raises(Refused, match="discovery bound"):
        ui.discover(clock=clock, sleep=clock.sleep)
    assert actions == ["inspect"]


@pytest.mark.parametrize("reused", [False, True])
def test_zombie_exit_between_poll_and_ps_reaps_then_rechecks_identity(journal, tmp_path, reused):
    value = exited_fixture(journal, tmp_path)
    codes = iter([None, 0])
    value.original_process = SimpleNamespace(poll=lambda: next(codes))
    zombie = {**value.initiator, "state": "Z", "command": "(slipstream)"}
    replacement = {**value.initiator, "started": "Mon Oct 19 12:35:00 2026"} if reused else None
    snapshots = iter([zombie, replacement])
    value.process_snapshot = lambda _pid: next(snapshots)
    if reused:
        with pytest.raises(Refused, match="PID was reused"):
            value.read_receipt()
        assert not value.original_exited
    else:
        value.read_receipt()
        assert value.original_exited


class DiscoveryResponse:
    def __init__(self, status=403, headers=None, body=b'{"message":"API rate limit exceeded"}'):
        from email.message import Message
        self.status, self.body, self.read_sizes = status, body, []
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value
    def __enter__(self): return self
    def __exit__(self, *_args): return False
    def read(self, size):
        self.read_sizes.append(size)
        return self.body[:size]


def diagnostic_opener(response):
    calls = []
    def opened(request, timeout):
        calls.append((request, timeout))
        return response
    return SimpleNamespace(open=opened), calls


def test_discovery_diagnostic_matches_public_request_without_auth_or_redirects(monkeypatch):
    response = DiscoveryResponse(headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Limit": "60",
        "X-RateLimit-Reset": "1792500000", "Retry-After": "10", "X-GitHub-Request-Id": "public-id",
        "Content-Type": "application/json", "Set-Cookie": "do-not-retain", "Authorization": "do-not-retain"})
    opener, calls = diagnostic_opener(response)
    handlers = []
    def build(*values):
        handlers.extend(values)
        return opener
    monkeypatch.setattr(menu.urllib.request, "build_opener", build)
    monkeypatch.setenv("GH_TOKEN", "not-a-real-token")
    monkeypatch.setenv("HTTPS_PROXY", "http://invalid.example")
    result = menu.discovery_http_diagnostic()
    assert len(calls) == 1
    request, timeout = calls[0]
    assert request.full_url == "https://api.github.com/repos/aiwaki/slipstream/releases?per_page=10&page=1"
    assert request.method == "GET" and timeout == 5
    assert {name.lower(): value for name, value in request.header_items()} == {
        "user-agent": "Slipstream-Updater/1", "accept": "application/vnd.github+json", "x-github-api-version": "2022-11-28"}
    assert handlers[0].proxies == {}
    assert isinstance(handlers[1], menu.NoRedirect)
    assert handlers[1].redirect_request(None, None, 302, None, {}, "https://invalid.example") is None
    assert set(result["headers"]) == set(menu.DIAGNOSTIC_HEADERS)
    assert result["rate_limit_indicated_by_probe"] is True
    assert result["original_page_unknown"] is True and result["authenticated"] is False
    assert result["attempts"] == 1 and response.read_sizes == [16385]


@pytest.mark.parametrize("status,headers,message,indicated", [
    (403, {}, "Forbidden", False), (403, {"X-RateLimit-Remaining": "59"}, "Forbidden", False),
    (429, {}, "secondary rate limit", True), (403, {"X-RateLimit-Remaining": "0"}, "Forbidden", True),
    (200, {"X-RateLimit-Remaining": "0"}, "API rate limit exceeded", False),
    (302, {"Location": "https://invalid.example"}, "Found", False)])
def test_discovery_diagnostic_does_not_call_every_403_rate_limit(status, headers, message, indicated):
    response = DiscoveryResponse(status, headers, json.dumps({"message": message}).encode())
    opener, calls = diagnostic_opener(response)
    result = menu.discovery_http_diagnostic(opener=opener)
    assert len(calls) == 1 and result["status"] == status
    assert result["rate_limit_indicated_by_probe"] is indicated
    assert "location" not in result["headers"]


def test_discovery_diagnostic_bounds_message_headers_and_body():
    response = DiscoveryResponse(headers={"X-GitHub-Request-Id": "x" * 400},
                                 body=json.dumps({"message": "m" * 900, "other": "omit"}).encode())
    opener, _ = diagnostic_opener(response)
    result = menu.discovery_http_diagnostic(opener=opener)
    assert len(result["message"]) == 512 and len(result["headers"]["x-github-request-id"]) == 256
    response = DiscoveryResponse(body=b"x" * 20000)
    opener, _ = diagnostic_opener(response)
    result = menu.discovery_http_diagnostic(opener=opener)
    assert result["body_truncated"] and result["message"] is None and response.read_sizes == [16385]


def test_discovery_diagnostic_transport_failure_is_fixed_and_not_retried():
    calls = []
    def opened(*_args, **_kwargs):
        calls.append(True)
        raise TimeoutError("freeform diagnostic must not be retained")
    result = menu.discovery_http_diagnostic(opener=SimpleNamespace(open=opened))
    assert calls == [True] and result["error_type"] == "TimeoutError" and result["status"] is None
    assert "freeform" not in json.dumps(result)


def test_logged_discovery_failure_probes_once_without_waiting_or_clicking(journal, tmp_path, monkeypatch):
    value = public_backend(journal, tmp_path)
    value.uid = os.getuid()
    value.initiator = original(value.target)
    value.original_process = SimpleNamespace(poll=lambda: None)
    value.process_snapshot = lambda _pid: value.initiator
    value.env = {"HOME": "/fixture", "PATH": "/usr/bin"}
    value.deadline = 720
    monkeypatch.setenv("GH_TOKEN", "not-a-real-token")
    (tmp_path / "normal-old-tray.log").write_text(
        "update discovery unavailable: preview discovery returned HTTP 403 Forbidden\n")
    calls = []
    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(stdout=b'{"kind":"after_failure_probe","status":200}')
    value.run = run
    ui = menu.PublicMenu(value)
    def no_sleep(_seconds): pytest.fail("known discovery failure must not wait")
    with pytest.raises(Refused, match="public discovery failed"):
        ui.discover(clock=lambda: 0, sleep=no_sleep)
    with pytest.raises(Refused, match="public discovery failed"):
        ui.refuse_logged_discovery_failure()
    assert len(calls) == 1
    assert calls[0][0][-1] == "--diagnose-discovery" and "--press-update" not in calls[0][0]
    assert calls[0][1] == {"timeout": 10, "env": value.env}
    assert "GH_TOKEN" not in calls[0][1]["env"]
    assert value.events[0]["value"]["http_status"] == 403
    assert value.events[-1]["value"]["status"] == 200  # Later success cannot turn original failure into pass.


@pytest.mark.parametrize("text", ["", "ordinary background startup\n",
    "other update discovery unavailable: injected text\n", "update discovery unavailable: partial line"])
def test_logged_discovery_diagnostic_requires_complete_owned_failure_line(journal, tmp_path, text):
    value = public_backend(journal, tmp_path)
    value.uid = os.getuid()
    (tmp_path / "normal-old-tray.log").write_text(text)
    value.run = lambda *_a, **_k: pytest.fail("no actual failure: no probe allowed")
    ui = menu.PublicMenu(value)
    ui.refuse_logged_discovery_failure()
    assert not ui.discovery_diagnosed


def test_logged_discovery_diagnostic_refuses_symlink_log_before_any_probe(journal, tmp_path):
    value = public_backend(journal, tmp_path)
    value.uid = os.getuid()
    log = tmp_path / "normal-old-tray.log"
    log.unlink()
    other = private(tmp_path / "other.log", b"update discovery unavailable: failure\n")
    log.symlink_to(other)
    value.run = lambda *_a, **_k: pytest.fail("unsafe log must not trigger probe")
    with pytest.raises(Refused):
        menu.PublicMenu(value).refuse_logged_discovery_failure()


def test_public_preparation_downloads_both_tags_and_keeps_candidate_subsets_only(tmp_path, monkeypatch):
    import shutil
    original, _ = published_pair(tmp_path, monkeypatch)
    destination = tmp_path / "downloaded"
    destination.mkdir()
    pair = tmp_path / "pair"
    pair.mkdir()
    commands = []
    args = SimpleNamespace(repo=tmp_path, repository="aiwaki/slipstream", public_root=destination,
                           gh="/opt/runner-tools/gh")
    def run(command, **kwargs):
        command = [str(x) for x in command]
        commands.append(command)
        if command[0] == args.gh:
            endpoint = command[-1]
            side = next(side for side in ("old", "new") if driver.PUBLIC_RELEASES[side]["version"] in endpoint
                        or driver.PAIR[side]["source_commit"] in endpoint)
            filename = "tauri.conf.json" if "/contents/" in endpoint else "tag.json" if "/git/ref/" in endpoint else "release.json"
            return SimpleNamespace(stdout=(original.args.public_root / side / filename).read_bytes())
        if command[1].endswith("download_github_release_assets.py"):
            version = command[command.index("--tag") + 1][1:]
            side = next(s for s in ("old", "new") if driver.PUBLIC_RELEASES[s]["version"] == version)
            assert kwargs["github"] is True
            assert kwargs["env"]["PATH"].startswith("/opt/runner-tools:")
            shutil.copytree(original.args.public_root / side / "assets", Path(command[command.index("--output") + 1]))
        if command[1].endswith("verify_published_release.py"):
            import verify_published_release
            def value(flag): return command[command.index(flag) + 1]
            try:
                proof = verify_published_release.verify_published_release(
                    release_metadata_path=Path(value("--release-metadata")), tag_ref_path=Path(value("--tag-ref")),
                    release_dir=Path(value("--release-dir")), repository=value("--repository"),
                    version=value("--version"), tag=value("--tag"), channel=value("--channel"),
                    release_name=value("--release-name"), source_commit=value("--source-commit"),
                    target=value("--target"), release_id=int(value("--release-id")), state=value("--state"))
            except ValueError as error:
                if kwargs.get("check", True):
                    raise Refused("real canonical verifier refused: " + str(error)) from error
                return SimpleNamespace(returncode=1, stdout=b"", stderr=("ValueError: " + str(error)).encode())
            return SimpleNamespace(returncode=0, stdout=json.dumps(proof).encode(), stderr=b"")
        return SimpleNamespace(returncode=0, stdout=b'{"verified":true}', stderr=b"")
    backend = SimpleNamespace(args=args, run=run, env={"PATH": "/usr/bin:/bin"})
    driver.prepare_public(backend, pair)
    for side in ("old", "new"):
        candidate = pair / (side + "-candidate")
        assert {p.name for p in candidate.iterdir()} == set(driver.candidate_names(candidate))
        assert len(list(candidate.iterdir())) == 7
        notes = destination / side / "assets" / "release-notes.md"
        assert notes.read_text() == "Public fixture notes\n"
        assert len(list(notes.parent.iterdir())) == 13
        assert len(json.loads((destination / side / "release.json").read_text())["assets"]) == 12
        assert all(driver.digest(p) == driver.digest(destination / side / "assets" / p.name) for p in candidate.iterdir())
    assert len([c for c in commands if c[1].endswith("download_github_release_assets.py")]) == 2
    assert all("actions/artifacts" not in " ".join(c) and "verify_release_artifacts.py" not in " ".join(c) for c in commands)


@pytest.mark.parametrize("sequence", ("32", "33", "34", "35", "36"))
@pytest.mark.parametrize("mode", ("commit", "kill-successor-before-ack"))
def test_public_workflow_pins_are_current_dispatch_only_public_assets_and_no_account_gate(sequence, mode):
    import importlib
    import re
    import shlex
    module = "public_update_pair_smoke" if sequence == "32" else f"public_update_preview{sequence}_pair_smoke"
    workflow_driver = importlib.import_module(module)
    workflow = "public-update-qualification.yml" if sequence == "32" else f"public-update-preview{sequence}-qualification.yml"
    source = (REPO / ".github/workflows" / workflow).read_text()
    script = Path(workflow_driver.__file__).name
    assert "  push:" not in source and "  pull_request:" not in source and "  workflow_dispatch:" in source
    assert "github.event_name == 'workflow_dispatch'" in source and "github.ref == 'refs/heads/main'" in source
    assert "runs-on: macos-15" in source and 'python-version: "3.13.14"' in source
    assert "environment:" not in source and "secrets." not in source
    assert 'SLIPSTREAM_DISPOSABLE_CI: "1"' in source
    assert f'ref: "{workflow_driver.NEW_SOURCE}"' in source
    assert "old_download" not in source and "name: release-candidate-" not in source
    for side, pin in workflow_driver.PAIR.items():
        if side == "schema_version": continue
        for name, key in (("RUN_ID", "run_id"), ("RUN_ATTEMPT", "run_attempt"), ("SOURCE_SHA", "source_commit"), ("MANIFEST_SHA", "candidate_manifest_sha256")):
            assert f'{side.upper()}_{name}: "{pin[key]}"' in source
    assert f'ROOT_GATE_RUN_ID: "{workflow_driver.ROOT_GATE[0]}"' in source
    assert f'ROOT_GATE_ATTEMPT: "{workflow_driver.ROOT_GATE[1]}"' in source
    assert "qualified-source/scripts/materialize_pair.py" in source
    # Parse the actual executable invocation with the real driver parser. Shell
    # substitutions remain inert strings in this hermetic contract test.
    command = re.search(r'bin/python" scripts/' + re.escape(script) + r' \\\n(.*?)\n          # The driver', source, re.S).group(1)
    command = command.replace("$ROOT_GATE_RUN_ID", str(workflow_driver.ROOT_GATE[0])).replace("$ROOT_GATE_ATTEMPT", str(workflow_driver.ROOT_GATE[1])).replace("$CASE_MODE", mode)
    parsed = workflow_driver.parse_args(shlex.split(command.replace("\\\n", " ")))
    assert parsed.repo == Path("$GITHUB_WORKSPACE/qualified-source")
    assert parsed.mode == mode
    assert parsed.root_gate_run_id == workflow_driver.ROOT_GATE[0]
    assert parsed.root_gate_attempt == workflow_driver.ROOT_GATE[1]
    assert parsed.root_gate_dir == Path("$RUNNER_TEMP/root-gate-prerequisite")
    assert parsed.public_root == Path("$RUNNER_TEMP/public-releases")
    assert parsed.old_candidate_dir == Path("$RUNNER_TEMP/public-update-pair/old-candidate")
    assert parsed.new_candidate_dir == Path("$RUNNER_TEMP/public-update-pair/new-candidate")
    assert parsed.pair_manifest == Path("$RUNNER_TEMP/public-update-pair/pair.json")
    assert parsed.old_app == Path("$RUNNER_TEMP/public-update-pair/old-app/Slipstream.app")
    assert parsed.new_app == Path("$RUNNER_TEMP/public-update-pair/new-app/Slipstream.app")
    assert parsed.output_dir == Path("$RUNNER_TEMP/public-update")
    assert parsed.repository == "aiwaki/slipstream"
    assert source.index("id: public_download") < source.index("id: materialize") < source.index("id: qualify")
    assert "commit (Cancel then confirm) first" in source


@pytest.mark.parametrize("failure", ["cancel_raises", "cancel_unproven", "reset_refuses"])
def test_public_driver_never_retries_an_unproven_native_cancel(monkeypatch, failure):
    from contextlib import nullcontext
    events = []
    backend = SimpleNamespace(args=SimpleNamespace(mode="commit"), transaction_observed=False,
                              original_exited=False, authorization_confirmed=False)
    backend.configure_authorization = lambda _u, _p, mode: events.append(mode)
    def cancelled():
        if failure == "cancel_raises": raise Refused("cancel outcome unknown")
        return {"native_cancel_qualified": failure != "cancel_unproven"}
    backend.wait_cancelled = cancelled
    backend.reset_after_cancel = lambda: (_ for _ in ()).throw(Refused("cancel ownership changed"))
    backend.qualify_app = lambda: pytest.fail("an uncertain cancellation cannot authorize another update")
    class FakeMenu:
        def __init__(self, _owner): pass
        def launch(self): pass
        def discover(self): events.append("discover")
        def press(self): events.append("press")
        def finish_click(self): pass
    import public_update_visibility
    monkeypatch.setattr(public_update_visibility, "PublicUpdateVisibility", lambda: SimpleNamespace(start=lambda: None, set_phase=lambda _p: None))
    monkeypatch.setattr(driver, "PublicMenu", FakeMenu)
    monkeypatch.setattr(driver, "install_old", lambda _b: None)
    monkeypatch.setattr(driver, "fixture_admin", lambda: nullcontext(("fixture", "private-value")))
    monkeypatch.setenv("GH_TOKEN", "fake-token")
    with pytest.raises(Refused): driver.drive(backend)
    assert events == ["discover", "cancel", "press"]
    assert not backend.transaction_observed
    assert os.environ["GH_TOKEN"] == "fake-token"


def test_public_metadata_is_refetched_after_transaction_and_final_drift_is_refused(tmp_path, monkeypatch):
    backend, commands = published_pair(tmp_path, monkeypatch)
    backend.args.gh = "/usr/bin/gh"
    ordinary = backend.run
    def run(command, **kwargs):
        if command[0] == backend.args.gh:
            side = next(side for side, spec in driver.PUBLIC_RELEASES.items() if spec["version"] in command[-1])
            name = "tag.json" if "/git/ref/" in command[-1] else "release.json"
            return SimpleNamespace(stdout=(backend.args.public_root / side / name).read_bytes())
        return ordinary(command, **kwargs)
    backend.run = run
    result = driver.refresh_public_metadata(backend)
    assert set(result) == {"old", "new"}
    assert all(any(str(backend.args.public_root / side / "release.final.json") in command for command in commands) for side in result)
    for side in result:
        assert (backend.args.public_root / side / "release.json").exists()
        (backend.args.public_root / side / "release.final.json").unlink()
        (backend.args.public_root / side / "tag.final.json").unlink()
    metadata = json.loads((backend.args.public_root / "new" / "release.json").read_text())
    metadata["assets"][0]["id"] += 1
    (backend.args.public_root / "new" / "release.json").write_text(json.dumps(metadata))
    with pytest.raises(Refused, match="identity changed"):
        driver.refresh_public_metadata(backend)


def test_auth_helper_dependencies_are_bound_to_the_qualified_product_source():
    assert {"stop_quit_ui_smoke.py", "geph_owned_lifecycle_smoke.py"} <= set(driver.REUSED)
    source = Path(driver.__file__).read_text()
    assert source.index('result.update(drive(backend), status="passed")') < source.index('result["public_release_final"] = refresh_public_metadata(backend)')


@pytest.mark.parametrize("kind", ["publication", "updater-signature"])
def test_fixed_public_validator_failure_retains_bounded_stderr_without_tokens_or_argv(tmp_path, monkeypatch, kind):
    backend, _ = published_pair(tmp_path, monkeypatch)
    backend.env["GH_TOKEN"] = "private-env-token"
    backend.env["GITHUB_TOKEN"] = "another-private-token"
    calls = []
    def run(command, **kwargs):
        calls.append((command, kwargs))
        failed = str(command[1]).endswith("verify_published_release.py") if kind == "publication" else str(command[1]).endswith("verify_updater_artifacts.py")
        return SimpleNamespace(returncode=1 if failed else 0, stdout=b"private-stdout" if failed else b"{}",
                               stderr=b"Traceback:\n" + b"x" * 10000 + b"\nValueError: fixed public validation failed\n")
    backend.run = run
    with pytest.raises(Refused, match="bounded diagnostic retained"):
        driver.verify_public_side(backend, "old")
    record = json.loads((backend.args.public_root / "old" / (kind + "-failure.json")).read_text())
    assert record["returncode"] == 1 and record["validator"] == kind
    assert record["stderr"]["truncated"] is True
    assert record["stderr"]["text"].startswith("Traceback:")
    assert "ValueError: fixed public validation failed" in record["stderr"]["text"]
    assert len(record["stderr"]["text"]) < 4200 and record["stdout_omitted"] is True
    assert all(call[1]["check"] is False and "GH_TOKEN" not in call[1]["env"] and "GITHUB_TOKEN" not in call[1]["env"] for call in calls)
    assert all(secret not in json.dumps(record) for secret in ("private-env-token", "another-private-token", "private-stdout"))
    assert "argv" not in record and "env" not in record


def test_validator_diagnostics_cannot_be_enabled_for_an_unrelated_command(tmp_path, monkeypatch):
    backend, _ = published_pair(tmp_path, monkeypatch)
    backend.run = lambda *_a, **_k: pytest.fail("an unrelated command must never execute")
    with pytest.raises(Refused, match="fixed public validator"):
        driver.run_public_validator(backend, [sys.executable, tmp_path / "private.py"],
                                    public=tmp_path, kind="publication")


@pytest.fixture(params=("33", "34", "35", "36"))
def preview33_modules(monkeypatch, request):
    import importlib
    next_driver = importlib.import_module(f"public_update_preview{request.param}_pair_smoke")
    next_menu = importlib.import_module(f"public_update_preview{request.param}_menu_smoke")
    assert next_driver.VERSION == next_menu.VERSION == f"0.1.9-preview.{request.param}"
    # Reuse the existing inert public-file fixtures without altering historical
    # .31 -> .32 tests or the shared observer/AX implementations.
    monkeypatch.setattr(sys.modules[__name__], "driver", next_driver)
    monkeypatch.setattr(sys.modules[__name__], "menu", next_menu)
    return next_driver, next_menu


@pytest.mark.parametrize("classification", ["external_rate_limited", "external_unknown"])
def test_preview33_prelaunch_refusal_prevents_install_and_retains_receipt(preview33_modules, monkeypatch, classification):
    receipt = {"kind": "prelaunch_public_feed_admission", "admitted": False,
               "classification": classification, "status": 403 if classification == "external_rate_limited" else None}
    events, commands = [], []
    backend = SimpleNamespace(deadline=time.monotonic() + 720, env={"HOME": "/fixture", "PATH": "/usr/bin"},
                              record=lambda kind, value: events.append((kind, value)))
    def run(command, **kwargs):
        commands.append((command, kwargs))
        return SimpleNamespace(stdout=json.dumps(receipt).encode())
    backend.run = run
    def forbidden_install(_backend):
        pytest.fail("OLD installation reached before external admission")
    monkeypatch.setattr(driver, "install_old", forbidden_install)
    monkeypatch.setenv("GH_TOKEN", "must-not-inherit")
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-inherit")
    monkeypatch.setenv("HTTPS_PROXY", "http://invalid.example")
    with pytest.raises(Refused, match="public feed admission"):
        driver.drive(backend)
    assert events == [("public_feed_admission", receipt)]
    assert len(commands) == 1
    command, options = commands[0]
    assert Path(command[1]).name == Path(menu.__file__).name
    assert command[2:] == ["--prelaunch-public-feed"]
    expected_timeout = 3655 if menu.VERSION == "0.1.9-preview.36" else 10
    assert options == {"timeout": expected_timeout, "env": backend.env}
    assert not any(key in options["env"] for key in ("GH_TOKEN", "GITHUB_TOKEN", "HTTPS_PROXY"))


def test_preview33_prelaunch_ready_is_recorded_before_install(preview33_modules, monkeypatch):
    receipt = {"kind": "prelaunch_public_feed_admission", "admitted": True, "classification": "ready"}
    events = []
    backend = SimpleNamespace(deadline=time.monotonic() + 720, env={}, record=lambda kind, value: events.append((kind, value)),
        run=lambda *_a, **_k: SimpleNamespace(stdout=json.dumps(receipt).encode()))
    class AtInstall(Exception): pass
    def install(value):
        assert value is backend
        assert events == [("public_feed_admission", receipt)]
        raise AtInstall
    monkeypatch.setattr(driver, "install_old", install)
    with pytest.raises(AtInstall):
        driver.drive(backend)


@pytest.fixture
def preview33_feed_guard(preview33_modules, monkeypatch):
    import socket
    import threading
    def forbidden(*_a, **_k):
        pytest.fail("network/thread forbidden in public feed fixture")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(threading.Thread, "start", forbidden)
    monkeypatch.setattr(menu.urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(menu.urllib.request, "build_opener", forbidden)


def feed_headers(**changes):
    return {"X-RateLimit-Limit": "60", "X-RateLimit-Remaining": "20", "X-RateLimit-Reset": "1793548800",
            "Date": "Sun, 01 Nov 2026 15:30:00 GMT", "Age": "0", "Cache-Control": "private",
            "ETag": '"public"', "X-Cache": "MISS", "X-GitHub-Request-Id": "public-request",
            "Content-Type": "application/json", **changes}


def test_preview33_feed_ready_exact_anonymous_single_request_and_bounds(preview33_feed_guard, monkeypatch):
    response = DiscoveryResponse(200, feed_headers(**{"Set-Cookie": "omit", "Authorization": "omit"}),
                                 json.dumps([{"id": 1}] * 10).encode())
    opener, calls = diagnostic_opener(response)
    handlers = []
    def build(*values):
        handlers.extend(values)
        return opener
    monkeypatch.setattr(menu.urllib.request, "build_opener", build)
    monkeypatch.setenv("GH_TOKEN", "must-not-inherit")
    monkeypatch.setenv("HTTPS_PROXY", "http://invalid.example")
    result = menu.public_feed_admission()
    assert result["admitted"] is True and result["classification"] == "ready"
    assert result["kind"] == "prelaunch_public_feed_admission" and result["list_count"] == 10
    assert result["authenticated"] is False and result["future_request_availability_guaranteed"] is False
    assert result["requests_attempted"] == len(calls) == 1
    request, timeout = calls[0]
    assert request.full_url == menu.DISCOVERY_URL and request.get_method() == "GET" and timeout == 5
    assert {k.lower(): v for k, v in request.header_items()} == {k.lower(): v for k, v in menu.DISCOVERY_HEADERS.items()}
    assert handlers[0].proxies == {} and isinstance(handlers[1], menu.NoRedirect)
    assert handlers[1].redirect_request(None, None, 302, None, {}, "https://invalid.example") is None
    assert response.read_sizes == [256 * 1024 + 1]
    assert result["quota"] == {"limit": 60, "remaining": 20, "reset": 1793548800}
    assert {k: result["headers"][k] for k in ("date", "age", "cache-control", "etag", "x-cache")}
    assert "set-cookie" not in result["headers"] and "authorization" not in result["headers"]
    assert result["finished_at_unix"] >= result["started_at_unix"] > 0 and result["elapsed_seconds"] >= 0


@pytest.mark.parametrize("status,remaining,body,classification", [
    (403, "0", b'{"message":"API rate limit exceeded"}', "external_rate_limited"),
    (429, "0", b'{"message":"Too Many Requests"}', "external_rate_limited"),
    (403, "20", b'{"message":"Forbidden"}', "external_unavailable"),
    (302, "20", b'[]', "external_unavailable"),
    (200, "0", b'[]', "external_unavailable"),
    (200, "20", b'not json', "external_unavailable"),
    (200, "20", b'{}', "external_unavailable"),
    (200, "20", b'[null]', "external_unavailable"),
    (200, "20", json.dumps([{}] * 11).encode(), "external_unavailable"),
    (200, "20", b' ' * (256 * 1024 + 1), "external_unavailable"),
])
def test_preview33_feed_refuses_bad_environment_without_retry(preview33_feed_guard, status, remaining, body, classification):
    response = DiscoveryResponse(status, feed_headers(**{"X-RateLimit-Remaining": remaining, "Retry-After": "30"}), body)
    opener, calls = diagnostic_opener(response)
    result = menu.public_feed_admission(opener=opener)
    assert result["admitted"] is False and result["classification"] == classification
    assert result["status"] == status and result["headers"]["retry-after"] == "30"
    assert result["requests_attempted"] == len(calls) == 1
    assert result["body_truncated"] is (len(body) > 256 * 1024)


@pytest.mark.parametrize("header,value", [
    ("X-RateLimit-Remaining", None), ("X-RateLimit-Remaining", "-1"),
    ("X-RateLimit-Remaining", "true"), ("X-RateLimit-Remaining", "1.0"),
    ("X-RateLimit-Remaining", True), ("X-RateLimit-Remaining", 20),
    ("X-RateLimit-Remaining", "nan"), ("X-RateLimit-Remaining", "61"),
    ("X-RateLimit-Remaining", " 20"), ("X-RateLimit-Remaining", "01"),
    ("X-RateLimit-Limit", "0"), ("X-RateLimit-Reset", "0"),
    ("X-RateLimit-Reset", str(2**53)), ("X-RateLimit-Reset", "9" * 400),
])
def test_preview33_feed_requires_valid_quota_metadata(preview33_feed_guard, header, value):
    headers = feed_headers()
    if value is None:
        headers.pop(header)
    else:
        headers[header] = value
    response = DiscoveryResponse(200, headers, b'[]')
    opener, calls = diagnostic_opener(response)
    result = menu.public_feed_admission(opener=opener)
    assert not result["admitted"] and result["quota"] is None and len(calls) == 1
    assert all(len(value) <= 256 for value in result["headers"].values())


def test_preview33_feed_duplicate_quota_and_transport_failure_are_not_admitted(preview33_feed_guard):
    response = DiscoveryResponse(200, feed_headers(), b'[]')
    response.headers["X-RateLimit-Remaining"] = "20"
    opener, calls = diagnostic_opener(response)
    assert menu.public_feed_admission(opener=opener)["admitted"] is False
    assert len(calls) == 1
    errors = []
    def opened(*_a, **_k):
        errors.append(True)
        raise TimeoutError("private transport detail")
    result = menu.public_feed_admission(opener=SimpleNamespace(open=opened))
    assert errors == [True] and result["classification"] == "external_unknown"
    assert result["error_type"] == "TimeoutError" and result["admitted"] is False
    assert "private transport detail" not in json.dumps(result)


@pytest.mark.parametrize("response", [None, b'not json', b'{}', b'x' * 8193])
def test_preview33_feed_command_failure_retains_unknown_and_never_installs(preview33_feed_guard, monkeypatch, response):
    events, calls = [], []
    def run(command, **kwargs):
        calls.append((command, kwargs))
        if response is None:
            raise subprocess.TimeoutExpired(command, 10, output=b'private detail')
        return SimpleNamespace(stdout=response)
    backend = SimpleNamespace(env={}, deadline=time.monotonic() + 720, run=run,
                              record=lambda kind, value: events.append((kind, value)))
    monkeypatch.setattr(driver, "install_old", lambda _b: pytest.fail("install after failed admission"))
    with pytest.raises(Refused, match="public feed admission"):
        driver.drive(backend)
    assert len(calls) == len(events) == 1
    assert events[0][1]["classification"] == "external_unknown" and events[0][1]["admitted"] is False
    assert "private detail" not in json.dumps(events)


def test_preview33_feed_refusal_is_saved_by_actual_driver_finally(preview33_feed_guard, tmp_path, monkeypatch):
    args = SimpleNamespace(repository="aiwaki/slipstream", gh="gh", mode="kill-successor-before-ack",
                           root_gate_run_id=driver.ROOT_GATE[0], root_gate_attempt=driver.ROOT_GATE[1],
                           output_dir=tmp_path / "public-update")
    for name in ("repo", "old_candidate_dir", "new_candidate_dir", "old_app", "new_app", "root_gate_dir", "public_root"):
        path = tmp_path / name
        path.mkdir()
        setattr(args, name, path)
    args.pair_manifest = tmp_path / "pair.json"
    args.pair_manifest.write_text(json.dumps({"schema_version": 1, **driver.PAIR}))
    denied = {"kind": "prelaunch_public_feed_admission", "classification": "external_rate_limited",
              "admitted": False, "status": 403}
    backend = SimpleNamespace(env={}, deadline=time.monotonic() + 720, expected={}, events=[], identity=None, install_attempted=False)
    backend.record = lambda kind, value: backend.events.append({"kind": kind, "value": value})
    backend.artifact = lambda *_a: {}
    backend.run = lambda command, **_k: SimpleNamespace(stdout=json.dumps({} if command[0] == "gh" else denied).encode())
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setattr(driver, "parse_args", lambda _a: args)
    monkeypatch.setattr(driver, "guard", lambda: UID)
    monkeypatch.setattr(driver.os, "umask", lambda _value: 0o077)
    monkeypatch.setattr(driver, "modules", lambda _repo: (None, None))
    monkeypatch.setattr(driver, "PublicPreAckObserver", lambda *_a: backend)
    monkeypatch.setattr(driver, "source_binding", lambda _b: {"fixture": "unchanged source"})
    monkeypatch.setattr(driver, "public_binding", lambda _b: {"fixture": "authenticated"})
    monkeypatch.setattr(driver, "prerequisite", lambda *_a: {"fixture": "accepted G"})
    monkeypatch.setattr(driver.Native, "teardown", lambda b: None if not b.install_attempted else pytest.fail("native teardown"))
    monkeypatch.setattr(driver, "install_old", lambda _b: pytest.fail("OLD must not be installed"))
    assert driver.main([]) == 2
    saved = json.loads((args.output_dir / "public-update-result.json").read_bytes())
    assert saved["status"] == "failed" and saved["cleanup_errors"] == []
    assert saved["public_pair_qualified"] is saved["public_update_transaction_qualified"] is saved["transaction_observed"] is False
    assert saved["events"] == [{"kind": "public_feed_admission", "value": denied}]
    assert backend.old_launch_attempted is backend.click_attempted is backend.install_attempted is False


def test_preview33_pins_match_the_published_pair(preview33_modules):
    candidates = {
        "32": {"source_commit": "fd7d43c271e4a46ac2d10fc5ca4a032b92adae73", "run_id": 41164190639, "run_attempt": 1,
               "candidate_manifest_sha256": "3ddfb32e6b7ab1d2101ca96feba173bd30d3883eb5bc5a1204896d93f518e823"},
        "33": {"source_commit": "9eccd1ddf691aef5f76d493103513f2fada2fd5c", "run_id": 41302269258, "run_attempt": 1,
               "candidate_manifest_sha256": "e2e0e5432ea12208922c775c7a6d7ea5ab87f44491d45de94524df8c41193ba0"},
        "34": {"source_commit": "a0a60e080cc97214cebd7491f4ea5d56dff66e0e", "run_id": 41634434348, "run_attempt": 1,
               "candidate_manifest_sha256": "e71e6ea85e821c836fdd363af1989d4cac237a47586dd45c1f7a78dcc09f9deb"},
        "35": {"source_commit": "5a3e64b534affc865826fbd20ac67f1af328629e", "run_id": 42874103966, "run_attempt": 2,
               "candidate_manifest_sha256": "65748e547a3f36abaf728fa310a41e83e53a743daf708755028d39f8fb18014d"},
        "36": {"source_commit": "a598fe8e7d4954f0b0892e9af2d3960c00b018a4", "run_id": 44633339140, "run_attempt": 1,
               "candidate_manifest_sha256": "e4d4ed65c7c4bf78036ff53afc507d2e414f52cf4a29a596273f241e2361a568"}}
    sequence = menu.VERSION.rsplit(".", 1)[1]
    assert driver.PAIR == {"schema_version": 1, "old": candidates[str(int(sequence)-1)], "new": candidates[sequence]}
    assert driver.NEW_SOURCE == driver.PAIR["new"]["source_commit"]
    assert driver.ROOT_GATE == {"33": (41303686569, 1), "34": (41808901780, 1),
                               "35": (42887546582, 1), "36": (44635969609, 1)}[sequence]
    assert driver.PublicMenu is menu.PublicMenu and driver.VERSION == menu.VERSION
    expected = {
        "old": (429722639, "Slipstream 0.1.9-preview.32 (архивная)",
                "1f1fec117833b18bb163648b7b48c7459c67178797be95fc167d55da4d665bd0",
                "db7c9e7e1ed3b4ac06b1b6bf9bb0b81fc25e77b736476fcb2c0cb5c76b48cac2"),
        "new": (430591253, "Slipstream 0.1.9-preview.33",
                "f41a5a64023e21d53fab1783179403d435c0bcd949a1904c92d994a8d62c8eb5",
                "aee5994fbfbdfb5c57b62e837abc8c8d36090c0404c4b307b6a011ff20845591")}
    if sequence == "34":
        expected = {
            "old": (430591253, "Slipstream 0.1.9-preview.33 (архивная)",
                    "f41a5a64023e21d53fab1783179403d435c0bcd949a1904c92d994a8d62c8eb5",
                    "aee5994fbfbdfb5c57b62e837abc8c8d36090c0404c4b307b6a011ff20845591"),
            "new": (433775703, "Slipstream 0.1.9-preview.34",
                    "6cfee75f192ca05507d3c29b3e548874929ddfe18bfa6691e98dc6bcce66d220",
                    "e550933fd4bad5834f6b2b55d2541c7516b4f7539205d1f7db02f8c4f1c28d6b")}
    if sequence == "35":
        expected = {
            "old": (433775703, "Slipstream 0.1.9-preview.34 (архивная)",
                    "6cfee75f192ca05507d3c29b3e548874929ddfe18bfa6691e98dc6bcce66d220",
                    "e550933fd4bad5834f6b2b55d2541c7516b4f7539205d1f7db02f8c4f1c28d6b"),
            "new": (440846924, "Slipstream 0.1.9-preview.35",
                    "de676b3cdc73a466d1564373d5d41469af37d6dbe206fd7597d06ea026f6be2a",
                    "3ea2a8783bad0c2bf23ad78a8cf448a4ae6b94c6f9f0bc9b3bdd875df51ba47b")}
    if sequence == "36":
        expected = {
            "old": (440846924, "Slipstream 0.1.9-preview.35 (архивная)",
                    "de676b3cdc73a466d1564373d5d41469af37d6dbe206fd7597d06ea026f6be2a",
                    "3ea2a8783bad0c2bf23ad78a8cf448a4ae6b94c6f9f0bc9b3bdd875df51ba47b"),
            "new": (452085648, "Slipstream 0.1.9-preview.36",
                    "3d60591823c4bc01aad1b5e53471c31fbf59ef67fb03d69c7287f6935f53d58e",
                    "fc416ef8da5f1f496d8aaf54bd09f67397e123026c52c298ee422650194f3d0c")}
    for side, (release_id, title, config_sha, inventory_sha) in expected.items():
        spec = driver.PUBLIC_RELEASES[side]
        assert (spec["release_id"], spec["release_name"], spec["tauri_config_sha256"]) == (release_id, title, config_sha)
        assert len(spec["assets"]) == 12
        inventory = json.dumps(spec["assets"], sort_keys=True, separators=(",", ":")).encode()
        assert hashlib.sha256(inventory).hexdigest() == inventory_sha


@pytest.mark.parametrize("target", ["0.1.9-preview.36", "0.1.9-preview.35", "0.1.9-preview.34", "0.1.9-preview.33", "0.1.9-preview.32"])
def test_preview33_menu_accepts_only_its_actual_successor(preview33_modules, tmp_path, target):
    process = original(tmp_path)
    executable = tmp_path / "Contents/MacOS/slipstream"
    report = ax_report(process, executable, pressed=True)
    report["actions"][0]["title"] = report["update_items"][0]["title"] = f"Install Slipstream {target}…"
    if target == menu.VERSION:
        menu.validate_ax(report, process, executable, "a" * 64, pressed=True)
    else:
        with pytest.raises(Refused):
            menu.validate_ax(report, process, executable, "a" * 64, pressed=True)


def test_preview33_public_binding_keeps_source_specific_validation(preview33_modules, tmp_path, monkeypatch):
    test_both_public_releases_use_frozen_inventory_and_source_specific_signature_config(tmp_path, monkeypatch)


@pytest.mark.parametrize("side", ["old", "new"])
@pytest.mark.parametrize("mutation", ["candidate", "asset_id", "source_config"])
def test_preview33_public_binding_rejects_pair_drift(preview33_modules, tmp_path, monkeypatch, side, mutation):
    test_public_binding_rejects_drift_on_either_published_side(tmp_path, monkeypatch, side, mutation)


@pytest.mark.parametrize("mode", ["commit", "kill-successor-before-ack"])
def test_preview33_workflow_invokes_the_real_clone_parser(preview33_modules, mode):
    import re
    import shlex
    sequence = menu.VERSION.rsplit(".", 1)[1]
    source = (REPO / f".github/workflows/public-update-preview{sequence}-qualification.yml").read_text()
    assert "  push:" not in source and "  pull_request:" not in source and "  workflow_dispatch:" in source
    assert "github.event_name == 'workflow_dispatch'" in source and "github.ref == 'refs/heads/main'" in source
    assert "environment:" not in source and "secrets." not in source
    assert "old_download" not in source and "name: release-candidate-" not in source
    assert f'group: public-preview{sequence}-update-' + '${{ github.ref }}' in source
    assert f'ref: "{driver.NEW_SOURCE}"' in source
    for side in ("old", "new"):
        for env, key in (("RUN_ID", "run_id"), ("RUN_ATTEMPT", "run_attempt"),
                         ("SOURCE_SHA", "source_commit"), ("MANIFEST_SHA", "candidate_manifest_sha256")):
            assert f'{side.upper()}_{env}: "{driver.PAIR[side][key]}"' in source
    assert f'ROOT_GATE_RUN_ID: "{driver.ROOT_GATE[0]}"' in source
    assert f'ROOT_GATE_ATTEMPT: "{driver.ROOT_GATE[1]}"' in source
    assert f'pattern: native-root-update-*-{driver.ROOT_GATE[0]}-{driver.ROOT_GATE[1]}' in source
    entry = "scripts/" + Path(driver.__file__).name
    assert source.count(entry) == 2 and "scripts/public_update_pair_smoke.py" not in source
    assert "qualified-source/scripts/materialize_pair.py" in source
    command = re.search(r'bin/python" ' + re.escape(entry) + r' \\\n(.*?)\n          # The driver', source, re.S).group(1)
    command = command.replace("$ROOT_GATE_RUN_ID", str(driver.ROOT_GATE[0])).replace("$ROOT_GATE_ATTEMPT", str(driver.ROOT_GATE[1])).replace("$CASE_MODE", mode)
    parsed = driver.parse_args(shlex.split(command.replace("\\\n", " ")))
    assert parsed.mode == mode and (parsed.root_gate_run_id, parsed.root_gate_attempt) == driver.ROOT_GATE
    assert parsed.repo == Path("$GITHUB_WORKSPACE/qualified-source")
    assert parsed.public_root == Path("$RUNNER_TEMP/public-releases")
    assert source.index("id: public_download") < source.index("id: materialize") < source.index("id: qualify")
    assert "commit (Cancel then confirm) first" in source and "if: always()" in source


@pytest.mark.parametrize("drift", [None, "shared", "public", "reviewed_qualified",
                                   "reviewed_harness", "reviewed_commit", "unpinned_helper", "unexpected_helper"])
def test_preview33_source_binding_hashes_executing_clones(preview33_modules, tmp_path, monkeypatch, drift):
    reviewed = getattr(driver, "REVIEWED_DIAGNOSTIC_HELPERS", {})
    if reviewed:
        # This positive fixture tests the binding mechanism, not continued
        # admission of a historical observer on the changing current checkout.
        reviewed = {name: hashlib.sha256((REPO / "scripts" / name).read_bytes()).hexdigest()
                    for name in reviewed}
        monkeypatch.setattr(driver, "REVIEWED_DIAGNOSTIC_HELPERS", reviewed)
    if drift and drift.startswith(("reviewed_", "unpinned_", "unexpected_")) and not reviewed:
        pytest.skip("only the .35 observer has a reviewed diagnostic helper revision")
    qualified = tmp_path / "qualified-source"
    (qualified / "scripts").mkdir(parents=True)
    original_helper = b"original qualified helper fixture\n"
    for name in driver.REUSED:
        content = original_helper if name in reviewed else (REPO / "scripts" / name).read_bytes()
        (qualified / "scripts" / name).write_bytes(content)
    if drift == "shared":
        with (qualified / "scripts" / driver.REUSED[0]).open("ab") as stream:
            stream.write(b"\n# changed helper\n")
    if drift == "reviewed_qualified":
        (qualified / "scripts/stop_quit_ui_smoke.py").write_bytes(b"changed qualified copy")
    if drift == "reviewed_harness":
        actual_digest = driver.digest
        monkeypatch.setattr(driver, "digest", lambda path: "0" * 64
                            if path == REPO / "scripts/stop_quit_ui_smoke.py" else actual_digest(path))
    if drift == "unpinned_helper":
        monkeypatch.setattr(driver, "REVIEWED_DIAGNOSTIC_HELPERS", {"stop_quit_ui_smoke.py": "PENDING"})
    if drift == "unexpected_helper":
        monkeypatch.setattr(driver, "REVIEWED_DIAGNOSTIC_HELPERS", {**reviewed, "native_root_update.py": "0" * 64})
    harness_sha = "a" * 40
    for key, value in {"GITHUB_REPOSITORY": "aiwaki/slipstream", "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": harness_sha}.items():
        monkeypatch.setenv(key, value)
    calls = []
    def fake_git(command):
        assert command[:2] == ["/usr/bin/git", "-C"]
        directory, args = Path(command[2]), command[3:]
        assert directory in (qualified, REPO)
        if args == ["rev-parse", "HEAD"]:
            data = (driver.NEW_SOURCE if directory == qualified else harness_sha).encode() + b"\n"
        elif args == ["status", "--porcelain", "--untracked-files=no"]:
            data = b""
        else:
            assert args[0] == "show" and len(args) == 2
            ref, relative = args[1].split(":", 1)
            assert ref == (driver.NEW_SOURCE if directory == qualified else harness_sha)
            calls.append(relative)
            data = (original_helper if directory == qualified and relative.removeprefix("scripts/") in reviewed
                    else (REPO / relative).read_bytes())
            if drift == "public" and relative == "scripts/" + Path(driver.__file__).name:
                data += b"\n# different committed public harness\n"
            if drift == "reviewed_commit" and directory == REPO and relative == "scripts/stop_quit_ui_smoke.py":
                data += b"\n# unreviewed committed helper\n"
        return SimpleNamespace(stdout=data)
    backend = SimpleNamespace(args=SimpleNamespace(repo=qualified), run=fake_git)
    if drift:
        with pytest.raises(Refused, match="shared qualification helper|public harness bytes|reviewed diagnostic helper"):
            driver.source_binding(backend)
    else:
        binding = driver.source_binding(backend)
        assert binding["qualified_product_source"] == driver.NEW_SOURCE and binding["harness_source"] == harness_sha
        assert "scripts/" + Path(driver.__file__).name in binding["sha256"]
        assert "scripts/" + Path(menu.__file__).name in binding["sha256"]
        assert "scripts/public_update_pair_smoke.py" not in calls and "scripts/public_update_menu_smoke.py" not in calls
        assert {"scripts/" + name for name in driver.REUSED} <= set(binding["sha256"])
        if reviewed:
            assert binding["sha256"]["scripts/stop_quit_ui_smoke.py"] == reviewed["stop_quit_ui_smoke.py"]
            assert binding["sha256"]["scripts/stop_quit_ui_smoke.py"] != hashlib.sha256(original_helper).hexdigest()


def test_preview35_production_pin_refuses_current_helper_before_public_preparation(tmp_path, monkeypatch):
    import importlib
    frozen = importlib.import_module("public_update_preview35_pair_smoke")
    pinned = "7bee1a005832a9d8079874e46a294e914f31dae83407db653327f0f64e62c705"
    assert frozen.REVIEWED_DIAGNOSTIC_HELPERS == {"stop_quit_ui_smoke.py": pinned}
    assert hashlib.sha256((REPO / "scripts/stop_quit_ui_smoke.py").read_bytes()).hexdigest() != pinned
    qualified = tmp_path / "qualified-source"
    (qualified / "scripts").mkdir(parents=True)
    for name in frozen.REUSED:
        (qualified / "scripts" / name).write_bytes((REPO / "scripts" / name).read_bytes())
    harness_sha = "a" * 40
    for key, value in {"GITHUB_REPOSITORY": "aiwaki/slipstream", "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": harness_sha,
                       "RUNNER_TEMP": str(tmp_path)}.items():
        monkeypatch.setenv(key, value)
    calls, actions = [], []
    def fake_git(command):
        assert command[:2] == ["/usr/bin/git", "-C"]
        directory, args = Path(command[2]), command[3:]
        assert directory in (qualified, REPO)
        calls.append((directory, args))
        if args == ["rev-parse", "HEAD"]:
            data = (frozen.NEW_SOURCE if directory == qualified else harness_sha).encode() + b"\n"
        elif args == ["status", "--porcelain", "--untracked-files=no"]:
            data = b""
        else:
            assert len(args) == 2 and args[0] == "show"
            ref, relative = args[1].split(":", 1)
            assert directory == qualified and ref == frozen.NEW_SOURCE
            data = (qualified / relative).read_bytes()
        return SimpleNamespace(stdout=data)
    def forbidden_public(*_args):
        actions.append("public_preparation")
        pytest.fail("historical helper refusal must precede public download/authentication")
    monkeypatch.setattr(frozen, "guard", lambda: UID)
    monkeypatch.setattr(frozen.os, "umask", lambda _value: 0o077)
    monkeypatch.setattr(frozen, "modules", lambda _repo: (None, None))
    monkeypatch.setattr(frozen, "Native", lambda args, *_rest: SimpleNamespace(args=args, run=fake_git))
    monkeypatch.setattr(frozen, "prepare_public", forbidden_public)
    with pytest.raises(Refused, match="shared qualification helper differs from qualified source: stop_quit_ui_smoke.py"):
        frozen.prepare_main(["--repo", str(qualified), "--root", str(tmp_path / "candidate"),
                             "--public-root", str(tmp_path / "public"), "--gh", "/fixture/gh"])
    assert calls[-1] == (qualified, ["show", frozen.NEW_SOURCE + ":scripts/stop_quit_ui_smoke.py"])
    assert actions == []
    assert frozen.REVIEWED_DIAGNOSTIC_HELPERS == {"stop_quit_ui_smoke.py": pinned}


@pytest.mark.parametrize("drift", [None, "qualified", "harness", "injected_legacy_allowance"])
def test_preview36_requires_exact_qualified_diagnostic_helper(tmp_path, monkeypatch, drift):
    import importlib
    current = importlib.import_module("public_update_preview36_pair_smoke")
    assert not hasattr(current, "REVIEWED_DIAGNOSTIC_HELPERS")
    qualified = tmp_path / "qualified-source"
    (qualified / "scripts").mkdir(parents=True)
    original_sources = {}
    for name in current.REUSED:
        relative = "scripts/" + name
        original_sources[relative] = (REPO / relative).read_bytes()
        (qualified / relative).write_bytes(original_sources[relative])
    diagnostic = "scripts/stop_quit_ui_smoke.py"
    if drift == "qualified":
        (qualified / diagnostic).write_bytes(b"unreviewed helper revision\n")
    if drift in ("harness", "injected_legacy_allowance"):
        actual_digest = current.digest
        monkeypatch.setattr(current, "digest", lambda path: "0" * 64
                            if path == REPO / diagnostic else actual_digest(path))
    if drift == "injected_legacy_allowance":
        monkeypatch.setattr(current, "REVIEWED_DIAGNOSTIC_HELPERS",
                            {"stop_quit_ui_smoke.py": "0" * 64}, raising=False)
    harness_sha = "a" * 40
    for key, value in {"GITHUB_REPOSITORY": "aiwaki/slipstream", "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": harness_sha}.items():
        monkeypatch.setenv(key, value)
    def fake_git(command):
        assert command[:2] == ["/usr/bin/git", "-C"]
        directory, args = Path(command[2]), command[3:]
        assert directory in (qualified, REPO)
        if args == ["rev-parse", "HEAD"]:
            data = (current.NEW_SOURCE if directory == qualified else harness_sha).encode() + b"\n"
        elif args == ["status", "--porcelain", "--untracked-files=no"]:
            data = b""
        else:
            assert len(args) == 2 and args[0] == "show"
            ref, relative = args[1].split(":", 1)
            assert ref == (current.NEW_SOURCE if directory == qualified else harness_sha)
            data = original_sources[relative] if directory == qualified else (REPO / relative).read_bytes()
        return SimpleNamespace(stdout=data)
    backend = SimpleNamespace(args=SimpleNamespace(repo=qualified), run=fake_git)
    if drift:
        with pytest.raises(Refused, match="shared qualification helper differs from qualified source: stop_quit_ui_smoke.py"):
            current.source_binding(backend)
    else:
        proof = current.source_binding(backend)
        assert all(proof["sha256"][relative] == hashlib.sha256(content).hexdigest()
                   for relative, content in original_sources.items())


@pytest.mark.parametrize("sequence", ("35", "36"))
@pytest.mark.parametrize("entry", ["main", "prepare_main"])
def test_published_pair_pending_pins_refuse_before_any_action(monkeypatch, entry, sequence):
    import importlib
    pending = importlib.import_module(f"public_update_preview{sequence}_pair_smoke")
    monkeypatch.setattr(pending, "ROOT_GATE", ("PENDING_ACCEPTED_G_RUN_ID", 1))
    monkeypatch.setattr(pending, "parse_args", lambda *_a: pytest.fail("CLI reached with pending pins"))
    monkeypatch.setattr(pending, "guard", lambda: pytest.fail("native admission reached with pending pins"))
    monkeypatch.setattr(pending.argparse, "ArgumentParser", lambda *_a, **_k: pytest.fail("CLI reached with pending pins"))
    with pytest.raises(Refused, match="PENDING accepted root gate"):
        getattr(pending, entry)([])
