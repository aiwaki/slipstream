"""Test diagnostic orchestration without starting an app, service, or real account."""

from contextlib import ExitStack, contextmanager, nullcontext
import json
import os
import subprocess
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import delayed_geph_start_smoke as smoke


class DelayedStartTests(unittest.TestCase):
    def run_controller(self, root_pid=91, fail_owned=False, stuck=False):
        ui, geph = smoke.ui, smoke.geph
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory).resolve()
            bundle = root / 'Slipstream.app'
            daemon = bundle / 'Contents/Resources/slipstreamd/slipstreamd'
            daemon.parent.mkdir(parents=True)
            daemon.touch()
            paths = geph.geph_paths(root)
            paths.config_dir.mkdir(parents=True)
            paths.settings.write_bytes(b'saved fixture settings')
            intent = paths.config_dir / 'service-lifecycle-v1'
            status = root / 'status'
            status.write_text(json.dumps({'daemon': {'pid': root_pid}, 'backends': {'geph': {'state': 'up', 'owned': True}}}))
            def patch(obj, field, **kwargs):
                return stack.enter_context(mock.patch.object(obj, field, **kwargs))

            stack.enter_context(mock.patch.dict(os.environ, {'RUNNER_TEMP': str(root)}))
            patch(ui, 'require_disposable')
            patch(ui, 'INSTALL_DIR', new=root / 'unused-install')
            patch(ui, 'ROOT_PLIST', new=root / 'unused-plist')
            patch(ui, 'STATUS', new=status)
            preflight = patch(smoke, 'require_fresh_start_state')
            patch(ui, 'applescript', return_value='true')
            patch(geph, '_listener_pids', return_value=(81,))
            patch(ui, 'fixture_admin', return_value=nullcontext(('login', 'password')))
            tray = patch(ui, 'Tray').return_value

            def start_tray(_mode):
                preflight.assert_called_once_with()
                return 72

            tray.start.side_effect = start_tray
            tray.alive.return_value = True
            def wait_once(predicate, message, timeout):
                if not predicate():
                    raise ui.QualificationError(message)
                return True

            patch(ui, 'wait', side_effect=wait_once)
            patch(ui, 'wait_progress', side_effect=[(91, 12), (root_pid, 24)])
            patch(smoke, 'daemon_birth', return_value=b'known birth')
            patch(geph, '_launchd_pid', return_value=80)
            self.cleanup_calls = patch(ui, 'run')
            self.clicked = []
            events = []

            @contextmanager
            def hold(port):
                events.append('held')
                try:
                    yield port
                finally:
                    events.append('released')

            patch(smoke, 'hold_port', new=hold)

            def menu(pid, labels, *, observe_enabled=False):
                if not observe_enabled:
                    self.assertEqual(labels, smoke.START)
                    self.clicked.append(labels)
                    intent.write_bytes(b'v1 stopping\n')
                    return 'clicked:Start Slipstream'
                if labels == smoke.CHECK:
                    self.assertEqual(events, ['held'])
                if labels == smoke.RESTART and events == ['held']:
                    return 'disabled:Restart Proxy'
                return 'enabled:' + labels[0]

            patch(ui, 'menu_action', side_effect=menu)
            patch(ui, 'authorize_until', side_effect=lambda done, *a, **k: self.assertTrue(done()))

            def recovered(*args):
                self.assertEqual(events, ['held', 'released'])
                if fail_owned:
                    raise ui.QualificationError('Geph failed')
                if not stuck:
                    intent.unlink()
                return SimpleNamespace(pid=81)

            patch(geph, '_wait_for_owned_geph', side_effect=recovered)
            patch(geph, '_wait_for_payload', return_value={'bytes': 4096})
            patch(geph, '_assert_owned_geph')
            return smoke.qualify_delayed_start(bundle, paths, lambda: None)

    def test_diagnostic_cannot_share_another_protected_session(self):
        with mock.patch.object(smoke.geph, '_require_disposable_ci'), \
             mock.patch.object(smoke.geph, '_take_secret') as take_secret:
            with self.assertRaisesRegex(smoke.geph.QualificationError, 'independent runner'):
                smoke.geph.run_qualification(Path('unused'), object(), delayed_start=True)
            take_secret.assert_not_called()

    def test_waits_for_recovery_without_clicking_another_menu_action(self):
        result = self.run_controller()
        self.assertEqual('pass', result['result'])
        self.assertEqual([smoke.START], self.clicked)
        self.assertEqual(2, self.cleanup_calls.call_count)

    def test_failed_backend_or_daemon_replacement_cannot_pass(self):
        for options, reason in [({'root_pid': 94}, 'different daemon'),
                                ({'fail_owned': True}, 'Geph failed'),
                                ({'stuck': True}, 'menu stayed blocked')]:
            with self.subTest(options=options):
                with self.assertRaisesRegex(smoke.ui.QualificationError, reason):
                    self.run_controller(**options)
                self.assertEqual(2, self.cleanup_calls.call_count)

    def test_rejects_stale_or_unowned_evidence(self):
        good = dict(intent_present=False, restart_enabled=True, geph_state='up', geph_owned=True)
        for after, birth, change in [
            ((8, 3), b'old', {}),
            ((8, 4), b'new', {}),
            ((8, 4), b'old', {'geph_owned': False}),
            ((8, 4), b'old', {'restart_enabled': False}),
        ]:
            with self.subTest(after=after, birth=birth, change=change):
                with self.assertRaises(smoke.ui.QualificationError):
                    smoke.assert_recovered((8, 3), after, b'old', birth, **(good | change))

class FreshStateTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for key in ("INSTALL_DIR", "ROOT_PLIST"):
            stack.enter_context(mock.patch.object(smoke.ui, key, self.root / key))
        stack.enter_context(mock.patch.object(smoke.ui, "STOP_RESIDUE", (self.root / "slipstream.status",)))
        self.commands = []
        self.default = {
            "launchd job": (113, b"", b'Bad request.\nCould not find service "dev.slipstream.tproxy" in domain for system\n'),
            "launchd disabled state": (0, b'    "dev.slipstream.tproxy" => disabled\n', b""),
            "listener 1080": (1, b"", b""), "listener 9955": (1, b"", b""),
            "process census": (0, b"0 1 /sbin/launchd\n501 99 /usr/bin/python\n", b""),
            "pf NAT rules": (0, b"", b"No ALTQ support in kernel\nALTQ related functions disabled\n"),
            "pf filter rules": (0, b"", b""),
            "pf root anchor inventory": (0, b"  com.apple\n", b""),
            "pf Apple anchor inventory": (0, b"  com.apple/250.Other\n", b""),
        }

    def check(self, **overrides):
        def probe(label, args):
            self.commands.append((label, tuple(args)))
            return subprocess.CompletedProcess(args, *(self.default | overrides)[label])
        with mock.patch.object(smoke, "_probe", side_effect=probe):
            smoke.require_fresh_start_state()

    def test_existing_empty_anchor_and_authoritative_queries(self):
        self.check()
        by_label = dict(self.commands)
        self.assertNotIn("pf root anchor inventory", by_label)
        anchor_query = ("/usr/bin/sudo", "-n", "/sbin/pfctl", "-a", "com.apple/slipstream")
        self.assertEqual(by_label["pf NAT rules"], (*anchor_query, "-sn"))
        self.assertEqual(by_label["pf filter rules"], (*anchor_query, "-sr"))
        self.assertEqual(by_label["launchd job"][:4], ("/usr/bin/sudo", "-n", "/bin/launchctl", "print"))
        self.assertIn("-iTCP@127.0.0.1:9955", by_label["listener 9955"])

    def test_absent_ruleset_requires_successful_parent_inventory(self):
        missing = (0, b"", b"No ALTQ support in kernel\nALTQ related functions disabled\n"
                   b"pfctl: DIOCGETRULES: Invalid argument\n")
        for root, children in ((b"", None), (b"com.apple\n", b""), (b"  com.apple/\n", b"  other/\n")):
            with self.subTest(root=root, children=children):
                self.commands.clear()
                self.check(**{"pf NAT rules": missing, "pf filter rules": missing,
                              "pf root anchor inventory": (0, root, b""),
                              "pf Apple anchor inventory": (0, children, b"")})
                self.assertIn("pf root anchor inventory", dict(self.commands))
                self.assertEqual(children is not None, "pf Apple anchor inventory" in dict(self.commands))
        for child in (b"slipstream", b"com.apple/slipstream"):
            with self.subTest(child=child), self.assertRaisesRegex(smoke.ui.QualificationError, "listed anchor"):
                self.check(**{"pf NAT rules": missing, "pf filter rules": missing,
                              "pf Apple anchor inventory": (0, child, b"")})
        for result in ((1, b"", b""), (0, b"", b"unknown warning"), (0, b"unparseable entry", b"")):
            with self.subTest(result=result), self.assertRaisesRegex(smoke.ui.QualificationError, "inventory"):
                self.check(**{"pf NAT rules": missing, "pf filter rules": missing, "pf root anchor inventory": result})
        with self.assertRaisesRegex(smoke.ui.QualificationError, "inconsistent pf"):
            self.check(**{"pf filter rules": missing})
        for result in ((1, b"", missing[2]), (0, b"", missing[2] * 2),
                       (0, b"", b"pfctl: permission denied: Invalid argument")):
            with self.subTest(result=result), self.assertRaisesRegex(smoke.ui.QualificationError, "unavailable"):
                self.check(**{"pf NAT rules": result})

    def test_each_blocker_has_a_bounded_reason(self):
        failures = [
            ("launchd job", (0, b"private service data", b""), "launchd job present"),
            ("launchd job", (1, b"", b"operation not permitted"), "launchd job unavailable"),
            ("launchd disabled state", (1, b"", b"denied"), "disabled state unavailable"),
            ("launchd disabled state", (0, b"", b""), "disabled state unconfirmed"),
            ("listener 1080", (0, b"999", b""), "listener 1080 present"),
            ("listener 9955", (1, b"", b"denied"), "listener 9955 unavailable"),
            ("process census", (1, b"", b"denied"), "census unavailable"),
            ("process census", (0, b"unknown private", b""), "census malformed"),
            ("process census", (0, b"0 2 " + os.fsencode(smoke.ui.INSTALL_DIR / "slipstreamd"), b""), "daemon process present"),
            ("process census", (0, b"2 3 private --pending-navigation-browser-probe", b""), "browser probe process present"),
            ("pf NAT rules", (0, b"private rule", b""), "pf NAT rules present"),
            ("pf filter rules", (1, b"", b"private"), "pf filter rules unavailable"),
        ]
        for label, result, reason in failures:
            with self.subTest(label=label, reason=reason), self.assertRaisesRegex(smoke.ui.QualificationError, reason) as caught:
                self.check(**{label: result})
            self.assertNotIn("private", str(caught.exception))
        for path in (smoke.ui.INSTALL_DIR, smoke.ui.ROOT_PLIST, *smoke.ui.STOP_RESIDUE):
            path.symlink_to(self.root / "absent")
            with self.subTest(path=path.name), self.assertRaisesRegex(smoke.ui.QualificationError, "existing " + path.name):
                self.check()
            path.unlink()

    def test_command_timeout_is_reported_without_arguments_or_stderr(self):
        with mock.patch.object(smoke.ui, "run", side_effect=subprocess.TimeoutExpired("private", 10)):
            with self.assertRaisesRegex(smoke.ui.QualificationError, "^fresh startup: launchd job unavailable$"):
                smoke.require_fresh_start_state()
