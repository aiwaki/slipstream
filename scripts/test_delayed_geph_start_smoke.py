"""Test diagnostic orchestration without starting an app, service, or real account."""

from contextlib import ExitStack, contextmanager, nullcontext
import json
import os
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
            patch(ui, 'root_stopped', return_value=True)
            patch(ui, 'applescript', return_value='true')
            patch(geph, '_listener_pids', side_effect=[(), (81,)])
            patch(ui, 'fixture_admin', return_value=nullcontext(('login', 'password')))
            tray = patch(ui, 'Tray').return_value
            tray.start.return_value = 72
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
