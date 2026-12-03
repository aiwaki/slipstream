from __future__ import annotations

import ast
import io
import json
import os
import plistlib
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pf_installed_lifecycle_smoke as lifecycle
import portable_update_menu_smoke as portable_menu


class PfInstalledLifecycleSmokeTests(unittest.TestCase):
    def test_portable_update_menu_requires_ordinary_visible_menu_without_update_items(self):
        version = "0.1.9-preview.37"
        for stop, version_title, actions in (
            ("Stop Slipstream and Quit", "Version", ("Check for Updates…", "Updating…", "Install Slipstream 1.0…", "Resume Update…")),
            ("Остановить Slipstream и выйти", "Версия", ("Проверить обновления…", "Обновление…", "Установить Slipstream 1.0…", "Продолжить обновление…")),
        ):
            menu = f"{version_title} {version}, {stop}"
            portable_menu.verify_menu(menu, version)
            for action in actions:
                with self.subTest(action=action), self.assertRaisesRegex(portable_menu.QualificationError, "exposes an update"):
                    portable_menu.verify_menu(f"{action}, {menu}", version)
            for partial in (stop, f"{version_title} {version}", f"{version_title} 0.1.9, {stop}"):
                with self.subTest(partial=partial), self.assertRaisesRegex(portable_menu.QualificationError, "exact Version"):
                    portable_menu.verify_menu(partial, version)

    def test_install_attestation_schema_matches_daemon_contract(self) -> None:
        tree = ast.parse(lifecycle.SOURCE_DAEMON.read_text(encoding="utf-8"))
        daemon_schema_versions = [
            node.value.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name)
                and target.id == "INSTALL_ATTESTATION_SCHEMA_VERSION"
                for target in node.targets
            )
            and isinstance(node.value, ast.Constant)
            and type(node.value.value) is int
        ]

        self.assertEqual(daemon_schema_versions, [3])
        self.assertEqual(
            lifecycle.INSTALL_ATTESTATION_SCHEMA_VERSION,
            daemon_schema_versions[0],
        )

    def test_stalled_resolver_restores_existing_config_and_captures_status(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resolver_directory = root / "resolver"
            resolver_directory.mkdir()
            resolver_path = resolver_directory / lifecycle.STALLED_RESOLVER_DOMAIN
            resolver_path.write_bytes(b"nameserver 192.0.2.53\n")
            resolver_path.chmod(0o640)
            status_path = root / "status"
            status_path.write_text(json.dumps({
                "schema_version": 2,
                "daemon": {
                    "state": "dormant",
                    "pid": 42,
                    "updated_at": time.time(),
                },
            }))
            refreshes = []
            fixture = lifecycle.StalledSystemResolver(resolver_directory)

            with mock.patch.object(
                lifecycle,
                "STATUS_PATH",
                status_path,
            ), mock.patch.object(
                lifecycle,
                "_refresh_system_resolver_cache",
                side_effect=lambda: refreshes.append("refresh"),
            ):
                fixture.start()
                config = resolver_path.read_text()
                self.assertIn("nameserver 127.0.0.1", config)
                self.assertIn(f"port {fixture.port}", config)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.sendto(b"dns-query", ("127.0.0.1", fixture.port))
                fixture.assert_observed(timeout=1)
                fixture.stop()
                fixture.stop()

            self.assertEqual(resolver_path.read_bytes(), b"nameserver 192.0.2.53\n")
            self.assertEqual(resolver_path.stat().st_mode & 0o777, 0o640)
            self.assertEqual(refreshes, ["refresh", "refresh"])
            self.assertIsNone(fixture.listener)
            self.assertIsNone(fixture.thread)

    def test_stalled_resolver_context_is_disabled_for_source_lifecycle(self) -> None:
        with mock.patch.object(
            lifecycle,
            "_require_disposable_ci",
            side_effect=AssertionError("guard should not run"),
        ):
            with lifecycle.stalled_system_resolver(False) as fixture:
                self.assertIsNone(fixture)

    def test_baseline_resolver_survivor_check_matches_exact_installed_binary(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "slipstreamd"
            executable.write_bytes(b"daemon")
            executable.chmod(0o755)
            target = lifecycle.LifecycleTarget(
                name="packaged-app",
                install_command=(),
                uninstall_command=(),
                installed_program_prefix=(str(executable),),
                required_installed_paths=(executable,),
            )
            output = (
                f"42 {executable} --baseline-resolve "
                "--baseline-host example.com\n"
            )
            completed = subprocess.CompletedProcess((), 0, output, "")

            with mock.patch.object(
                lifecycle.subprocess,
                "run",
                return_value=completed,
            ):
                with self.assertRaisesRegex(
                    lifecycle.LifecycleError,
                    "survived its timeout",
                ):
                    lifecycle._assert_no_baseline_resolver_helpers(target)

    def test_command_guard_accepts_only_exact_lifecycle_commands(self) -> None:
        target = lifecycle.script_target()
        accepted = (
            target.install_command,
            target.uninstall_command,
            lifecycle.recovery_command(target),
            lifecycle.source_stop_command(target),
            ("/bin/launchctl", "disable", lifecycle.LAUNCHD_LABEL),
            (
                "/bin/launchctl",
                "bootout",
                "system",
                str(lifecycle.LAUNCHD_PLIST),
            ),
            (
                "/bin/launchctl",
                "bootstrap",
                "system",
                str(lifecycle.LAUNCHD_PLIST),
            ),
            ("/bin/launchctl", "bootout", lifecycle.LAUNCHD_LABEL),
            ("/bin/launchctl", "kickstart", "-k", lifecycle.LAUNCHD_LABEL),
            ("/bin/launchctl", "print", lifecycle.LAUNCHD_LABEL),
        )
        for command in accepted:
            lifecycle.validate_system_command(command, target)

    def test_native_stale_receipt_fixture_requires_real_stop_and_preserves_replacements(self):
        for behavior in ("retire", "leave", "error", "replace", "pf-changed"):
            with self.subTest(behavior=behavior), tempfile.TemporaryDirectory() as directory:
                token = Path(directory) / "pf.token"
                snapshot = lifecycle.pf.PfSnapshot(True, "nat", "rules", True)
                after = (lifecycle.pf.PfSnapshot(False, "nat", "rules", True)
                         if behavior == "pf-changed" else snapshot)
                target = lifecycle.script_target()
                runner = mock.Mock()
                runner.run.side_effect = [
                    SimpleNamespace(stdout="No pf starter references held\n", returncode=0),
                    SimpleNamespace(returncode=1),
                ]
                system = mock.Mock()

                def run(command, **kwargs):
                    if command == ("/bin/launchctl", "print", lifecycle.LAUNCHD_LABEL):
                        return SimpleNamespace(returncode=113, stdout="", stderr="Could not find service")
                    self.assertEqual(command, lifecycle.source_stop_command(target))
                    self.assertEqual(kwargs, {"timeout": 60})
                    self.assertEqual(token.read_bytes(), b"18446744073709551615\n")
                    self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o600)
                    if behavior == "error":
                        raise lifecycle.LifecycleError("native stop failed")
                    if behavior in {"retire", "pf-changed"}:
                        token.unlink()
                    elif behavior == "replace":
                        replacement = token.with_suffix(".new")
                        replacement.write_bytes(b"replacement\n")
                        replacement.replace(token)

                system.run.side_effect = run
                with mock.patch.object(lifecycle, "PF_TOKEN_PATH", token), \
                        mock.patch.object(lifecycle, "_require_disposable_ci"), \
                        mock.patch.object(lifecycle, "_assert_clean_install_state"), \
                        mock.patch.object(lifecycle.pf, "_pf_snapshot", side_effect=[snapshot, after]):
                    if behavior == "retire":
                        report = lifecycle._verify_stale_pf_receipt_stop(runner, system, target)
                        self.assertEqual(report["result"], "pass")
                        self.assertEqual(report["invalid_release_exit_code"], 1)
                        self.assertTrue(report["initial_pf_enabled"])
                    else:
                        with self.assertRaises((lifecycle.LifecycleError, lifecycle.pf.SmokeError)):
                            lifecycle._verify_stale_pf_receipt_stop(runner, system, target)
                if behavior == "replace":
                    self.assertEqual(token.read_bytes(), b"replacement\n")
                else:
                    self.assertFalse(token.exists())
                self.assertEqual(runner.run.call_args_list, [
                    mock.call("-s", "References", check=True),
                    mock.call("-X", "18446744073709551615"),
                ])

    def test_native_stale_receipt_fixture_refuses_live_or_unproven_state(self):
        for refusal in ("not-disposable", "job-live", "job-unknown", "references", "release-accepted", "collision"):
            with self.subTest(refusal=refusal), tempfile.TemporaryDirectory() as directory:
                token = Path(directory) / "pf.token"
                if refusal == "collision":
                    token.write_bytes(b"preexisting\n")
                system = mock.Mock()
                system.run.return_value = SimpleNamespace(
                    returncode=0 if refusal == "job-live" else 113, stdout="",
                    stderr="permission denied" if refusal == "job-unknown" else "Could not find service",
                )
                runner = mock.Mock()
                runner.run.side_effect = [
                    SimpleNamespace(stdout="live references" if refusal == "references" else "No pf starter references held", returncode=0),
                    SimpleNamespace(returncode=0 if refusal == "release-accepted" else 1),
                ]
                with mock.patch.object(lifecycle, "PF_TOKEN_PATH", token), \
                        mock.patch.object(lifecycle, "_require_disposable_ci", side_effect=lifecycle.LifecycleError("not disposable") if refusal == "not-disposable" else None), \
                        mock.patch.object(lifecycle, "_assert_clean_install_state"), \
                        mock.patch.object(lifecycle.pf, "_pf_snapshot"):
                    with self.assertRaises((lifecycle.LifecycleError, FileExistsError)):
                        lifecycle._verify_stale_pf_receipt_stop(runner, system, lifecycle.script_target())
                if refusal == "collision":
                    self.assertEqual(token.read_bytes(), b"preexisting\n")
                else:
                    self.assertFalse(token.exists())
                self.assertLessEqual(system.run.call_count, 1)

    def test_fallback_uninstall_flushes_before_bootout_then_recovers_skip(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install_dir = root / "install"
            installed_daemon = install_dir / "slipstreamd"
            installed_daemon.parent.mkdir(parents=True)
            installed_daemon.write_text("daemon")
            plist = root / "daemon.plist"
            plist.write_text("plist")
            status = root / "status"
            status.write_text("status")
            attestation_dir = root / "attestation"
            attestation_dir.mkdir()
            attestation = attestation_dir / "install-attestation.json"
            attestation.write_text("{}")
            skip_lease = root / "skip-lease.json"
            skip_lease.write_text("lease")
            tgws_link = root / "tgws.link"
            tgws_link.write_text("link")
            target = lifecycle.LifecycleTarget(
                name="test",
                install_command=("/test/daemon", "--install"),
                uninstall_command=("/test/daemon", "--uninstall"),
                installed_program_prefix=("/test/daemon",),
                required_installed_paths=(installed_daemon,),
            )
            events: list[object] = []

            def run(command, *, check=True, timeout=180):
                command = tuple(command)
                events.append(command)
                if command == ("/bin/launchctl", "print", lifecycle.LAUNCHD_LABEL):
                    return subprocess.CompletedProcess(
                        command, 1, "", "Could not find service in domain for system"
                    )
                if command == lifecycle.recovery_command(target):
                    skip_lease.unlink()
                return subprocess.CompletedProcess(command, 0, "", "")

            system = mock.Mock()
            system.run.side_effect = run
            runner = mock.Mock()
            with mock.patch.multiple(
                lifecycle,
                INSTALL_DIR=install_dir,
                LAUNCHD_PLIST=plist,
                STATUS_PATH=status,
                PF_TOKEN_PATH=root / "pf.token",
                PF_SKIP_LEASE_PATH=skip_lease,
                TGWS_LINK_PATH=tgws_link,
                INSTALL_ATTESTATION_DIR=attestation_dir,
                INSTALL_ATTESTATION_PATH=attestation,
            ), mock.patch.object(
                lifecycle.pf,
                "_flush_anchor",
                side_effect=lambda _runner, anchor: events.append(("flush", anchor)),
            ):
                errors = lifecycle._fallback_uninstall(system, runner, target)

            install_removed = not install_dir.exists()

        self.assertEqual(errors, [])
        bootout = ("/bin/launchctl", "bootout", "system", str(plist))
        recovery = lifecycle.recovery_command(target)
        flushes = [
            index
            for index, event in enumerate(events)
            if event == ("flush", lifecycle.pf.SLIPSTREAM_ANCHOR)
        ]
        self.assertEqual(len(flushes), 2)
        self.assertLess(
            flushes[0],
            events.index(bootout),
        )
        self.assertLess(events.index(bootout), events.index(recovery))
        self.assertLess(events.index(recovery), flushes[1])
        self.assertTrue(install_removed)

    def test_fallback_uninstall_preserves_recovery_material_when_skip_remains(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install_dir = root / "install"
            installed_daemon = install_dir / "slipstreamd"
            installed_daemon.parent.mkdir(parents=True)
            installed_daemon.write_text("daemon")
            plist = root / "daemon.plist"
            plist.write_text("plist")
            token = root / "pf.token"
            token.write_text("123")
            skip_lease = root / "skip-lease.json"
            skip_lease.write_text("lease")
            target = lifecycle.LifecycleTarget(
                name="test",
                install_command=("/test/daemon", "--install"),
                uninstall_command=("/test/daemon", "--uninstall"),
                installed_program_prefix=("/test/daemon",),
                required_installed_paths=(installed_daemon,),
            )

            def run(command, *, check=True, timeout=180):
                command = tuple(command)
                if command == target.uninstall_command:
                    raise lifecycle.LifecycleError("uninstall failed")
                if command[0:2] == ("/bin/launchctl", "disable"):
                    return subprocess.CompletedProcess(command, 0, "", "")
                if command[0:2] == ("/bin/launchctl", "bootout"):
                    return subprocess.CompletedProcess(command, 0, "", "")
                if command == ("/bin/launchctl", "print", lifecycle.LAUNCHD_LABEL):
                    return subprocess.CompletedProcess(
                        command, 1, "", "Could not find service in domain for system"
                    )
                return subprocess.CompletedProcess(command, 1, "", "")

            system = mock.Mock()
            system.run.side_effect = run
            runner = mock.Mock()
            with mock.patch.multiple(
                lifecycle,
                INSTALL_DIR=install_dir,
                LAUNCHD_PLIST=plist,
                STATUS_PATH=root / "status",
                PF_TOKEN_PATH=token,
                PF_SKIP_LEASE_PATH=skip_lease,
                TGWS_LINK_PATH=root / "tgws.link",
            ), mock.patch.object(lifecycle.pf, "_flush_anchor"):
                errors = lifecycle._fallback_uninstall(system, runner, target)

            self.assertTrue(any("skip lease remains" in error for error in errors))
            self.assertTrue(skip_lease.exists())
            self.assertTrue(token.exists())
            self.assertTrue(install_dir.exists())
            runner.run.assert_not_called()

    def test_fallback_uninstall_never_recovers_while_launchd_job_is_loaded(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install_dir = root / "install"
            installed_daemon = install_dir / "slipstreamd"
            installed_daemon.parent.mkdir(parents=True)
            installed_daemon.write_text("daemon")
            skip_lease = root / "skip-lease.json"
            skip_lease.write_text("lease")
            token = root / "pf.token"
            token.write_text("123")
            target = lifecycle.LifecycleTarget(
                name="test",
                install_command=("/test/daemon", "--install"),
                uninstall_command=("/test/daemon", "--uninstall"),
                installed_program_prefix=("/test/daemon",),
                required_installed_paths=(installed_daemon,),
            )
            commands = []

            def run(command, *, check=True, timeout=180):
                command = tuple(command)
                commands.append(command)
                if command == target.uninstall_command:
                    raise lifecycle.LifecycleError("uninstall failed")
                if command == ("/bin/launchctl", "print", lifecycle.LAUNCHD_LABEL):
                    return subprocess.CompletedProcess(command, 0, "loaded", "")
                return subprocess.CompletedProcess(command, 0, "", "")

            system = mock.Mock()
            system.run.side_effect = run
            runner = mock.Mock()
            with mock.patch.multiple(
                lifecycle,
                INSTALL_DIR=install_dir,
                LAUNCHD_PLIST=root / "daemon.plist",
                STATUS_PATH=root / "status",
                PF_TOKEN_PATH=token,
                PF_SKIP_LEASE_PATH=skip_lease,
                TGWS_LINK_PATH=root / "tgws.link",
            ), mock.patch.object(lifecycle.pf, "_flush_anchor"):
                errors = lifecycle._fallback_uninstall(system, runner, target)

            self.assertTrue(any("job remains loaded" in error for error in errors))
            self.assertNotIn(lifecycle.recovery_command(target), commands)
            self.assertTrue(skip_lease.exists())
            self.assertTrue(token.exists())
            self.assertTrue(install_dir.exists())
            runner.run.assert_not_called()

    def test_recovery_command_requires_exact_uninstall_suffix(self) -> None:
        target = lifecycle.LifecycleTarget(
            name="invalid",
            install_command=(),
            uninstall_command=("/test/daemon", "--remove"),
            installed_program_prefix=("/test/daemon",),
            required_installed_paths=(Path("/test/daemon"),),
        )

        with self.assertRaisesRegex(lifecycle.LifecycleError, "exact owned"):
            lifecycle.recovery_command(target)

    def test_launchd_absence_requires_exact_not_found_evidence(self) -> None:
        self.assertTrue(
            lifecycle.launchd_job_absent(
                subprocess.CompletedProcess(
                    ("launchctl", "print"),
                    113,
                    "",
                    "Could not find service dev.slipstream.tproxy in domain for system",
                )
            )
        )
        self.assertFalse(
            lifecycle.launchd_job_absent(
                subprocess.CompletedProcess(
                    ("launchctl", "print"),
                    1,
                    "",
                    "Operation not permitted",
                )
            )
        )

    def test_command_guard_rejects_shell_and_unowned_paths(self) -> None:
        rejected = (
            ("/bin/sh", "-c", "pfctl -d"),
            ("/bin/rm", "-rf", "/"),
            ("/bin/launchctl", "bootout", "system", "/tmp/other.plist"),
            (sys.executable, str(lifecycle.SOURCE_DAEMON), "--uninstall"),
        )
        for command in rejected:
            with self.subTest(command=command):
                with self.assertRaises(lifecycle.LifecycleError):
                    lifecycle.validate_system_command(command)

    def test_packaged_target_accepts_only_its_embedded_and_installed_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Slipstream.app"
            daemon = app / "Contents" / "Resources" / "slipstreamd" / "slipstreamd"
            daemon.parent.mkdir(parents=True)
            daemon.write_bytes(b"packaged-daemon")
            daemon.chmod(0o755)
            tray = app / "Contents" / "MacOS" / "slipstream"
            tray.parent.mkdir(parents=True)
            tray.write_bytes(b"packaged-tray")
            tray.chmod(0o755)

            target = lifecycle.packaged_app_target(app)

            self.assertEqual(target.name, "packaged-app")
            self.assertEqual(target.tray_executable, tray.resolve())
            lifecycle.validate_system_command(target.install_command, target)
            lifecycle.validate_system_command(target.uninstall_command, target)
            with self.assertRaises(lifecycle.LifecycleError):
                lifecycle.validate_system_command(
                    lifecycle.script_target().install_command,
                    target,
                )

    def test_packaged_target_rejects_missing_or_non_executable_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Slipstream.app"
            with self.assertRaises(lifecycle.LifecycleError):
                lifecycle.packaged_app_target(app)

            daemon = app / "Contents" / "Resources" / "slipstreamd" / "slipstreamd"
            daemon.parent.mkdir(parents=True)
            daemon.write_bytes(b"packaged-daemon")
            daemon.chmod(0o644)
            with self.assertRaises(lifecycle.LifecycleError):
                lifecycle.packaged_app_target(app)

    def test_packaged_target_requires_an_executable_tray(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Slipstream.app"
            daemon = app / "Contents" / "Resources" / "slipstreamd" / "slipstreamd"
            daemon.parent.mkdir(parents=True)
            daemon.write_bytes(b"packaged-daemon")
            daemon.chmod(0o755)

            with self.assertRaisesRegex(lifecycle.LifecycleError, "executable tray"):
                lifecycle.packaged_app_target(app)

            tray = app / "Contents" / "MacOS" / "slipstream"
            tray.parent.mkdir(parents=True)
            tray.write_bytes(b"packaged-tray")
            tray.chmod(0o644)
            with self.assertRaisesRegex(lifecycle.LifecycleError, "executable tray"):
                lifecycle.packaged_app_target(app)

    def test_plist_patch_changes_only_qualification_runtime_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.plist"
            data = {
                "EnvironmentVariables": {"PATH": "/usr/bin"},
                "ProgramArguments": ["python", "tproxy.py"],
            }
            with path.open("wb") as handle:
                plistlib.dump(data, handle)

            lifecycle._patch_launchd_for_qualification(path)

            with path.open("rb") as handle:
                updated = plistlib.load(handle)
            self.assertNotIn("SLIP_GEPH", updated["EnvironmentVariables"])
            self.assertNotIn(
                "SLIP_RUNTIME_WAKE_GAP_SECONDS",
                updated["EnvironmentVariables"],
            )
            self.assertNotIn(
                lifecycle.DISPOSABLE_WAKE_MARKER_ENV,
                updated["EnvironmentVariables"],
            )
            self.assertIn("--no-voice", updated["ProgramArguments"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_plist_patch_binds_explicit_wake_marker_to_disposable_ci(self) -> None:
        marker = Path("/var/run/slipstream-lifecycle-wake-exact")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.plist"
            with path.open("wb") as handle:
                plistlib.dump({"ProgramArguments": ["daemon"]}, handle)
            with mock.patch.dict(
                os.environ,
                {
                    "CI": "true",
                    "GITHUB_ACTIONS": "true",
                    "SLIPSTREAM_DISPOSABLE_CI": "1",
                },
                clear=True,
            ), mock.patch("os.geteuid", return_value=0):
                lifecycle._patch_launchd_for_qualification(
                    path,
                    wake_marker_path=marker,
                )
            with path.open("rb") as handle:
                updated = plistlib.load(handle)

        environment = updated["EnvironmentVariables"]
        self.assertEqual(environment["CI"], "true")
        self.assertEqual(environment["GITHUB_ACTIONS"], "true")
        self.assertEqual(environment["SLIPSTREAM_DISPOSABLE_CI"], "1")
        self.assertEqual(
            environment[lifecycle.DISPOSABLE_WAKE_MARKER_ENV],
            str(marker),
        )

    def test_qualification_wake_marker_advances_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            lifecycle,
            "DISPOSABLE_WAKE_MARKER_DIRECTORY",
            Path(tmp),
        ), mock.patch.object(
            lifecycle,
            "_require_disposable_ci",
        ), mock.patch.object(
            lifecycle.os,
            "fchown",
        ):
            marker = lifecycle._create_qualification_wake_marker()
            self.assertEqual(
                marker.read_bytes(),
                lifecycle._qualification_wake_marker_payload(0),
            )
            root_metadata = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_uid=0,
                st_gid=0,
            )
            with mock.patch.object(Path, "lstat", return_value=root_metadata):
                lifecycle._advance_qualification_wake_marker(marker, 1)
            self.assertEqual(
                marker.read_bytes(),
                lifecycle._qualification_wake_marker_payload(1),
            )

    def test_qualification_wake_marker_rejects_non_private_mode(self) -> None:
        marker = Path("/var/run/slipstream-lifecycle-wake-exact")
        metadata = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_uid=0,
            st_gid=0,
        )
        with mock.patch.object(
            lifecycle,
            "_require_disposable_ci",
        ), mock.patch.object(
            Path,
            "lstat",
            return_value=metadata,
        ), self.assertRaisesRegex(
            lifecycle.LifecycleError,
            "ownership changed",
        ):
            lifecycle._advance_qualification_wake_marker(marker, 1)

    def test_lifecycle_injects_a_marker_not_an_awake_loop_stall(self) -> None:
        daemon_source = lifecycle.SOURCE_DAEMON.read_text(encoding="utf-8")
        lifecycle_source = Path(lifecycle.__file__).read_text(encoding="utf-8")

        self.assertIn("_read_system_wake_marker", daemon_source)
        self.assertIn("_advance_qualification_wake_marker", lifecycle_source)
        self.assertNotIn("signal.SIGSTOP", lifecycle_source)

    def test_plist_patch_forwards_only_the_exact_disposable_browser_fixture(
        self,
    ) -> None:
        browser_environment = {
            "CI": "true",
            "GITHUB_ACTIONS": "true",
            "SLIPSTREAM_DISPOSABLE_CI": "1",
            "SLIPSTREAM_BROWSER_PROBE_CHROME": "/tmp/Chrome",
            "SLIPSTREAM_BROWSER_PROBE_ORIGIN": (
                "https://pending.slipstream.invalid:18443/"
            ),
            "SLIPSTREAM_BROWSER_PROBE_HOST_RESOLVER_RULES": (
                "MAP pending.slipstream.invalid 127.0.0.1"
            ),
            "SLIPSTREAM_BROWSER_PROBE_IGNORE_CERTIFICATE_ERRORS": "1",
            "SLIPSTREAM_PENDING_NAVIGATION_FIXTURE_HOST": (
                "pending.slipstream.invalid"
            ),
            "SLIPSTREAM_PENDING_NAVIGATION_FIXTURE_IP": "93.184.216.34",
            "SLIPSTREAM_PENDING_NAVIGATION_FIXTURE_PORT": "19443",
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.plist"
            with path.open("wb") as handle:
                plistlib.dump({"ProgramArguments": ["daemon"]}, handle)

            with mock.patch.dict(
                os.environ,
                {
                    "CI": "true",
                    "GITHUB_ACTIONS": "true",
                    "SLIPSTREAM_DISPOSABLE_CI": "1",
                },
                clear=True,
            ):
                lifecycle._patch_launchd_for_qualification(
                    path,
                    browser_environment,
                )

            with path.open("rb") as handle:
                updated = plistlib.load(handle)

        for name, value in browser_environment.items():
            self.assertEqual(updated["EnvironmentVariables"][name], value)
        self.assertNotIn(
            "SLIPSTREAM_BROWSER_PROBE_SOCKET",
            updated["EnvironmentVariables"],
        )

    def test_plist_patch_rejects_a_partial_browser_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.plist"
            with path.open("wb") as handle:
                plistlib.dump({"ProgramArguments": ["daemon"]}, handle)
            with mock.patch.dict(
                os.environ,
                {
                    "CI": "true",
                    "GITHUB_ACTIONS": "true",
                    "SLIPSTREAM_DISPOSABLE_CI": "1",
                },
                clear=True,
            ):
                with self.assertRaisesRegex(
                    lifecycle.LifecycleError,
                    "environment is incomplete",
                ):
                    lifecycle._patch_launchd_for_qualification(
                        path,
                        {"CI": "true"},
                    )

    def test_clean_install_contract_requires_local_engine_without_geph(self) -> None:
        status = {
            "schema_version": 2,
            "backends": {
                "local_engine": {"state": "ready"},
                "geph": {
                    "state": "off",
                    "owned": False,
                    "port_conflict": False,
                },
            },
        }
        with mock.patch.object(lifecycle, "_read_status", return_value=status):
            lifecycle._assert_local_routing_without_geph()

        status["backends"]["geph"]["state"] = "up"
        with mock.patch.object(lifecycle, "_read_status", return_value=status):
            with self.assertRaisesRegex(
                lifecycle.LifecycleError,
                "unexpectedly depends on a Geph listener",
            ):
                lifecycle._assert_local_routing_without_geph()

    def test_disposable_guard_requires_every_ci_marker(self) -> None:
        environment = {
            "CI": "true",
            "GITHUB_ACTIONS": "true",
            "SLIPSTREAM_DISPOSABLE_CI": "1",
        }
        with mock.patch.dict(os.environ, environment, clear=True), mock.patch(
            "os.geteuid", return_value=0
        ):
            lifecycle._require_disposable_ci()
        for missing in environment:
            partial = {key: value for key, value in environment.items() if key != missing}
            with self.subTest(missing=missing), mock.patch.dict(
                os.environ, partial, clear=True
            ), mock.patch("os.geteuid", return_value=0):
                with self.assertRaises(lifecycle.LifecycleError):
                    lifecycle._require_disposable_ci()

    def test_pf_rule_port_parser_accepts_macos_output(self) -> None:
        self.assertTrue(lifecycle._rule_has_port("to any port = 443", 443))
        self.assertTrue(lifecycle._rule_has_port("port 1080", 1080))
        self.assertFalse(lifecycle._rule_has_port("port = 4430", 443))

    def test_lifecycle_failure_preserves_stage_and_exception_type(self) -> None:
        with mock.patch.object(
            lifecycle,
            "_daemon_pf_log_tail",
            return_value=("anchor active",),
        ):
            failure = lifecycle._lifecycle_failure(
                "before-tray-start:chrome",
                PermissionError(1, "Operation not permitted"),
        )

        self.assertIn("stage=before-tray-start:chrome", str(failure))
        self.assertIn(
            "PermissionError: [Errno 1] Operation not permitted",
            str(failure),
        )
        self.assertIn("daemon_pf_log=('anchor active',)", str(failure))

    def test_daemon_log_tail_includes_browser_worker_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "slipstream.log"
            log.write_text(
                ">> unrelated line\n"
                ">> pending-navigation browser worker failed: "
                "browser_worker_failed:claim_rejected\n",
                encoding="utf-8",
            )
            with mock.patch.object(lifecycle, "LOG_PATH", log):
                selected = lifecycle._daemon_pf_log_tail()

        self.assertEqual(
            selected,
            (
                ">> pending-navigation browser worker failed: "
                "browser_worker_failed:claim_rejected",
            ),
        )

    def test_status_daemon_view_accepts_v1_and_v2(self) -> None:
        v1 = {"state": "active", "pid": 11, "ts": 100.0}
        v2 = {
            "schema_version": 2,
            "daemon": {"state": "active", "pid": 22, "updated_at": 200.0},
        }

        self.assertEqual(lifecycle._daemon_status(v1), v1)
        self.assertEqual(lifecycle._daemon_status(v2), v2["daemon"])
        self.assertIsNone(lifecycle._daemon_status({"schema_version": 2}))

    def test_recovery_view_and_wait_require_same_fresh_daemon(self) -> None:
        status = {
            "schema_version": 2,
            "daemon": {
                "state": "active",
                "pid": 42,
                "updated_at": 500.0,
            },
            "recovery": {
                "last_action": "network_change",
                "count": 3,
            },
        }
        with mock.patch.object(lifecycle, "_read_status", return_value=status), mock.patch(
            "time.time", return_value=501.0
        ):
            observed = lifecycle._wait_for_rearm(
                "network_change",
                expected_pid=42,
                previous_count=2,
                timeout=1,
            )

        self.assertIs(observed, status)
        self.assertEqual(lifecycle._recovery_count(status), 3)
        self.assertIsNone(lifecycle._recovery_status({"state": "active"}))

    def test_wait_for_same_daemon_requires_a_new_status_update(self) -> None:
        stale = {
            "schema_version": 2,
            "daemon": {"state": "active", "pid": 42, "updated_at": 500.0},
        }
        fresh = {
            "schema_version": 2,
            "daemon": {"state": "active", "pid": 42, "updated_at": 502.0},
        }
        with mock.patch.object(
            lifecycle,
            "_read_status",
            side_effect=[stale, fresh],
        ), mock.patch("time.time", return_value=503.0), mock.patch("time.sleep"):
            observed = lifecycle._wait_for_same_daemon(
                "active",
                expected_pid=42,
                updated_after=500.0,
                timeout=1,
            )

        self.assertEqual(observed["pid"], 42)
        self.assertEqual(lifecycle._daemon_updated_at(fresh), 502.0)

    def test_daemon_signal_guard_accepts_only_exact_installed_command(self) -> None:
        target = lifecycle.script_target()
        command = " ".join((*target.installed_program_prefix, "--no-voice"))
        with mock.patch.object(
            lifecycle, "_process_command_for_pid", return_value=command
        ), mock.patch("os.kill") as kill:
            lifecycle._signal_owned_daemon(target, 42, lifecycle.RUNTIME_REARM_SIGNAL)
        kill.assert_called_once_with(42, lifecycle.RUNTIME_REARM_SIGNAL)

        with mock.patch.object(
            lifecycle,
            "_process_command_for_pid",
            return_value="/tmp/not-slipstream --no-voice",
        ), mock.patch("os.kill") as kill:
            with self.assertRaisesRegex(lifecycle.LifecycleError, "unowned pid"):
                lifecycle._signal_owned_daemon(
                    target,
                    42,
                    lifecycle.RUNTIME_REARM_SIGNAL,
                )
        kill.assert_not_called()

    def test_daemon_signal_guard_accepts_resolved_interpreter_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_python = Path(tmp) / "Python"
            venv_python = Path(tmp) / "python3"
            script = Path(tmp) / "tproxy.py"
            real_python.write_text("python")
            venv_python.symlink_to(real_python)
            script.write_text("daemon")
            target = lifecycle.LifecycleTarget(
                name="alias-test",
                install_command=(),
                uninstall_command=(),
                installed_program_prefix=(str(venv_python), str(script)),
                required_installed_paths=(),
            )
            command = f"{real_python} {script} --no-voice"

            with mock.patch.object(
                lifecycle,
                "_process_command_for_pid",
                return_value=command,
            ), mock.patch("os.kill") as kill:
                lifecycle._signal_owned_daemon(
                    target,
                    42,
                    lifecycle.RUNTIME_REARM_SIGNAL,
                )

        kill.assert_called_once_with(42, lifecycle.RUNTIME_REARM_SIGNAL)

    def test_daemon_signal_guard_accepts_harness_base_interpreter(self) -> None:
        target = lifecycle.script_target()
        daemon_command = (
            "/Library/Frameworks/Python.framework/Versions/3.13/Resources/"
            "Python.app/Contents/MacOS/Python "
            f"{lifecycle.INSTALLED_DAEMON} --port 1080 --no-voice"
        )
        harness_command = (
            "/Library/Frameworks/Python.framework/Versions/3.13/Resources/"
            "Python.app/Contents/MacOS/Python "
            f"{Path(__file__)}"
        )
        with mock.patch.object(
            lifecycle,
            "_process_command_for_pid",
            side_effect=[daemon_command, harness_command],
        ), mock.patch("os.kill") as kill:
            lifecycle._signal_owned_daemon(
                target,
                42,
                lifecycle.RUNTIME_REARM_SIGNAL,
            )

        kill.assert_called_once_with(42, lifecycle.RUNTIME_REARM_SIGNAL)

    def test_tray_signal_guard_requires_exact_uid_and_executable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "Slipstream.app" / "Contents" / "MacOS" / "slipstream"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"tray")
            executable.chmod(0o755)
            expected = str(executable.resolve())

            with mock.patch.object(
                lifecycle,
                "_process_identity_for_pid",
                return_value=(501, expected),
            ):
                lifecycle._assert_owned_tray_pid(executable, 42, 501)

            for identity in ((502, expected), (501, "/tmp/not-slipstream"), None):
                with self.subTest(identity=identity), mock.patch.object(
                    lifecycle,
                    "_process_identity_for_pid",
                    return_value=identity,
                ):
                    with self.assertRaisesRegex(lifecycle.LifecycleError, "unowned tray"):
                        lifecycle._assert_owned_tray_pid(executable, 42, 501)

    def test_packaged_tray_crash_signals_only_the_verified_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "Slipstream.app" / "Contents" / "MacOS" / "slipstream"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"tray")
            executable.chmod(0o755)
            tray = lifecycle.PackagedTrayProcess(executable, 501, 20)
            process = mock.Mock(pid=42)
            tray.process = process
            tray.log = tempfile.TemporaryFile()

            with mock.patch.object(
                lifecycle,
                "_process_identity_for_pid",
                return_value=(501, str(executable.resolve())),
            ), mock.patch("os.kill") as kill:
                tray.crash()

        kill.assert_called_once_with(42, lifecycle.signal.SIGKILL)
        process.wait.assert_called_once_with(timeout=5)
        self.assertIsNone(tray.process)

    def test_user_environment_does_not_forward_proxy_or_ci_secrets(self) -> None:
        account = mock.Mock(pw_dir="/Users/runner", pw_name="runner")
        inherited = {
            "HTTPS_PROXY": "http://external-proxy.invalid",
            "GH_TOKEN": "secret",
            "TMPDIR": "/tmp/runner/",
            "LANG": "en_US.UTF-8",
        }
        with mock.patch.dict(os.environ, inherited, clear=True), mock.patch.object(
            lifecycle.pwd,
            "getpwuid",
            return_value=account,
        ):
            environment, home = lifecycle._user_environment(501)

        self.assertEqual(home, Path("/Users/runner"))
        self.assertNotIn("HTTPS_PROXY", environment)
        self.assertNotIn("GH_TOKEN", environment)
        self.assertEqual(environment["HOME"], "/Users/runner")
        self.assertEqual(environment["TMPDIR"], "/tmp/runner/")

    def test_https_probe_is_fresh_non_proxy_ipv4_client(self) -> None:
        command = lifecycle._https_probe_command("After Tray Crash")

        self.assertEqual(command[0], "/usr/bin/curl")
        self.assertIn("--ipv4", command)
        self.assertIn("--http1.1", command)
        self.assertEqual(command[command.index("--noproxy") + 1], "*")
        self.assertEqual(
            command[-1],
            "https://github.com/robots.txt?slipstream-lifecycle=after-tray-crash",
        )

    def test_chrome_probe_uses_a_clean_profile_and_tcp_without_proxy(self) -> None:
        executable = Path(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        )
        profile = Path("/tmp/slipstream-chrome-test")
        command = lifecycle._chrome_probe_command(
            executable,
            profile,
            "After Tray Crash",
        )

        self.assertEqual(command[0], str(executable))
        self.assertIn("--headless", command)
        self.assertIn("--disable-quic", command)
        self.assertIn("--no-proxy-server", command)
        self.assertIn(f"--user-data-dir={profile}", command)
        self.assertIn(f"--timeout={lifecycle.CHROME_PAGE_TIMEOUT_MS}", command)
        self.assertEqual(
            command[-1],
            "https://github.com/robots.txt?slipstream-chrome=after-tray-crash",
        )

    def test_run_chrome_probe_drops_privileges_and_removes_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "Google Chrome"
            executable.write_bytes(b"chrome")
            executable.chmod(0o755)
            completed = lifecycle.ChromeCapture(
                loaded=True,
                timed_out=False,
                returncode=0,
                stdout=(
                    lifecycle.CHROME_PROBE_MARKER
                    + b"x" * lifecycle.CHROME_PROBE_MIN_BYTES
                ),
                stderr=b"",
            )

            observed_profile_mode = None

            def run_probe(command, **_kwargs):
                nonlocal observed_profile_mode
                profile_argument = next(
                    argument
                    for argument in command
                    if argument.startswith("--user-data-dir=")
                )
                profile = Path(profile_argument.split("=", 1)[1])
                observed_profile_mode = profile.stat().st_mode & 0o777
                return completed

            with mock.patch.object(
                lifecycle,
                "_user_environment",
                return_value=({"HOME": tmp}, Path(tmp)),
            ), mock.patch.object(lifecycle.os, "chown") as chown, mock.patch.object(
                lifecycle,
                "_capture_chrome_output",
                side_effect=run_probe,
            ) as run:
                size = lifecycle._run_chrome_probe(
                    501,
                    20,
                    "After Tray Crash",
                    executable,
                )

        self.assertEqual(size, len(completed.stdout))
        self.assertEqual(observed_profile_mode, 0o700)
        chown.assert_called_once()
        command = run.call_args.args[0]
        profile_argument = next(
            argument for argument in command if argument.startswith("--user-data-dir=")
        )
        profile = Path(profile_argument.split("=", 1)[1])
        self.assertFalse(profile.exists())
        self.assertEqual(run.call_args.kwargs["uid"], 501)
        self.assertEqual(run.call_args.kwargs["gid"], 20)

    def test_chrome_spawn_drops_large_directory_group_list_before_exec(self) -> None:
        payload = lifecycle.CHROME_PROBE_MARKER + b"x" * lifecycle.CHROME_PROBE_MIN_BYTES
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "Chrome"
            executable.write_bytes(b"fixture")
            executable.chmod(0o755)
            process = mock.Mock(pid=4242)
            process.poll.return_value = 0
            process.returncode = 0
            def spawn(_command, **kwargs):
                # CPython's Darwin fork_exec rejects this before creating a child.
                if len(kwargs.get("extra_groups", ())) > 16:
                    raise ValueError("too many extra_groups")
                kwargs["stdout"].write(payload)
                kwargs["stdout"].flush()
                return process
            with mock.patch.object(lifecycle, "_user_environment", return_value=({}, Path(tmp))), \
                 mock.patch.object(lifecycle.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="runner")), \
                 mock.patch.object(lifecycle.os, "getgrouplist", return_value=[20, *range(100, 120)]) as groups, \
                 mock.patch.object(lifecycle.os, "chown"), \
                 mock.patch.object(lifecycle.os, "getpgid", return_value=4242), \
                 mock.patch.object(lifecycle, "_stop_owned_chrome_process_group") as stop, \
                 mock.patch.object(lifecycle.subprocess, "Popen", side_effect=spawn) as popen:
                self.assertEqual(lifecycle._run_chrome_probe(501, 20, "groups", executable), len(payload))
            self.assertEqual(popen.call_args.kwargs["user"], 501)
            self.assertEqual(popen.call_args.kwargs["group"], 20)
            self.assertEqual(popen.call_args.kwargs["extra_groups"], ())
            groups.assert_not_called()
            stop.assert_called_once_with(process, 4242, uid=501, gid=20)

    def test_run_chrome_probe_rejects_an_unavailable_executable(self) -> None:
        with self.assertRaisesRegex(lifecycle.LifecycleError, "unavailable"):
            lifecycle._run_chrome_probe(
                501,
                20,
                "missing",
                Path("/definitely/not/chrome"),
            )

    def test_run_chrome_probe_rejects_a_browser_error_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "Google Chrome"
            executable.write_bytes(b"chrome")
            executable.chmod(0o755)
            completed = lifecycle.ChromeCapture(
                loaded=False,
                timed_out=False,
                returncode=0,
                stdout=b"<html>ERR_CONNECTION_CLOSED</html>",
                stderr=b"",
            )
            with mock.patch.object(
                lifecycle,
                "_user_environment",
                return_value=({"HOME": tmp}, Path(tmp)),
            ), mock.patch.object(lifecycle.os, "chown"), mock.patch.object(
                lifecycle,
                "_capture_chrome_output",
                return_value=completed,
            ):
                with self.assertRaisesRegex(
                    lifecycle.LifecycleError,
                    "expected page",
                ):
                    lifecycle._run_chrome_probe(
                        501,
                        20,
                        "error-page",
                        executable,
                    )

    def test_composed_navigation_requires_styled_original_completion_and_cleanup(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "Chrome"
            executable.write_bytes(b"chrome")
            executable.chmod(0o755)
            fixture = mock.Mock()
            fixture.report.return_value = {
                "root_requests": 3,
                "ready_callbacks": 1,
            }
            capture = lifecycle.ChromeCapture(
                loaded=True,
                timed_out=False,
                returncode=0,
                stdout=lifecycle.composed.COMPOSED_READY_MARKER,
                stderr=b"",
            )
            with mock.patch.object(
                lifecycle,
                "_user_environment",
                return_value=(os.environ.copy(), Path(tmp)),
            ), mock.patch.object(
                lifecycle.os,
                "chown",
            ), mock.patch.object(
                lifecycle,
                "_capture_chrome_output",
                return_value=capture,
            ) as run, mock.patch.object(
                lifecycle.composed,
                "assert_worker_clean",
            ) as clean:
                report = lifecycle._run_composed_navigation(
                    fixture,
                    501,
                    20,
                    executable,
                )

        self.assertEqual(report["root_requests"], 3)
        self.assertEqual(report["extension"], "disabled")
        self.assertFalse(report["manual_reload"])
        self.assertIn("--disable-extensions", run.call_args.args[0])
        clean.assert_called_once_with(501)

    def test_active_worker_uninstall_waits_for_worker_and_cleans_both_chromes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "Chrome"
            executable.write_bytes(b"chrome")
            executable.chmod(0o755)
            fixture = mock.Mock()
            fixture.records = (
                {"channel": "original", "path": "/"},
                {"channel": "worker", "path": "/"},
            )
            target = mock.Mock(uninstall_command=("/test/slipstream", "--uninstall"))
            system = mock.Mock()
            runner = mock.Mock()
            worker_profile = Path(tmp) / (
                "slipstream-browser-probe-" + "a" * 32
            )

            def capture(*_args, completion_probe=None, **_kwargs):
                deadline = time.monotonic() + 1
                while not completion_probe() and time.monotonic() < deadline:
                    time.sleep(0.001)
                return lifecycle.ChromeCapture(
                    loaded=True,
                    timed_out=False,
                    returncode=0,
                    stdout=b"",
                    stderr=b"",
                )

            with mock.patch.object(
                lifecycle,
                "_user_environment",
                return_value=(os.environ.copy(), Path(tmp)),
            ), mock.patch.object(
                lifecycle.os,
                "chown",
            ), mock.patch.object(
                lifecycle,
                "_capture_chrome_output",
                side_effect=capture,
            ), mock.patch.object(
                lifecycle.composed,
                "assert_worker_active",
                return_value=(
                    {
                        "worker_processes": 1,
                        "worker_profiles": 1,
                        "worker_runtime_directories": 1,
                        "launchagent": "loaded",
                    },
                    (worker_profile,),
                ),
            ) as active, mock.patch.object(
                lifecycle.composed,
                "assert_worker_clean",
            ) as clean, mock.patch.object(
                lifecycle,
                "_wait_for_path",
            ), mock.patch.object(
                lifecycle,
                "_assert_clean_install_state",
            ):
                report = lifecycle._run_active_worker_uninstall(
                    fixture,
                    501,
                    20,
                    executable,
                    system,
                    target,
                    runner,
                )

        fixture.wait_for_second_root.assert_called_once_with()
        active.assert_called_once_with(501)
        system.run.assert_called_once_with(target.uninstall_command)
        clean.assert_called_once_with(501)
        self.assertEqual(report["root_channels_before_uninstall"], [
            "original",
            "worker",
        ])
        self.assertEqual(report["installed_state"], "absent")

    def test_chrome_capture_stops_after_expected_dom_without_waiting_for_exit(
        self,
    ) -> None:
        payload = lifecycle.CHROME_PROBE_MARKER.decode("ascii") + "x" * 64
        with tempfile.TemporaryDirectory() as tmp:
            started = time.monotonic()
            result = lifecycle._capture_chrome_output(
                (
                    sys.executable,
                    "-c",
                    f"import time; print({payload!r}, flush=True); time.sleep(30)",
                ),
                cwd=Path(tmp),
                environment=os.environ.copy(),
                uid=None,
                gid=None,
                timeout=3,
            )

        self.assertTrue(result.loaded)
        self.assertFalse(result.timed_out)
        self.assertIn(lifecycle.CHROME_PROBE_MARKER, result.stdout)
        self.assertLess(time.monotonic() - started, 3)

    def test_chrome_capture_stops_after_external_ready_callback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            started = time.monotonic()
            result = lifecycle._capture_chrome_output(
                (
                    sys.executable,
                    "-c",
                    "import time; time.sleep(30)",
                ),
                cwd=Path(tmp),
                environment=os.environ.copy(),
                uid=None,
                gid=None,
                timeout=3,
                completion_probe=lambda: True,
            )

        self.assertTrue(result.loaded)
        self.assertFalse(result.timed_out)
        self.assertLess(time.monotonic() - started, 3)

    def test_chrome_capture_timeout_keeps_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = lifecycle._capture_chrome_output(
                (
                    sys.executable,
                    "-c",
                    "import sys, time; "
                    "print('capture diagnostic', file=sys.stderr, flush=True); "
                    "time.sleep(30)",
                ),
                cwd=Path(tmp),
                environment=os.environ.copy(),
                uid=None,
                gid=None,
                timeout=0.2,
            )

        self.assertFalse(result.loaded)
        self.assertTrue(result.timed_out)
        self.assertIn(b"capture diagnostic", result.stderr)

    def test_chrome_spawn_permission_error_names_the_operation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            lifecycle.subprocess,
            "Popen",
            side_effect=PermissionError(1, "Operation not permitted"),
        ):
            with self.assertRaisesRegex(
                lifecycle.LifecycleError,
                "Chrome operation spawn failed: PermissionError",
            ):
                lifecycle._capture_chrome_output(
                    ("/usr/bin/false",),
                    cwd=Path(tmp),
                    environment=os.environ.copy(),
                    uid=None,
                    gid=None,
                )

    def test_chrome_group_signal_permission_error_names_the_signal(self) -> None:
        process = mock.Mock(pid=4242)
        with mock.patch.object(
            lifecycle,
            "_chrome_process_group_members",
            return_value=(
                lifecycle.ChromeProcessGroupMember(
                    pid=4242,
                    uid=501,
                    state="S",
                    executable="/Applications/Google Chrome",
                ),
            ),
        ), mock.patch.object(
            lifecycle.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(
                (),
                lifecycle.CHROME_SIGNAL_PERMISSION_EXIT,
                b"",
                b"Operation not permitted",
            ),
        ):
            with self.assertRaisesRegex(
                lifecycle.LifecycleError,
                "Chrome operation process-group-term failed: PermissionError",
            ):
                lifecycle._stop_owned_chrome_process_group(
                    process,
                    4242,
                    uid=501,
                    gid=20,
                )

    def test_chrome_group_members_are_filtered_by_exact_pgid(self) -> None:
        output = b"""\
  4242  4242  501 S /Applications/Google Chrome
  4243  4242  501 S /Applications/Google Chrome Helper
  4244  4242    0 S /System/Library/XPCServices/protected
  5000  5000  501 S /usr/bin/unrelated
"""
        with mock.patch.object(
            lifecycle.subprocess,
            "run",
            return_value=subprocess.CompletedProcess((), 0, output, b""),
        ):
            members = lifecycle._chrome_process_group_members(4242)

        self.assertEqual(tuple(member.pid for member in members), (4242, 4243, 4244))
        self.assertEqual(tuple(member.uid for member in members), (501, 501, 0))

    def test_chrome_group_signal_runs_as_the_browser_user(self) -> None:
        completed = subprocess.CompletedProcess((), 0, b"", b"")
        members = (
            lifecycle.ChromeProcessGroupMember(4242, 501, "S", "Chrome"),
            lifecycle.ChromeProcessGroupMember(4243, 501, "S", "Chrome Helper"),
            lifecycle.ChromeProcessGroupMember(4244, 0, "S", "system XPC"),
        )
        with mock.patch.object(
            lifecycle,
            "_chrome_process_group_members",
            return_value=members,
        ), mock.patch.object(
            lifecycle.subprocess,
            "run",
            return_value=completed,
        ) as run:
            signalled = lifecycle._signal_owned_chrome_processes(
                4242,
                signal.SIGTERM,
                uid=501,
                gid=20,
            )

        self.assertTrue(signalled)
        self.assertEqual(run.call_args.kwargs["user"], 501)
        self.assertEqual(run.call_args.kwargs["group"], 20)
        self.assertEqual(run.call_args.kwargs["extra_groups"], ())
        command = run.call_args.args[0]
        self.assertEqual(command[0:2], (sys.executable, "-I"))
        self.assertEqual(
            command[-4:],
            ("4242", str(signal.SIGTERM), "4242", "4243"),
        )
        self.assertNotIn("4244", command[4:])

    def test_chrome_group_signal_treats_no_owned_members_as_stopped(self) -> None:
        with mock.patch.object(
            lifecycle,
            "_chrome_process_group_members",
            return_value=(
                lifecycle.ChromeProcessGroupMember(4244, 0, "S", "system XPC"),
            ),
        ), mock.patch.object(lifecycle.subprocess, "run") as run:
            self.assertFalse(
                lifecycle._signal_owned_chrome_processes(
                    4242,
                    signal.SIGKILL,
                    uid=501,
                    gid=20,
                )
            )
        run.assert_not_called()

    def test_safaridriver_url_accepts_only_explicit_ipv4_loopback(self) -> None:
        self.assertEqual(
            lifecycle._validated_safaridriver_url("http://127.0.0.1:19445"),
            "http://127.0.0.1:19445",
        )
        for value in (
            "https://127.0.0.1:19445",
            "http://localhost:19445",
            "http://127.0.0.1:19445/status",
            "http://user@127.0.0.1:19445",
            "http://192.0.2.1:19445",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
        ):
            with self.subTest(value=value), self.assertRaises(
                lifecycle.LifecycleError
            ):
                lifecycle._validated_safaridriver_url(value)

    def test_webdriver_request_sends_bounded_json(self) -> None:
        response = mock.Mock(status=200)
        response.read.return_value = b'{"value":{"ready":true}}'
        connection = mock.Mock()
        connection.getresponse.return_value = response
        with mock.patch.object(
            lifecycle.http.client,
            "HTTPConnection",
            return_value=connection,
        ) as http_connection:
            result = lifecycle._webdriver_request(
                "http://127.0.0.1:19445",
                "POST",
                "/session",
                {"capabilities": {"alwaysMatch": {"browserName": "safari"}}},
            )

        self.assertTrue(result["value"]["ready"])
        http_connection.assert_called_once_with(
            "127.0.0.1",
            19445,
            timeout=lifecycle.SAFARI_COMMAND_TIMEOUT,
        )
        request = connection.request.call_args
        self.assertEqual(request.args[:2], ("POST", "/session"))
        self.assertEqual(
            json.loads(request.kwargs["body"]),
            {"capabilities": {"alwaysMatch": {"browserName": "safari"}}},
        )
        connection.close.assert_called_once()

    def test_webdriver_startup_failure_retains_allowlisted_http_metadata(self) -> None:
        response = mock.Mock(status=500)
        response.read.return_value = json.dumps({"value": {
            "error": "session not created", "message": "private-token https://secret/"
        }}).encode()
        connection = mock.Mock()
        connection.getresponse.return_value = response
        with mock.patch.object(lifecycle.http.client, "HTTPConnection", return_value=connection):
            with self.assertRaises(lifecycle.LifecycleError) as caught:
                lifecycle._webdriver_request("http://127.0.0.1:19445", "POST", "/session", {})
        self.assertEqual(getattr(caught.exception, "http_status", None), 500)
        self.assertEqual(getattr(caught.exception, "webdriver_error", None), "session not created")
        connection.close.assert_called_once()

    def test_webdriver_failure_metadata_excludes_response_content(self) -> None:
        cases = (
            (500, b'{"value":{"error":"session not created","message":"private-token https://secret/"}}', "session not created", "WebDriverRequestError"),
            (500, b'{"value":{"error":"private-token","message":"secret"}}', None, "WebDriverRequestError"),
            (500, b'{"value":{"error":["private-token"]}}', None, "WebDriverRequestError"),
            (503, b'private-token https://secret/', None, "WebDriverRequestError"),
            (200, b'private-token https://secret/', None, "JSONDecodeError"),
            (200, b'["private-token"]', None, "WebDriverRequestError"),
            (200, b'{"value":{"error":"invalid argument","message":"private-token"}}', "invalid argument", "WebDriverRequestError"),
        )
        for status, body, code, exception_class in cases:
            with self.subTest(status=status, code=code, exception_class=exception_class):
                response = mock.Mock(status=status)
                response.read.return_value = body
                connection = mock.Mock()
                connection.getresponse.return_value = response
                with mock.patch.object(lifecycle.http.client, "HTTPConnection", return_value=connection):
                    with self.assertRaises(lifecycle.LifecycleError) as caught:
                        lifecycle._webdriver_request("http://127.0.0.1:19445", "POST", "/session", {})
                details = lifecycle.webdriver_failure_details(caught.exception)
                self.assertEqual(details, {"exception_class": exception_class, "http_status": status, "webdriver_error": code})
                self.assertNotIn("private-token", json.dumps(details))
                connection.close.assert_called_once()

    def test_webdriver_timeout_metadata_preserves_default_deadline(self) -> None:
        connection = mock.Mock()
        connection.getresponse.side_effect = TimeoutError("private-token")
        with mock.patch.object(lifecycle.http.client, "HTTPConnection", return_value=connection) as factory:
            with self.assertRaises(lifecycle.LifecycleError) as caught:
                lifecycle._webdriver_request("http://127.0.0.1:19445", "POST", "/session", {})
        factory.assert_called_once_with("127.0.0.1", 19445, timeout=30)
        self.assertEqual(lifecycle.webdriver_failure_details(caught.exception), {
            "exception_class": "TimeoutError", "http_status": None, "webdriver_error": None,
        })
        connection.close.assert_called_once()

    def test_webdriver_metadata_revalidates_mutated_or_unknown_values(self) -> None:
        error = lifecycle.WebDriverRequestError("private-token", http_status=500, webdriver_error="unknown error")
        error.http_status = True
        error.webdriver_error = "private-token"
        self.assertEqual(lifecycle.webdriver_failure_details(error), {
            "exception_class": "WebDriverRequestError", "http_status": None, "webdriver_error": None,
        })
        private_class = type("private_token", (RuntimeError,), {})
        self.assertEqual(lifecycle.webdriver_failure_details(private_class("secret"))["exception_class"], "Exception")

    def test_safari_absence_requires_known_terminal_identity_or_no_candidate(self) -> None:
        for identity in (None, (502, "S", "/foreign/Safari"), (501, "S", str(lifecycle.SAFARI_EXECUTABLE))):
            with (
                self.subTest(identity=identity),
                mock.patch.object(lifecycle.Path, "is_file", return_value=True),
                mock.patch.object(lifecycle.os, "access", return_value=True),
                mock.patch.object(lifecycle, "_safari_pid_candidates", return_value=(321,)),
                mock.patch.object(lifecycle, "_safari_process_identity_for_pid", return_value=identity),
                mock.patch.object(lifecycle.os, "kill") as kill,
            ):
                with self.assertRaisesRegex(lifecycle.LifecycleError, "absence is not verified"):
                    lifecycle._assert_no_safari_process(501, "case")
                kill.assert_not_called()

    def test_safari_absence_accepts_empty_or_known_terminal_snapshot(self) -> None:
        for pids, identity in (((), None), ((321,), (501, "Z", str(lifecycle.SAFARI_EXECUTABLE)))):
            with (
                self.subTest(pids=pids),
                mock.patch.object(lifecycle.Path, "is_file", return_value=True),
                mock.patch.object(lifecycle.os, "access", return_value=True),
                mock.patch.object(lifecycle, "_safari_pid_candidates", return_value=pids),
                mock.patch.object(lifecycle, "_safari_process_identity_for_pid", return_value=identity),
                mock.patch.object(lifecycle.os, "kill") as kill,
            ):
                lifecycle._assert_no_safari_process(501, "case")
                kill.assert_not_called()

    def test_safari_absence_allows_exit_race_only_with_fresh_empty_snapshot(self) -> None:
        for fresh in ((), (654,), lifecycle.LifecycleError("private inspection failure")):
            with (
                self.subTest(fresh=fresh),
                mock.patch.object(lifecycle.Path, "is_file", return_value=True),
                mock.patch.object(lifecycle.os, "access", return_value=True),
                mock.patch.object(lifecycle, "_safari_pid_candidates", side_effect=[(321,), fresh]) as inspect,
                mock.patch.object(lifecycle, "_safari_process_identity_for_pid", return_value=None),
                mock.patch.object(lifecycle.os, "kill") as kill,
            ):
                if fresh == ():
                    lifecycle._assert_no_safari_process(501, "case")
                else:
                    with self.assertRaises(lifecycle.LifecycleError):
                        lifecycle._assert_no_safari_process(501, "case")
                self.assertEqual(inspect.call_count, 2)
                kill.assert_not_called()

    def test_safari_probe_uses_and_deletes_an_isolated_session(self) -> None:
        calls = []

        def webdriver(base_url, method, path, payload=None, **_kwargs):
            calls.append((base_url, method, path, payload))
            if (method, path) == ("POST", "/session"):
                return {"value": {"sessionId": "session/one"}}
            if method == "GET" and path.endswith("/source"):
                return {
                    "value": lifecycle.SAFARI_PROBE_MARKER
                    + "x" * lifecycle.SAFARI_PROBE_MIN_BYTES
                }
            if method == "POST" and path.endswith("/execute/sync"):
                return {"value": "h2"}
            return {"value": None}

        with mock.patch.object(
            lifecycle,
            "_webdriver_request",
            side_effect=webdriver,
        ), mock.patch.object(
            lifecycle,
            "_assert_no_safari_process",
        ) as assert_fresh, mock.patch.object(
            lifecycle,
            "_wait_for_safari_process",
            return_value=4242,
        ) as wait_for_process, mock.patch.object(
            lifecycle,
            "_stop_owned_safari_process",
        ) as stop_process:
            size = lifecycle._run_safari_probe(
                "http://127.0.0.1:19445",
                "After Tray Crash",
                501,
            )

        self.assertGreaterEqual(size, lifecycle.SAFARI_PROBE_MIN_BYTES)
        self.assertEqual(
            assert_fresh.call_args_list,
            [
                mock.call(501, "After Tray Crash"),
                mock.call(501, "After Tray Crash cleanup"),
            ],
        )
        wait_for_process.assert_called_once_with(501, "After Tray Crash")
        stop_process.assert_called_once_with(4242, 501, "After Tray Crash")
        self.assertEqual(calls[0][1:3], ("POST", "/session"))
        self.assertIn(
            (
                "http://127.0.0.1:19445",
                "POST",
                "/session/session%2Fone/url",
                {
                    "url": "https://github.com/robots.txt?slipstream-safari=after-tray-crash"
                },
            ),
            calls,
        )
        self.assertEqual(
            calls[-1][1:3],
            ("DELETE", "/session/session%2Fone"),
        )
        self.assertTrue(
            any(
                method == "POST" and path.endswith("/execute/sync")
                for _base_url, method, path, _payload in calls
            )
        )

    def test_safari_probe_deletes_session_after_navigation_failure(self) -> None:
        calls = []

        def webdriver(_base_url, method, path, _payload=None, **_kwargs):
            calls.append((method, path))
            if (method, path) == ("POST", "/session"):
                return {"value": {"sessionId": "session-one"}}
            if method == "POST" and path.endswith("/url"):
                raise lifecycle.LifecycleError("navigation failed")
            return {"value": None}

        with mock.patch.object(
            lifecycle,
            "_webdriver_request",
            side_effect=webdriver,
        ), mock.patch.object(
            lifecycle,
            "_assert_no_safari_process",
        ), mock.patch.object(
            lifecycle,
            "_wait_for_safari_process",
            return_value=4242,
        ), mock.patch.object(
            lifecycle,
            "_stop_owned_safari_process",
        ) as stop_process, self.assertRaisesRegex(
            lifecycle.LifecycleError,
            "navigation failed",
        ):
            lifecycle._run_safari_probe(
                "http://127.0.0.1:19445",
                "failure",
                501,
            )

        self.assertEqual(calls[-1], ("DELETE", "/session/session-one"))
        stop_process.assert_called_once_with(4242, 501, "failure")

    def test_safari_probe_rejects_non_tcp_navigation(self) -> None:
        def webdriver(_base_url, method, path, _payload=None, **_kwargs):
            if (method, path) == ("POST", "/session"):
                return {"value": {"sessionId": "session-one"}}
            if method == "GET" and path.endswith("/source"):
                return {
                    "value": lifecycle.SAFARI_PROBE_MARKER
                    + "x" * lifecycle.SAFARI_PROBE_MIN_BYTES
                }
            if method == "POST" and path.endswith("/execute/sync"):
                return {"value": "h3"}
            return {"value": None}

        with mock.patch.object(
            lifecycle,
            "_webdriver_request",
            side_effect=webdriver,
        ), mock.patch.object(
            lifecycle,
            "_assert_no_safari_process",
        ), mock.patch.object(
            lifecycle,
            "_wait_for_safari_process",
            return_value=4242,
        ), mock.patch.object(
            lifecycle,
            "_stop_owned_safari_process",
        ), self.assertRaisesRegex(
            lifecycle.LifecycleError,
            "did not prove a TCP route",
        ):
            lifecycle._run_safari_probe(
                "http://127.0.0.1:19445",
                "h3",
                501,
            )

    def test_safari_process_identity_requires_exact_uid_and_executable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "Safari"
            executable.write_text("#!/bin/sh\n")
            executable.chmod(0o755)
            with mock.patch.object(
                lifecycle,
                "SAFARI_EXECUTABLE",
                executable,
            ), mock.patch.object(
                lifecycle,
                "_safari_pid_candidates",
                return_value=(4242,),
            ), mock.patch.object(
                lifecycle,
                "_safari_process_identity_for_pid",
                return_value=(501, "S", str(executable)),
            ):
                self.assertEqual(lifecycle._owned_safari_pids(501), (4242,))

            with mock.patch.object(
                lifecycle,
                "SAFARI_EXECUTABLE",
                executable,
            ), mock.patch.object(
                lifecycle,
                "_safari_pid_candidates",
                return_value=(4242,),
            ), mock.patch.object(
                lifecycle,
                "_safari_process_identity_for_pid",
                return_value=(502, "S", str(executable)),
            ), self.assertRaisesRegex(
                lifecycle.LifecycleError,
                "unexpected identities",
            ):
                lifecycle._owned_safari_pids(501)

    def test_safari_zombie_is_already_stopped_without_signalling(self) -> None:
        identity = (501, "Z+", "(Safari)")
        with mock.patch.object(
            lifecycle,
            "_safari_process_identity_for_pid",
            return_value=identity,
        ), mock.patch.object(lifecycle.os, "kill") as kill:
            self.assertFalse(lifecycle._safari_pid_is_owned(4242, 501))
            lifecycle._stop_owned_safari_process(4242, 501, "cleanup")

        kill.assert_not_called()

    def test_safari_exiting_is_already_stopped_without_signalling(self) -> None:
        identity = (501, "?E", "(Safari)")
        with mock.patch.object(
            lifecycle,
            "_safari_process_identity_for_pid",
            return_value=identity,
        ), mock.patch.object(lifecycle.os, "kill") as kill:
            self.assertFalse(lifecycle._safari_pid_is_owned(4242, 501))
            lifecycle._stop_owned_safari_process(4242, 501, "cleanup")

        kill.assert_not_called()

    def test_safari_identity_parser_preserves_zombie_state(self) -> None:
        completed = subprocess.CompletedProcess((), 0, " 501 Z+ (Safari)\n", "")
        with mock.patch.object(
            lifecycle.subprocess,
            "run",
            return_value=completed,
        ):
            self.assertEqual(
                lifecycle._safari_process_identity_for_pid(4242),
                (501, "Z+", "(Safari)"),
            )

    def test_safari_process_stop_signals_only_verified_pid(self) -> None:
        with mock.patch.object(
            lifecycle,
            "SAFARI_PROCESS_STOP_TIMEOUT",
            0,
        ), mock.patch.object(
            lifecycle,
            "_safari_pid_is_owned",
            side_effect=(True, False),
        ), mock.patch.object(lifecycle.os, "kill") as kill:
            lifecycle._stop_owned_safari_process(4242, 501, "after-tray-crash")

        kill.assert_called_once_with(4242, lifecycle.signal.SIGTERM)

    def test_private_raw_log_requires_regular_owner_only_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "slipstream.log"
            log.write_text("private\n")
            log.chmod(0o600)

            lifecycle._assert_private_raw_log(log, expected_uid=os.getuid())

            log.chmod(0o640)
            with self.assertRaisesRegex(lifecycle.LifecycleError, "not 0600"):
                lifecycle._assert_private_raw_log(log, expected_uid=os.getuid())

    def test_private_raw_log_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.write_text("not the log\n")
            log = Path(tmp) / "slipstream.log"
            log.symlink_to(target)

            with self.assertRaisesRegex(lifecycle.LifecycleError, "not a regular file"):
                lifecycle._assert_private_raw_log(log, expected_uid=os.getuid())

    def test_install_attestation_state_is_a_coherent_install_snapshot(self) -> None:
        evidence = {
            "launchd": {
                "label": "dev.slipstream.tproxy",
                "pid": 4242,
            },
            "listener": {
                "host": "127.0.0.1",
                "hosts": ["127.0.0.1", "::1"],
                "port": 1080,
            },
            "state": "dormant",
            "pf_active": False,
        }

        lifecycle._assert_install_attestation_runtime(
            evidence,
            {"state": "active", "pid": 4242},
        )

        evidence["listener"]["hosts"] = ["127.0.0.1"]
        with self.assertRaisesRegex(
            lifecycle.LifecycleError,
            "listener attestation mismatch",
        ):
            lifecycle._assert_install_attestation_runtime(
                evidence,
                {"state": "active", "pid": 4242},
            )
        evidence["listener"]["hosts"] = ["127.0.0.1", "::1"]

        evidence["pf_active"] = True
        with self.assertRaisesRegex(
            lifecycle.LifecycleError,
            "PF state mismatch",
        ):
            lifecycle._assert_install_attestation_runtime(
                evidence,
                {"state": "active", "pid": 4242},
            )

    def test_active_anchor_requires_both_ip_families(self) -> None:
        class Runner:
            ipv6 = True

            def run(self, *_args, **_kwargs):
                if _args[-1] == "-sn":
                    stdout = (
                        "rdr inet proto tcp to any port 443 "
                        "-> 127.0.0.1 port 1080\n"
                    )
                    if self.ipv6:
                        stdout += (
                            "rdr inet6 proto tcp to any port 443 "
                            "-> ::1 port 1080\n"
                        )
                else:
                    stdout = "route-to (lo0 127.0.0.1) inet port 443\n"
                    if self.ipv6:
                        stdout += "route-to (lo0 ::1) inet6 port 443\n"
                return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

        runner = Runner()
        lifecycle._assert_anchor_active(runner)
        runner.ipv6 = False
        with self.assertRaisesRegex(
            lifecycle.LifecycleError,
            "did not arm the production private anchor",
        ):
            lifecycle._assert_anchor_active(runner)

    def test_dry_run_never_executes_privileged_work(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            result = lifecycle.main(["--dry-run"])

        self.assertEqual(result, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["result"], "dry-run")
        self.assertEqual(report["target"], "script")
        self.assertFalse(report["workstation_allowed"])

        packaged = lifecycle.dry_run("packaged-app")
        self.assertIn("crash", packaged["packaged_tray"])
        self.assertIn("HTTPS client", packaged["https_client_probes"])
        self.assertIn("Chrome", packaged["chrome_probes"])
        self.assertIn("Safari", packaged["safari_probes"])
        self.assertIn("uninstall", packaged["active_worker_uninstall"])


if __name__ == "__main__":
    unittest.main()
