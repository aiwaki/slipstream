"""Synthetic PowerShell startup reports only. No desktop, log or network access."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import build_observers
import compare_startups


# The marker names are the observer's wire format, independent of the reader.
MARKERS = """
FirstPaired FirstPairedOuter FirstUnverified FirstUnbound FirstDnsMiss FirstBothMiss
FirstOpenError FirstCancelled FirstControllerError Open OpenError Paired Gap PartialEof
EmptyEof Read Reset AckStall Upload InputError WriteError ShutdownError Timeout Delivery
Outer Unverified Unbound DnsMiss FastFailure Changed MarkerError
""".split()


def launch(hour, *, later=None, ready="READY"):
    prefix = f"2026-12-19 {hour:02d}:"
    baseline = ["GatewayFirstPaired", "GatewayOpen", "GatewayPaired"]
    progress = [
        f"Discord session {hour:016X}, cumulative markers.",
        f"Gateway sample 0 {prefix}00:00.250 baseline={','.join(baseline)}",
    ]
    if later:
        progress.append(f"Gateway sample 12 {prefix}00:12.250 firstSeen={later}")
    progress.append(f"Gateway sample 180 {prefix}03:00.250 firstSeen=-")
    for suffix in MARKERS:
        name = "Gateway" + suffix
        state = "observed" if name in baseline or name == later else "not observed"
        progress.append(f"{name}={state}")
    progress.extend(["UdpFlow10s=Idle", "UdpLatestPair=Unknown"])
    startup = dict(
        Outcome="SingleConnect", FirstReadiness=ready, SecondsToReadiness=3,
        ConnectsBeforeReadiness=1, ClosesBeforeReadiness=0, ClosesAfterReadiness=0,
        ConnectsAfterReadiness=0, AdditionalReadinessEvents=0,
        Timing=dict(ToFirstConnectSeconds=1, ClosedConnectionsSeconds=0,
                    BetweenAttemptsSeconds=0, FinalConnectionSeconds=2),
        Attempts=[dict(StartSeconds=1, EndSeconds=3, End=ready)],
    )
    return dict(Build=264, PayloadId="a" * 64, VerifiedFiles=12, From=prefix + "00:00", Through=prefix + "03:00",
                StartCovered=True, Startup=startup, Progress=progress)


class ObserverTests(unittest.TestCase):
    def test_build_paired_observers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in build_observers.FILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode("ascii"))
            scripts = build_observers.render(root, 264)
            self.assertIn("GatewayOpenError", scripts["observe264.ps1"])
            self.assertIn("-StartCovered", scripts["observe264.ps1"])
            self.assertIn("-IncludeAttempts", scripts["observe264.ps1"])
            self.assertNotIn("renderer_js.log", scripts["observe-call264.ps1"])
            def payload_id(script):
                return next(line for line in script.splitlines() if line.startswith("$PayloadId="))

            self.assertEqual(payload_id(scripts["observe264.ps1"]), payload_id(scripts["observe-call264.ps1"]))
            for name, body in scripts.items():
                (root / name).write_bytes(body.encode("ascii"))
            path = root / build_observers.FILES[-1]
            path.write_bytes(b"replacement")
            changed = build_observers.render(root, 264)
            self.assertNotEqual(payload_id(scripts["observe264.ps1"]), payload_id(changed["observe264.ps1"]))
            path.unlink()
            with self.assertRaises(ValueError):
                build_observers.render(root, 264)

            # Parse both files, then load only the two pure event filters.
            # Never run the parts that inspect an actual desktop.
            check = root / "check.ps1"
            check.write_text(r"""
$ErrorActionPreference = 'Stop'
foreach ($file in 'observe264.ps1','observe-call264.ps1') {
    $errors = $null
    $tree = [System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $file), [ref]$null, [ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    if ($file -ne 'observe264.ps1') { continue }
    foreach ($fn in $tree.FindAll({param($item)
        $item -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $item.Name -in 'Select-ProjectEvent','Measure-LaunchWindow'
    }, $true)) {
        . ([scriptblock]::Create($fn.Extent.Text))
    }
}
$start = '2026-12-19 10:00:00'
$stop = '2026-12-19 10:03:00'
$log = @(
    '2026-12-19 09:59:59 [App] started'
    '2026-12-19 10:00:04 [GatewaySocket] [CONNECTED]'
    '2026-12-19 10:00:55 [GatewaySocket] [CLOSED]'
    '2026-12-19 10:00:57 [GatewaySocket] [CONNECTED]'
    '2026-12-19 10:00:57 [GatewaySocket] [READY]'
)
foreach ($offset in 0,3) {
    $covered = $false
    $events = $log[$offset..4] | Select-ProjectEvent -FromLocal $start -ThroughLocal $stop -StartCovered ([ref]$covered)
    $result = $events | Measure-LaunchWindow -FromLocal $start -ThroughLocal $stop -IncludeAttempts
    if ($covered -ne ($offset -eq 0)) {throw 'Wrong launch coverage.'}
    if ($result.Attempts[-1].End -ne 'READY') {throw 'Missing readiness.'}
    if (!$offset -and $result.Attempts[0].EndSeconds -ne 55) {throw 'Missing first closure.'}
}
""", encoding="ascii")
            for name in ("powershell", "pwsh"):
                if shell := shutil.which(name):
                    with self.subTest(shell=name):
                        subprocess.run([shell, "-NoProfile", "-NonInteractive", "-File", str(check)],
                                       check=True, timeout=30)


class CompareStartupsTests(unittest.TestCase):
    def compare(self, middle, expected_exit):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for index, row in enumerate((launch(1), middle, launch(3))):
                path = Path(folder) / f"{index}.json"
                path.write_text(json.dumps(row), encoding="utf-8-sig")
                paths.append(str(path))
            with redirect_stdout(output):
                self.assertEqual(compare_startups.main(paths), expected_exit)
        return output.getvalue()

    def test_three_distinct_launches(self):
        result = json.loads(self.compare(launch(2), 0))
        self.assertEqual(result["clean"], 3)
        for row in result["launches"]:
            self.assertTrue(row["clean_start"])
            self.assertEqual(row["first_seen_seconds"], {})
            self.assertIn("GatewayFirstPaired", row["baseline"])

    def test_two_failures_before_readiness(self):
        # Same intervals as the synthetic replay in test_system_smoke.ps1.
        row = launch(2, later="GatewayChanged")
        row["Startup"].update(
            Outcome="Recovered", SecondsToReadiness=72, ConnectsBeforeReadiness=3,
            ClosesBeforeReadiness=2, ClosesAfterReadiness=1,
            Timing=dict(ToFirstConnectSeconds=4, ClosedConnectionsSeconds=57,
                        BetweenAttemptsSeconds=11, FinalConnectionSeconds=0),
            Attempts=[dict(StartSeconds=4, EndSeconds=55, End="CLOSED"),
                      dict(StartSeconds=57, EndSeconds=63, End="CLOSED"),
                      dict(StartSeconds=72, EndSeconds=72, End="READY")],
        )
        result = json.loads(self.compare(row, 1))["launches"][1]
        self.assertEqual(result["seconds_to_ready"], 72)
        self.assertEqual([a["seconds"] for a in result["attempts"]], [51, 6, 0])
        self.assertEqual(result["closed_seconds"], 57)
        self.assertEqual(result["closed_after"], 1)
        self.assertTrue(result["strategy_switch"])

    def test_uncovered_start_is_incomplete_even_with_ready(self):
        row = launch(2)
        row["StartCovered"] = False
        result = json.loads(self.compare(row, 2))
        self.assertEqual(result["clean"], 2)
        self.assertFalse(result["launches"][1]["start_covered"])

    def test_later_open_failure_does_not_replace_first_verdict(self):
        result = json.loads(self.compare(launch(2, later="GatewayOpenError"), 1))["launches"][1]
        self.assertEqual(result["first"], "GatewayFirstPaired")
        self.assertEqual(result["other_gateway_markers"], ["GatewayOpenError"])
        self.assertEqual(result["first_seen_seconds"], {"GatewayOpenError": 12.25})
        self.assertFalse(result["clean_start"])

    def test_resumed_is_not_a_clean_launch(self):
        result = json.loads(self.compare(launch(2, ready="RESUMED"), 1))
        self.assertEqual(result["clean"], 2)

    def test_require_the_same_payload_for_all_launches(self):
        row = launch(2)
        row["PayloadId"] = "b" * 64
        self.assertIn("Incomplete evidence", self.compare(row, 2))

    def test_reject_ambiguous_or_unrelated_ready(self):
        row = launch(2)
        row["Startup"].update(SecondsToReadiness=0, Attempts=[dict(StartSeconds=0, EndSeconds=0, End="READY")])
        row["Startup"]["Timing"].update(ToFirstConnectSeconds=0, FinalConnectionSeconds=0)
        self.assertEqual(json.loads(self.compare(row, 2))["clean"], 2)

        row = launch(2)
        row["Progress"][1:3] = [
            "Gateway sample 0 2026-12-19 02:00:10.000 baseline=-",
            "Gateway sample 12 2026-12-19 02:00:22.000 firstSeen=GatewayOpen,GatewayPaired,GatewayFirstPaired",
            "Gateway sample 180 2026-12-19 02:03:10.000 firstSeen=-",
        ]
        row["Through"] = "2026-12-19 02:03:10"
        self.assertEqual(json.loads(self.compare(row, 2))["clean"], 2)
        # A long scheduler pause is different. No sample between start and READY.
        row["Progress"][1] = "Gateway sample 0 2026-12-19 02:00:00.000 baseline=-"
        row["Progress"][2] = row["Progress"][2].replace("sample 12", "sample 1").replace("22.000", "07.000")
        self.assertEqual(json.loads(self.compare(row, 0))["clean"], 3)

    def test_invalid_reports_are_rejected_without_echoing_input(self):
        for case in ("session", "timing", "watch", "snapshot", "coverage"):
            with self.subTest(case=case):
                row = launch(2)
                if case == "session":
                    row["Progress"][0] = launch(1)["Progress"][0]
                elif case == "timing":
                    row["Startup"]["Attempts"][0]["StartSeconds"] = 2
                elif case == "watch":
                    del row["Progress"][2]
                elif case == "snapshot":
                    row["Progress"].remove("GatewayOpenError=not observed")
                    row["Progress"].append("GatewayOpenError=observed")
                else:
                    row["StartCovered"] = "synthetic-invalid-value"
                output = self.compare(row, 2)
                self.assertIn("Incomplete evidence", output)
                self.assertNotIn("synthetic-invalid-value", output)


if __name__ == "__main__":
    unittest.main()
