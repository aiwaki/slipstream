"""The public .38 observer must start from the published .37 payload."""
from dataclasses import replace
from pathlib import Path
import shlex
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/public-update-preview38-qualification.yml"
sys.path.insert(0, str(ROOT / "scripts"))
import public_update_preview36_pair_smoke as engine
import public_update_preview36_menu_smoke as menu
import public_update_preview37_pair_smoke as historical
import public_update_preview38_pair_smoke as current
from verify_published_release import archival_release_name


def test_published_pair_and_workflow_bind_the_previous_release_as_old(capsys):
    profile = current.profile()
    previous = historical.profile()
    assert profile.pair["old"] == previous.pair["new"]
    assert profile.pair["old"] != previous.pair["old"]
    assert profile.releases["old"] == {**previous.releases["new"],
                                       "release_name": archival_release_name(previous.releases["new"]["release_name"])}
    assert (profile.releases["old"]["version"], profile.version) == ("0.1.9-preview.37", "0.1.9-preview.38")
    assert set((historical.PINS_FILE, current.PINS_FILE)) <= set(profile.harness_files)
    engine.require_public_pins(profile)
    workflow = WORKFLOW.read_text()
    for side in ("old", "new"):
        for env, key in (("RUN_ID", "run_id"), ("RUN_ATTEMPT", "run_attempt"),
                         ("SOURCE_SHA", "source_commit"), ("MANIFEST_SHA", "candidate_manifest_sha256")):
            assert f'      {side.upper()}_{env}: "{profile.pair[side][key]}"' in workflow
    assert f'          ref: "{profile.pair["new"]["source_commit"]}"' in workflow
    assert "public-preview38-update-" in workflow
    assert "steps.public_download.outputs.root_gate_run_id" in workflow
    assert current.main(["root-gate-outputs"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"root_gate_run_id={profile.root_gate[0]}", f"root_gate_attempt={profile.root_gate[1]}"]


@pytest.mark.parametrize("mode", ["commit", "kill-successor-before-ack"])
def test_workflow_invocations_match_the_public_cli(mode):
    workflow = WORKFLOW.read_text().replace("\\\n", " ")
    prefix = '"$RUNNER_TEMP/public-update-python/bin/python" scripts/public_update_preview38_pair_smoke.py'
    outputs, prepare, qualify = [line.strip()[len(prefix):].strip()
                                 for line in workflow.splitlines() if line.strip().startswith(prefix)]
    assert shlex.split(outputs) == ["root-gate-outputs", ">>", "$GITHUB_OUTPUT"]
    assert shlex.split(prepare) == [
        "prepare-public", "--repo", "$GITHUB_WORKSPACE/qualified-source",
        "--root", "$RUNNER_TEMP/public-update-pair", "--public-root", "$RUNNER_TEMP/public-releases",
        "--gh", "$(command -v gh)",
    ]
    run, attempt = current.profile().root_gate
    values = {"$CASE_MODE": mode, "$ROOT_GATE_RUN_ID": str(run), "$ROOT_GATE_ATTEMPT": str(attempt)}
    args = engine.parse_args([values.get(arg, arg) for arg in shlex.split(qualify)])
    assert (args.mode, args.root_gate_run_id, args.root_gate_attempt) == (mode, run, attempt)
    assert args.repo == Path("$GITHUB_WORKSPACE/qualified-source")
    assert args.pair_manifest == Path("$RUNNER_TEMP/public-update-pair/pair.json")
    assert args.public_root == Path("$RUNNER_TEMP/public-releases")
    assert args.output_dir == Path("$RUNNER_TEMP/public-update")


def test_older_menu_offer_is_rejected_by_the_current_observer():
    profile = current.profile()
    report = {"update_items": [{"title": "Install Slipstream 0.1.9-preview.37…", "enabled": True}]}
    assert menu.offer_visible(report, version=profile.releases["old"]["version"])
    assert not menu.offer_visible(report, version=profile.version)


@pytest.mark.parametrize("command", [[], ["prepare-public"], ["root-gate-outputs"]])
def test_unbound_publication_cannot_enter_native_work(command, monkeypatch):
    profile = current.profile()
    unbound = replace(profile, releases={**profile.releases, "new": {**profile.releases["new"], "release_id": None}})
    monkeypatch.setattr(current, "profile", lambda: unbound)
    monkeypatch.setattr(engine, "guard", lambda: pytest.fail("native operation attempted without public pins"))
    with pytest.raises(menu.Refused, match="PENDING published release ID: new"):
        current.main(command)
