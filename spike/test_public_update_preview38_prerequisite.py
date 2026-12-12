"""Exercise rollback admission without GitHub or native UI operations."""
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import verify_public_update_preview38_prerequisite as gate


@pytest.fixture
def receipt():
    env = dict(CASE_MODE="kill-successor-before-ack", GITHUB_RUN_ID="43", GITHUB_SHA="a" * 40,
               COMMIT_RUN_ID="42", COMMIT_ARTIFACT_SHA256="b" * 64)
    repo = dict(id=gate.REPO_ID, full_name=gate.REPO)
    observer = dict(event="workflow_dispatch", path=gate.WORKFLOW, workflow_id=123,
                    repository=repo, head_repository=repo, head_branch="main", head_sha=env["GITHUB_SHA"])
    success = dict(status="completed", conclusion="success", run_attempt=2)
    current = dict(observer, id=43, run_number=8, created_at="2026-12-13T12:00:00Z")
    previous = dict(observer, **success, id=42, run_number=7, updated_at="2026-12-13T11:59:59Z")
    job = dict(success, name="Public UI update (commit)", run_id=42, head_sha=env["GITHUB_SHA"])
    origin = dict(id=42, repository_id=repo["id"], head_repository_id=repo["id"],
                  head_sha=env["GITHUB_SHA"], head_branch="main")
    artifact = dict(id=18, name="public-update-commit-42-2", workflow_run=origin, size_in_bytes=80,
                    expired=False, digest="sha256:" + env["COMMIT_ARTIFACT_SHA256"])
    api = {"42": previous, "43": current, "42/attempts/2/jobs?per_page=100": dict(total_count=1, jobs=[job]),
           "42/artifacts?per_page=100": dict(total_count=1, artifacts=[artifact])}
    return env, api, job, artifact


def test_commit_without_pins_never_queries_github():
    env = dict(CASE_MODE="commit", COMMIT_RUN_ID="", COMMIT_ARTIFACT_SHA256="")
    gate.verify(env, pytest.fail)
    with pytest.raises(ValueError):
        gate.verify(dict(env, COMMIT_RUN_ID="42"), pytest.fail)


@pytest.mark.parametrize("field,value", [
    ("CASE_MODE", "rollback"), ("COMMIT_RUN_ID", ""), ("COMMIT_RUN_ID", "42/../43"),
    ("COMMIT_RUN_ID", "43"), ("COMMIT_ARTIFACT_SHA256", ""), ("COMMIT_ARTIFACT_SHA256", "A" * 64),
])
def test_invalid_inputs_rejected_before_api(receipt, field, value):
    env = receipt[0]
    env[field] = value
    with pytest.raises(ValueError):
        gate.verify(env, pytest.fail)


def test_exact_commit_and_attempt_required(receipt):
    env, api, _, artifact = receipt
    inventory = api["42/artifacts?per_page=100"]
    inventory["artifacts"].append(dict(artifact, name="public-update-commit-42-1"))
    inventory["total_count"] = 2
    gate.verify(env, api.__getitem__)
    inventory["artifacts"][1] = artifact
    with pytest.raises(ValueError, match="ambiguous"):
        gate.verify(env, api.__getitem__)


@pytest.mark.parametrize("where,field,value", [
    ("previous", "head_sha", "c" * 40), ("previous", "head_branch", "dev"),
    ("previous", "head_repository", dict(id=3, full_name=gate.REPO)), ("previous", "event", "push"),
    ("previous", "workflow_id", 666), ("previous", "path", "foreign.yml"),
    ("previous", "updated_at", "2026-12-13T12:00:01Z"), ("previous", "run_number", 9),
    ("previous", "conclusion", "failure"), ("current", "head_sha", "c" * 40),
    ("job", "name", "Public UI update (kill-successor-before-ack)"), ("job", "run_attempt", 1),
    ("job", "conclusion", "skipped"), ("inventory", "total_count", 2),
    ("artifact", "name", "public-update-commit-42-1"), ("artifact", "expired", True),
    ("artifact", "digest", "sha256:" + "b" * 63 + "c"), ("origin", "id", 1),
    ("origin", "repository_id", 444), ("origin", "head_sha", "c" * 40),
])
def test_wrong_or_ambiguous_evidence_refused(receipt, where, field, value):
    env, api, job, artifact = receipt
    targets = dict(previous=api["42"], current=api["43"], job=job, inventory=api["42/artifacts?per_page=100"],
                   artifact=artifact, origin=artifact["workflow_run"])
    targets[where][field] = value
    with pytest.raises(ValueError):
        gate.verify(env, api.__getitem__)


def test_gate_runs_before_ui_with_inputs_only_in_env():
    text = (ROOT / gate.WORKFLOW).read_text()
    command = "run: python3 scripts/verify_public_update_preview38_prerequisite.py"
    assert text.index("id: checkout") < text.index(command) < text.index("id: capability")
    for key in ("commit_run_id", "commit_artifact_sha256"):
        expression = "${{ inputs." + key + " }}"
        assert text.count(expression) == 1 and f"{key.upper()}: {expression}" in text
