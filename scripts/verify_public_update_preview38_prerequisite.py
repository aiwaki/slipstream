"""Bind a rollback to the commit report already accepted by the offline verifier."""
from datetime import datetime
import json
import os
import re
import subprocess


REPO = "aiwaki/slipstream"
REPO_ID = 1287364191
WORKFLOW = ".github/workflows/public-update-preview38-qualification.yml"


def api(path):
    return json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{REPO}/actions/runs/{path}"], timeout=30))


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify(env, get=api):
    mode, prior, digest = env["CASE_MODE"], env["COMMIT_RUN_ID"], env["COMMIT_ARTIFACT_SHA256"]
    if mode == "commit":
        require(not prior and not digest, "commit must not specify a rollback prerequisite")
        return
    require(mode == "kill-successor-before-ack" and re.fullmatch(r"[1-9][0-9]{0,19}", prior)
            and re.fullmatch(r"[0-9a-f]{64}", digest), "rollback requires accepted commit run ID and artifact SHA-256")
    current, sha = env["GITHUB_RUN_ID"], env["GITHUB_SHA"]
    require(re.fullmatch(r"[1-9][0-9]{0,19}", current) and current != prior
            and re.fullmatch(r"[0-9a-f]{40}", sha), "invalid rollback run identity")

    def run(identifier):
        item = get(identifier)
        require((item["id"], item["event"], item["path"], item["head_branch"], item["head_sha"])
                == (int(identifier), "workflow_dispatch", WORKFLOW, "main", sha)
                and all((item[key]["full_name"], item[key]["id"]) == (REPO, REPO_ID)
                        for key in ("repository", "head_repository")), "wrong public observer identity")
        return item

    rollback, commit = run(current), run(prior)
    attempt = commit["run_attempt"]
    utc = "%Y-%m-%dT%H:%M:%SZ"
    require(type(attempt) is int and attempt > 0 and commit["workflow_id"] == rollback["workflow_id"]
            and commit["status"] == "completed" and commit["conclusion"] == "success"
            and commit["run_number"] < rollback["run_number"]
            and datetime.strptime(commit["updated_at"], utc) < datetime.strptime(rollback["created_at"], utc),
            "a successful earlier run of this workflow is required")
    jobs = get(f"{prior}/attempts/{attempt}/jobs?per_page=100")
    require(jobs["total_count"] == len(jobs["jobs"]) == 1, "unexpected commit job inventory")
    job = jobs["jobs"][0]
    require((job["run_id"], job["run_attempt"], job["head_sha"], job["name"], job["status"], job["conclusion"])
            == (int(prior), attempt, sha, "Public UI update (commit)", "completed", "success"),
            "wrong commit job or attempt")

    inventory = get(f"{prior}/artifacts?per_page=100")
    require(inventory["total_count"] == len(inventory["artifacts"]), "incomplete commit artifact inventory")
    name = f"public-update-commit-{prior}-{attempt}"
    matches = [a for a in inventory["artifacts"] if a["name"] == name]
    require(len(matches) == 1, "missing or ambiguous commit artifact")
    artifact = matches[0]
    origin = artifact["workflow_run"]
    require((origin["id"], origin["head_sha"], origin["head_branch"], origin["repository_id"], origin["head_repository_id"])
            == (int(prior), sha, "main", REPO_ID, REPO_ID) and artifact["expired"] is False
            and type(artifact["id"]) is int and artifact["id"] > 0 and 0 < artifact["size_in_bytes"] <= 2 * 1024**2
            and artifact["digest"] == "sha256:" + digest, "commit artifact differs from accepted receipt")
    print(f"Verified {name} artifact {artifact['id']} sha256:{digest}")


if __name__ == "__main__":
    verify(os.environ)
