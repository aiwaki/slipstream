#!/usr/bin/env python3
"""Bind a release download and its original build to the completed main CI run."""

import argparse
from pathlib import Path
import re

import macos_update_notification_smoke as evidence


def _verified_assembly(repository, source_commit, run_id, qualification_attempt, *,
                    candidate_dir=None, artifact_id=None, fetch=None):
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
            or not re.fullmatch(r"[0-9a-f]{40}", source_commit)
            or any(type(value) is not int or value < 1 for value in (run_id, qualification_attempt))
            or (artifact_id is not None and (type(artifact_id) is not int or artifact_id < 1))):
        raise ValueError("invalid candidate coordinates")
    if fetch is None:
        fetch = evidence._fetch_producer_evidence
    base = f"repos/{repository}/actions/runs/{run_id}"

    def read(endpoint):
        return evidence.parse_producer_document(fetch(endpoint, 15), label="GitHub producer evidence")

    run = read(base)
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise ValueError("release qualification requires completed successful main CI")
    artifacts = read(f"{base}/artifacts?per_page=100")

    def assembly(attempt):
        return evidence.producer_job_artifact(
            repository=repository, source_commit=source_commit, candidate_run_id=run_id,
            producer_attempt=attempt, qualification_run_attempt=qualification_attempt, run=run,
            jobs_payload=read(f"{base}/attempts/{attempt}/jobs?per_page=100"),
            artifacts_payload=artifacts,
        )

    # GitHub includes successful jobs carried forward from earlier attempts in
    # the latest attempt's job list, with their original start/end timestamps.
    selected = assembly(qualification_attempt)
    if artifact_id is not None and selected.artifact_id != artifact_id:
        raise ValueError("downloaded artifact ID differs from the successful CI candidate")
    if candidate_dir is None:
        return selected
    original_attempt = evidence._candidate_producer_attempt(
        candidate_dir, repository=repository, source_commit=source_commit, candidate_run_id=run_id,
    )
    if original_attempt > qualification_attempt:
        raise ValueError("manifest claims a build after the qualifying CI attempt")
    if original_attempt == qualification_attempt:
        return selected
    original = assembly(original_attempt)
    if (original.artifact_id, original.artifact_digest) != (selected.artifact_id, selected.artifact_digest):
        raise ValueError("original and qualifying attempts refer to different artifacts")
    return original


def verified_producer(candidate_dir, repository, source_commit, run_id, qualification_attempt,
                      *, artifact_id=None, fetch=None):
    return _verified_assembly(repository, source_commit, run_id, qualification_attempt,
                           candidate_dir=candidate_dir, artifact_id=artifact_id, fetch=fetch).run_attempt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("select", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--repository", required=True)
        command.add_argument("--source-commit", required=True)
        command.add_argument("--run-id", type=int, required=True)
        command.add_argument("--qualification-attempt", type=int, required=True)
        if name == "verify":
            command.add_argument("--candidate-dir", type=Path, required=True)
            command.add_argument("--artifact-id", type=int, required=True)
    args = parser.parse_args()
    coordinates = (args.repository, args.source_commit, args.run_id, args.qualification_attempt)
    try:
        if args.command == "select":
            print(_verified_assembly(*coordinates).artifact_id)
        else:
            print(verified_producer(args.candidate_dir, *coordinates, artifact_id=args.artifact_id))
    except (OSError, ValueError, evidence.NotificationQualificationError) as exc:
        parser.exit(1, f"candidate producer verification failed: {exc}\n")


if __name__ == "__main__":
    main()
