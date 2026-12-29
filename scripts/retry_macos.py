"""Retry a Build matrix job only when GitHub failed to assign a macOS runner."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import re
import subprocess
from urllib.parse import quote, urlencode


REPOSITORY = "nwtgck/kakuji"
BUILDS = "actions/workflows/build.yml/runs"
MAC_JOB = "Build kakuji-macos-arm64"
ACQUISITION_FAILURE = "The job was not acquired by Runner of type hosted even after multiple attempts"
RETRY_WINDOW = timedelta(hours=24)
MAX_RERUNS = 40  # GitHub allows 50, including manual and partial reruns.


def get(path):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPOSITORY}/{path}"]))


def items(path, key=None, **filters):
    query = urlencode({"per_page": 100, **filters})
    pages = subprocess.check_output([
        "gh", "api", "--paginate", "--slurp", f"repos/{REPOSITORY}/{path}?{query}",
    ])
    for page in json.loads(pages):
        yield from page[key] if key else page


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def candidates(now):
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_run":
        with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as event:
            run = json.load(event)["workflow_run"]
        yield run
    elif os.environ["GITHUB_EVENT_NAME"] == "schedule":
        # Avoid reviving runs from before this workflow was installed. Leave
        # room for the original build to finish before its retry window starts.
        installed = timestamp(get("actions/workflows/retry-macos.yml")["created_at"])
        since = max(installed, now - timedelta(days=2))
        yield from items(BUILDS, "workflow_runs", event="push", status="failure",
                         created=">=" + since.strftime("%Y-%m-%dT%H:%M:%SZ"))


def branch_build(run):
    branch = run.get("head_branch")
    # The REST API also reports tag names as head_branch. Reserve the entire
    # v* tag pattern from build.yml, even if a branch has the same name.
    return (
        run.get("path") == ".github/workflows/build.yml"
        and (run.get("head_repository") or {}).get("full_name") == REPOSITORY
        and type(run.get("id")) is int and run["id"] > 0
        and run.get("event") == "push" and run.get("status") == "completed"
        and run.get("conclusion") == "failure"
        and bool(branch) and not re.fullmatch("v[^/]*", branch)
        and 1 <= run["run_attempt"] <= MAX_RERUNS
    )


def mac_failure(run_id, attempt):
    path = f"actions/runs/{run_id}/attempts/{attempt}/jobs"
    jobs = list(items(path, "jobs"))
    failures = [j for j in jobs if j.get("conclusion") not in ("success", "skipped")]
    if len(failures) != 1:
        return None
    job = failures[0]
    if not (
        job.get("name") == MAC_JOB and job.get("conclusion") == "cancelled"
        and job.get("run_id") == run_id and job.get("run_attempt", attempt) == attempt
        and type(job.get("id")) is int and job["id"] > 0
        and job.get("steps") == [] and job.get("runner_id", -1) in (0, None)
        and job.get("runner_name", "unknown") in ("", None) and job.get("completed_at")
        and any(label.startswith("macos-") for label in job.get("labels", []))
    ):
        return None

    # A cancellation alone could be deliberate. Require GitHub's own failure
    # annotation and take only the numeric check ID from the returned URL.
    check = re.fullmatch(rf"https://api\.github\.com/repos/{REPOSITORY}/check-runs/([0-9]+)",
                         job.get("check_run_url", ""))
    if check and any(
        note.get("annotation_level") == "failure" and note.get("message") == ACQUISITION_FAILURE
        for note in items(f"check-runs/{check[1]}/annotations")
    ):
        return job
    return None


def still_current(run):
    branch = run["head_branch"]
    refs = get("git/matching-refs/heads/" + quote(branch))
    if not any(ref["ref"] == f"refs/heads/{branch}" and ref["object"]["sha"] == run["head_sha"]
               for ref in refs):
        return False
    query = urlencode({"event": "push", "branch": branch, "per_page": 1})
    latest = get(f"{BUILDS}?{query}")["workflow_runs"]
    return bool(latest) and branch_build(latest[0]) and all(
        latest[0][key] == run[key] for key in ("id", "run_attempt", "head_sha", "head_branch")
    )


def retry_job(run, now):
    if not branch_build(run):
        return None
    run_id, attempt = run["id"], run["run_attempt"]
    job = mac_failure(run_id, attempt)
    if not job:
        return None
    first = job if attempt == 1 else mac_failure(run_id, 1)
    if not first or now >= timestamp(first["completed_at"]) + RETRY_WINDOW:
        return None
    available = {
        a["name"] for a in items(f"actions/runs/{run_id}/artifacts", "artifacts")
        if a.get("expired") is False
    }
    required = {"guest", "licenses.tar.gz", "release-metadata", "kakuji-source-with-linux.tar.gz"}
    if not required <= available:
        return None
    # Recheck immediately before submission. A push, cancellation or manual
    # rerun may have overtaken the completed event or the scheduled scan.
    return job["id"] if still_current(run) else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Submit retries to GitHub")
    args = parser.parse_args()
    if os.environ["GITHUB_REPOSITORY"] != REPOSITORY:
        parser.error("Expected the upstream repository")
    failures = 0
    for run in candidates(datetime.now(timezone.utc)):
        try:
            job_id = retry_job(run, datetime.now(timezone.utc))
            if job_id is None:
                continue
            action = "Retrying" if args.apply else "Would retry"
            print(f"{action} macOS job {job_id} in run {run['id']} attempt {run['run_attempt']}", flush=True)
            if args.apply:
                subprocess.run(["gh", "api", "--method", "POST", "--silent",
                                f"repos/{REPOSITORY}/actions/jobs/{job_id}/rerun"], check=True)
        except subprocess.CalledProcessError:
            # A deleted run or racing rerun must not block other branches.
            # Never repeat a POST when the result is unknown.
            failures += 1
    if failures:
        raise SystemExit(f"GitHub API failed for {failures} build(s)")


if __name__ == "__main__":
    main()
