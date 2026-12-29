"""Exercise runner acquisition retries without credentials or network access."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import mock_open, patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import retry_macos as retry


NOW = datetime(2026, 12, 29, 2, 50, tzinfo=timezone.utc)
RUN = {
    "id": 52430123422, "run_attempt": 1, "event": "push",
    "path": ".github/workflows/build.yml", "head_branch": "feature/cli-args",
    "head_sha": "a" * 40, "head_repository": {"full_name": "nwtgck/kakuji"},
    "status": "completed", "conclusion": "failure",
}
JOB = {
    "name": "Build kakuji-macos-arm64", "run_id": RUN["id"], "run_attempt": 1,
    "id": 162193169485, "labels": ["macos-15"], "conclusion": "cancelled",
    "runner_id": 0, "runner_name": "", "steps": [], "completed_at": NOW.isoformat(),
    "check_run_url": "https://api.github.com/repos/nwtgck/kakuji/check-runs/900",
}
NOTE = {
    "annotation_level": "failure",
    "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
}


class MacRetries(unittest.TestCase):
    def setUp(self):
        self.run = RUN.copy()
        self.job = JOB.copy()
        self.first = JOB.copy()
        self.others = [{"conclusion": "success"}, {"conclusion": "skipped"}]
        self.notes = [NOTE]
        self.files = [{"name": name, "expired": False} for name in
                      ("guest", "licenses.tar.gz", "release-metadata", "kakuji-source-with-linux.tar.gz")]
        self.refs = [{"ref": "refs/heads/feature/cli-args", "object": {"sha": RUN["head_sha"]}}]
        self.latest = self.run.copy()
        mock = patch.object(retry.subprocess, "check_output", side_effect=self.read)
        self.addCleanup(mock.stop)
        mock.start()

    def read(self, command):
        self.assertEqual(command[:2], ["gh", "api"])
        self.assertNotIn("POST", command)
        url = urlsplit(command[-1])
        self.assertTrue(url.path.startswith("repos/nwtgck/kakuji/"))
        path = url.path.removeprefix("repos/nwtgck/kakuji/")
        query = parse_qs(url.query)
        if "--paginate" in command:
            self.assertIn("--slurp", command)
            if path == f"actions/runs/{RUN['id']}/attempts/{self.run['run_attempt']}/jobs":
                return json.dumps([{"jobs": self.others}, {"jobs": [self.job]}])
            if path == f"actions/runs/{RUN['id']}/attempts/1/jobs":
                return json.dumps([{"jobs": [self.first]}])
            if path == "check-runs/900/annotations":
                return json.dumps([self.notes])
            if path == f"actions/runs/{RUN['id']}/artifacts":
                return json.dumps([{"artifacts": self.files}])
            if path == retry.BUILDS:
                self.assertEqual(query["status"], ["failure"])
                self.assertEqual(query["event"], ["push"])
                self.assertIn("created", query)
                return json.dumps([{"workflow_runs": [self.run]}])
        elif path == "git/matching-refs/heads/feature/cli-args":
            return json.dumps(self.refs)
        elif path == retry.BUILDS:
            self.assertEqual(query, {"branch": ["feature/cli-args"], "event": ["push"], "per_page": ["1"]})
            return json.dumps({"workflow_runs": [self.latest]})
        elif path == "actions/workflows/retry-macos.yml":
            return json.dumps({"created_at": NOW.isoformat()})
        self.fail(command)

    def test_no_runner_on_either_image(self):
        for label in ("macos-15", "macos-26"):
            self.job["labels"] = [label]
            self.assertEqual(retry.retry_job(self.run, NOW), JOB["id"])

    def test_ignore_other_events_releases_and_cancelled_runs(self):
        for change in [
            {"event": "workflow_dispatch"}, {"head_repository": {"full_name": "other/kakuji"}},
            {"path": ".github/workflows/other.yml"}, {"head_branch": "v0.4.1"},
            {"status": "in_progress"}, {"conclusion": "cancelled"}, {"conclusion": "success"},
        ]:
            with self.subTest(change=change):
                self.assertIsNone(retry.retry_job(self.run | change, NOW))

    def test_do_not_retry_a_build_or_deliberate_cancellation(self):
        for change in [
            {"name": "Build kakuji-linux-arm64"}, {"labels": ["ubuntu-24.04"]},
            {"runner_id": 12}, {"runner_name": "hosted"}, {"steps": [{"number": 1}]},
            {"conclusion": "failure"}, {"run_attempt": 2}, {"run_id": 12},
            {"check_run_url": "https://example.org/check-runs/900"},
        ]:
            with self.subTest(change=change):
                self.job = JOB | change
                self.assertIsNone(retry.retry_job(self.run, NOW))
        self.job = JOB
        for self.notes in ([], [NOTE | {"message": "The operation was canceled."}]):
            self.assertIsNone(retry.retry_job(self.run, NOW))

    def test_other_failure_or_expired_guest(self):
        self.others.append({"conclusion": "failure"})
        self.assertIsNone(retry.retry_job(self.run, NOW))
        self.others.pop()
        self.files[0]["expired"] = True
        self.assertIsNone(retry.retry_job(self.run, NOW))

    def test_ref_and_latest_attempt_must_still_match(self):
        for change in [{"id": 98}, {"run_attempt": 2}, {"status": "queued"}, {"conclusion": "cancelled"}]:
            self.latest = RUN | change
            self.assertIsNone(retry.retry_job(self.run, NOW))
        self.latest = RUN
        self.refs[0]["object"]["sha"] = "b" * 40
        self.assertIsNone(retry.retry_job(self.run, NOW))
        self.refs[0] = {"ref": "refs/heads/feature/cli-args-2", "object": {"sha": RUN["head_sha"]}}
        self.assertIsNone(retry.retry_job(self.run, NOW))

    def test_each_completed_attempt_is_eligible_immediately(self):
        self.run["run_attempt"] = 6
        with patch.dict(retry.os.environ, GITHUB_EVENT_NAME="workflow_run", GITHUB_EVENT_PATH="event"), \
                patch("builtins.open", mock_open(read_data=json.dumps({"workflow_run": self.run}))):
            self.assertEqual(list(retry.candidates(NOW)), [self.run])

    def test_retry_budget_stays_with_the_original_run(self):
        self.first["completed_at"] = (NOW - timedelta(hours=2)).isoformat()
        for attempt, expected in [(2, 91), (3, 91), (40, 91), (41, None)]:
            with self.subTest(attempt=attempt):
                self.run["run_attempt"] = attempt
                self.latest = self.run.copy()
                self.job.update(id=91, run_attempt=attempt)
                self.assertEqual(retry.retry_job(self.run, NOW), expected)
        self.run["run_attempt"] = self.job["run_attempt"] = self.latest["run_attempt"] = 4
        self.assertIsNone(retry.retry_job(self.run, NOW + timedelta(hours=22)))

    def test_schedule_submits_only_the_current_job(self):
        with patch.dict(retry.os.environ, GITHUB_REPOSITORY=retry.REPOSITORY, GITHUB_EVENT_NAME="schedule"), \
                patch.object(retry.subprocess, "run") as submit, \
                patch("builtins.print"), \
                patch.object(retry, "datetime", wraps=datetime) as clock, patch.object(sys, "argv", ["retry"]):
            clock.now.return_value = NOW
            retry.main()
            submit.assert_not_called()
            sys.argv.append("--apply")
            retry.main()
            submit.assert_called_once_with(["gh", "api", "--method", "POST", "--silent",
                                            "repos/nwtgck/kakuji/actions/jobs/162193169485/rerun"],
                                           check=True)

    def test_uncertain_submission_does_not_repeat_or_block_the_next_branch(self):
        with patch.dict(retry.os.environ, GITHUB_REPOSITORY=retry.REPOSITORY), \
                patch.object(sys, "argv", ["retry", "--apply"]), patch("builtins.print"), \
                patch.object(retry, "candidates", return_value=[RUN, RUN | {"id": 2}]), \
                patch.object(retry, "retry_job", side_effect=[123, 456]), \
                patch.object(retry.subprocess, "run") as submit:
            submit.side_effect = [retry.subprocess.CalledProcessError(1, "gh"), None]
            with self.assertRaisesRegex(SystemExit, "failed for 1"):
                retry.main()
            self.assertEqual([call.args[0][-1] for call in submit.call_args_list], [
                "repos/nwtgck/kakuji/actions/jobs/123/rerun",
                "repos/nwtgck/kakuji/actions/jobs/456/rerun",
            ])
