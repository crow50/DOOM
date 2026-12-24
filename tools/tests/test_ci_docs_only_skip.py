"""A diff of only documentation skips the jobs that exercise running code.

Read as text, like the other tests here. What they hold in place: the job named
"changes" decides, the two jobs wait on it, and the pattern that counts as
documentation stays narrow, because a pattern that grew to cover the Makefile or a
workflow would let a change to CI itself skip the checks that would catch it.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text()


def job(name):
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", CI)
    assert match, f"no job {name}"
    return match.group(1)


def docs_pattern():
    match = re.search(r"grep -qvE '(\^\(docs/[^']*)'", CI)
    assert match, "the documentation pattern is missing"
    return re.compile(match.group(1).replace("\\\\", "\\"))


class DocsOnlySkip(unittest.TestCase):
    def test_changes_publishes_the_signal(self):
        self.assertIn("code: ${{ steps.diff.outputs.code }}", CI)

    def test_every_early_exit_runs_everything(self):
        # schedule, manual runs and an undiffable base must never skip the tests
        self.assertEqual(CI.count('echo "code=true" >> "$GITHUB_OUTPUT"'), 3)

    def test_the_tests_and_the_restore_drill_wait_on_it(self):
        for name in ("test", "restore-drill"):
            with self.subTest(job=name):
                body = job(name)
                self.assertIn("needs: changes", body)
                self.assertIn("if: needs.changes.outputs.code == 'true'", body)

    def test_the_lint_job_always_runs(self):
        body = job("lint-and-compile")
        self.assertNotIn("if:", body.split("steps:")[0])
        self.assertNotIn("needs:", body.split("steps:")[0])

    def test_only_documentation_matches_the_pattern(self):
        docs = docs_pattern()
        for path in ("docs/THREAT-MODEL.md", "docs/security/findings.json", "README.md",
                     "CONTRIBUTING.md", ".github/ISSUE_TEMPLATE/bug_report.yml",
                     ".github/PULL_REQUEST_TEMPLATE.md"):
            with self.subTest(path=path):
                self.assertTrue(docs.match(path), f"{path} should count as documentation")
        for path in ("Makefile", "app/doom/models.py", ".github/workflows/ci.yml",
                     "tools/security_assessment.py", "docker-compose.yml",
                     "smoke/test_capture.py", "app/Dockerfile", "caddy/Caddyfile"):
            with self.subTest(path=path):
                self.assertFalse(docs.match(path), f"{path} must count as code")


if __name__ == "__main__":
    unittest.main()
