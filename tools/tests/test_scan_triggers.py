"""Gitleaks and Semgrep run once per push, not twice.

Read as text. With both a push and a pull_request trigger, a branch with a pull
request ran each of them twice for every commit. The push run is attached to the
pull request's head commit, so the required checks still see it; what must not
change is that the push trigger stays unfiltered, because the point of these two
is that every branch is scanned whether or not it has a pull request.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"


def triggers(name):
    text = (WORKFLOWS / name).read_text()
    block = re.search(r"(?ms)^on:\n(.*?)^(?=\S)", text).group(1)
    return [line.split(":")[0].strip() for line in block.split("\n") if re.match(r"  [a-z_]+:", line)]


class ScanTriggers(unittest.TestCase):
    def test_each_runs_on_push_only(self):
        for name in ("semgrep.yml", "gitleaks-secret-scanning.yml"):
            with self.subTest(workflow=name):
                self.assertEqual(triggers(name), ["push"])

    def test_the_push_trigger_has_no_branch_or_path_filter(self):
        for name in ("semgrep.yml", "gitleaks-secret-scanning.yml"):
            with self.subTest(workflow=name):
                block = re.search(r"(?ms)^on:\n(.*?)^(?=\S)", (WORKFLOWS / name).read_text()).group(1)
                self.assertNotIn("branches", block)
                self.assertNotIn("paths", block)

    def test_the_required_check_names_are_unchanged(self):
        # The ruleset requires checks named "gitleaks" and "Semgrep Scan".
        self.assertIn("name: gitleaks", (WORKFLOWS / "gitleaks-secret-scanning.yml").read_text())
        self.assertIn("name: Semgrep Scan", (WORKFLOWS / "semgrep.yml").read_text())


if __name__ == "__main__":
    unittest.main()
