"""How the workflows are allowed to run (#98).

Read as text: the job that runs these tests installs no YAML parser.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def top_level_raw(text, key):
    """One top-level mapping key: its inline value and its block, indented as written."""
    found = re.search(r"(?m)^%s:(.*(?:\n(?:[ \t].*|#.*)?)*)" % re.escape(key), text)
    if not found:
        return None
    lines = [line.split("#")[0].rstrip() for line in found.group(1).split("\n")]
    return [line for line in lines if line]


def top_level(text, key):
    """The same lines with the indentation stripped."""
    lines = top_level_raw(text, key)
    return None if lines is None else [line.strip() for line in lines]


class TokenScopeTests(unittest.TestCase):
    def test_every_workflow_declares_a_read_only_token_at_the_top(self):
        self.assertTrue(WORKFLOWS)
        for path in WORKFLOWS:
            with self.subTest(path.name):
                scopes = top_level(path.read_text(), "permissions")
                self.assertIsNotNone(scopes, "no top-level permissions block")
                for scope in scopes:
                    self.assertNotIn("write", scope)


class PinnedInstallTests(unittest.TestCase):
    def test_every_pip_install_in_ci_and_the_image_requires_hashes(self):
        installs = []
        for path in WORKFLOWS + [ROOT / "app" / "Dockerfile"]:
            for line in path.read_text().splitlines():
                if not line.lstrip().startswith("#") and re.search(r"\bpip install\b", line):
                    installs.append((path.name, line.strip()))
        self.assertTrue(installs)
        for name, line in installs:
            with self.subTest("%s: %s" % (name, line)):
                self.assertIn("--require-hashes", line)


class ScorecardPublishTests(unittest.TestCase):
    """The publish API rejects results from a workflow of any other shape, and
    nothing before the first run on main would say so.
    https://github.com/ossf/scorecard-action#workflow-restrictions
    """

    ALLOWED = {"actions/checkout", "actions/upload-artifact",
               "github/codeql-action/upload-sarif", "ossf/scorecard-action",
               "step-security/harden-runner"}

    def setUp(self):
        self.text = (ROOT / ".github" / "workflows" / "scorecard.yml").read_text()

    def test_no_top_level_env_defaults_or_write_scope(self):
        self.assertIsNone(top_level(self.text, "env"))
        self.assertIsNone(top_level(self.text, "defaults"))
        self.assertEqual(top_level(self.text, "permissions"), ["read-all"])

    def test_the_job_is_a_plain_ubuntu_job_using_only_approved_actions(self):
        jobs = "\n".join(top_level_raw(self.text, "jobs"))
        self.assertEqual(len(re.findall(r"(?m)^  [\w-]+:$", jobs)), 1, "one job only")
        self.assertRegex(jobs, r"(?m)^    runs-on: ubuntu-")
        for forbidden in ("env", "defaults", "container", "services"):
            self.assertNotRegex(jobs, r"(?m)^    %s:" % forbidden)
        self.assertNotRegex(jobs, r"(?m)^\s+(- )?run:")
        used = set(re.findall(r"uses: ([^@\s]+)@", jobs))
        self.assertIn("ossf/scorecard-action", used)
        self.assertLessEqual(used, self.ALLOWED)

    def test_it_publishes_and_uploads_to_code_scanning(self):
        self.assertIn("publish_results: true", self.text)
        self.assertIn("id-token: write", self.text)
        self.assertIn("security-events: write", self.text)
        self.assertIn("github/codeql-action/upload-sarif@", self.text)

    def test_it_runs_weekly_on_main_and_on_a_protection_change(self):
        triggers = "\n".join(top_level_raw(self.text, "on"))
        self.assertRegex(triggers, r"(?m)^  branch_protection_rule:")
        self.assertRegex(triggers, r"(?m)^    - cron: ")
        self.assertRegex(triggers, r"(?m)^  push:\n    branches: \[main\]")
        self.assertNotIn("pull_request", triggers)


class ActionPinTests(unittest.TestCase):
    def test_every_third_party_action_is_pinned_to_a_commit(self):
        for path in WORKFLOWS:
            for ref in re.findall(r"(?m)^\s*(?:- )?uses: (\S+)", path.read_text()):
                if ref.startswith("./"):
                    continue
                with self.subTest("%s: %s" % (path.name, ref)):
                    self.assertRegex(ref, r"@[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
