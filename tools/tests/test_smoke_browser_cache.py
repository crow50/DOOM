"""The smoke job restores the Playwright browser from a cache keyed on the lockfile."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text()


def smoke():
    return re.search(r"(?ms)^  smoke:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", CI).group(1)


class SmokeBrowserCache(unittest.TestCase):
    def test_the_cache_is_restored_before_the_browser_is_installed(self):
        body = smoke()
        self.assertIn("path: ~/.cache/ms-playwright", body)
        self.assertLess(body.index("actions/cache@"), body.index("playwright install"))

    def test_the_key_follows_the_lockfile(self):
        self.assertIn("hashFiles('smoke/requirements.txt')", smoke())

    def test_the_action_is_pinned_to_a_commit(self):
        self.assertRegex(smoke(), r"actions/cache@[0-9a-f]{40}  # v")

    def test_the_install_still_runs_for_the_system_packages(self):
        self.assertIn("python -m playwright install --with-deps chromium", smoke())


if __name__ == "__main__":
    unittest.main()
