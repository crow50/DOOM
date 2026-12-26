"""The publish workflow proves the bundle on a clean host and attaches it to a release (#80, slice D, D-70).

Read as text: the job that runs these tests installs no YAML parser.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/build-and-push-container.yml").read_text()


def job(name):
    match = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][\w-]*:\n|\Z)", WORKFLOW, re.S | re.M)
    assert match, f"no job named {name}"
    return match.group(1)


class CleanHost(unittest.TestCase):
    body = job("bundle-clean-host")

    def test_runs_after_everything_is_published_and_never_on_a_tag(self):
        self.assertRegex(self.body, r"needs:\s*\[build-and-push, publish-support-images\]")
        self.assertIn("if: github.ref_type != 'tag'", self.body)

    def test_runs_on_both_platforms_natively(self):
        self.assertIn("{ platform: amd64, runner: ubuntu-latest }", self.body)
        self.assertIn("{ platform: arm64, runner: ubuntu-24.04-arm }", self.body)

    def test_the_stack_is_started_from_the_unpacked_bundle_and_not_the_checkout(self):
        starts = [m.start() for m in re.finditer(r"docker compose (pull|up|down)", self.body)]
        self.assertTrue(starts)
        for at in starts:
            step = self.body[self.body.rindex("      - name:", 0, at):at]
            self.assertIn("working-directory: ${{ runner.temp }}/host", step)
        self.assertIn("sh init.sh", self.body)
        self.assertNotIn("make ", self.body.replace("make_", ""), "a clean host has no make")
        self.assertNotIn("--build", self.body)

    def test_it_asks_for_what_an_operator_would_see(self):
        for needle in ("tools/release_bundle.py check", "State.Health.Status", "State.ExitCode",
                       "https://localhost:8443/healthz", "docker compose down -v"):
            self.assertIn(needle, self.body)

    def test_it_only_reads_packages_and_the_repository(self):
        self.assertRegex(self.body, r"permissions:\n\s+contents: read\n\s+packages: read")
        self.assertNotIn("write", self.body.split("steps:")[0])


class ReleaseBundle(unittest.TestCase):
    body = job("release-bundle")

    def test_only_on_a_tag_after_the_reviewed_images_were_promoted(self):
        self.assertIn("needs: build-and-push", self.body)
        self.assertIn("if: github.ref_type == 'tag'", self.body)

    def test_a_new_release_is_a_draft_the_owner_publishes(self):
        self.assertIn("--draft", self.body)
        self.assertIn("--verify-tag", self.body)
        self.assertIn("gh release upload", self.body)

    def test_the_only_job_with_contents_write_is_this_one(self):
        for name in re.findall(r"^  ([a-z][\w-]*):\n", WORKFLOW[WORKFLOW.index("\njobs:"):], re.M):
            has = "contents: write" in job(name)
            self.assertEqual(has, name == "release-bundle", name)


if __name__ == "__main__":
    unittest.main()
