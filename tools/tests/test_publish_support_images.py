"""db, clamav and the app are published beside each other, for amd64 and arm64 (#80 slice A, #84, D-66)."""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/build-and-push-container.yml").read_text()
BUILD = "build-and-push-support-images"
MERGE = "publish-support-images"


def job(name):
    match = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][\w-]*:\n|\Z)", WORKFLOW, re.S | re.M)
    assert match, f"no job named {name}"
    return match.group(1)


class SupportImageTests(unittest.TestCase):
    def test_db_and_clamav_are_built_for_both_platforms(self):
        body = job(BUILD)
        self.assertRegex(body, r"target:\s*\[db, clamav\]")
        self.assertRegex(body, r"platform:\s*\[amd64, arm64\]")

    def test_each_platform_builds_on_a_runner_of_its_own_architecture(self):
        body = job(BUILD)
        self.assertIn("matrix.platform == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-latest'", body)
        self.assertIn("platforms: linux/${{ matrix.platform }}", body)
        app = job("build-app-platform")
        self.assertIn("ubuntu-24.04-arm", app)
        self.assertIn("platforms: linux/${{ matrix.platform }}", app)

    def test_each_context_is_a_directory_with_a_dockerfile(self):
        for image in ("db", "clamav"):
            self.assertTrue((ROOT / image / "Dockerfile").is_file(), image)

    def test_nothing_here_runs_on_a_tag_so_the_release_gate_is_untouched(self):
        for name in (BUILD, MERGE, "build-app-platform"):
            with self.subTest(job=name):
                self.assertIn("if: github.ref_type != 'tag'", job(name))

    def test_images_are_named_beside_the_app_image(self):
        self.assertIn("ghcr.io/${{ github.repository_owner }}/doom-${{ matrix.target }}", job(BUILD))
        self.assertIn("ghcr.io/${{ github.repository_owner }}/doom-${{ matrix.target }}", job(MERGE))

    def test_a_platform_build_is_pushed_by_digest_and_never_tagged(self):
        for name in (BUILD, "build-app-platform"):
            with self.subTest(job=name):
                body = job(name)
                self.assertIn("push-by-digest=true", body)
                self.assertNotIn("tags: ${{ steps.meta.outputs.tags }}", body)

    def test_the_index_is_made_only_from_exactly_two_platforms(self):
        for body in (job(MERGE), job("build-and-push")):
            self.assertIn('test "$(ls | wc -l)" = 2', body)
            self.assertIn("docker buildx imagetools create", body)

    def test_the_merge_waits_for_the_builds(self):
        self.assertIn(f"needs: {BUILD}", job(MERGE))
        self.assertIn("needs: build-app-platform", job("build-and-push"))

    def test_one_failing_image_does_not_stop_the_other(self):
        self.assertIn("fail-fast: false", job(BUILD))

    def test_the_token_can_push_packages_and_nothing_wider(self):
        for name in (BUILD, MERGE, "build-app-platform"):
            with self.subTest(job=name):
                body = job(name)
                self.assertIn("packages: write", body)
                self.assertNotIn("id-token", body)
                self.assertNotIn("contents: write", body)

    def test_build_and_push_stays_the_name_the_tag_ruleset_requires(self):
        self.assertIn("\n  build-and-push:\n", WORKFLOW)
        body = job("build-and-push")
        self.assertNotIn("name:", body.split("steps:")[0])
        self.assertIn("github.ref_type == 'tag'", body.split("steps:")[0])

    def test_every_action_is_pinned_by_sha(self):
        for use in re.findall(r"uses:\s*(\S+)", WORKFLOW):
            if use.startswith("./"):
                continue
            self.assertRegex(use, r"@[0-9a-f]{40}$", use)


if __name__ == "__main__":
    unittest.main()
