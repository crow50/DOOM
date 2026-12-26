"""db and clamav are published beside the app image on pushes to main (#80, slice A)."""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/build-and-push-container.yml").read_text()


def job(name):
    match = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][\w-]*:\n|\Z)", WORKFLOW, re.S | re.M)
    assert match, f"no job named {name}"
    return match.group(1)


class SupportImageTests(unittest.TestCase):
    def test_db_and_clamav_are_in_the_matrix(self):
        self.assertRegex(job("build-and-push-support-images"), r"target:\s*\[db, clamav\]")

    def test_each_context_is_a_directory_with_a_dockerfile(self):
        for image in ("db", "clamav"):
            self.assertTrue((ROOT / image / "Dockerfile").is_file(), image)

    def test_it_never_runs_on_a_tag_so_the_release_gate_is_untouched(self):
        self.assertIn("if: github.ref_type != 'tag'", job("build-and-push-support-images"))

    def test_images_are_named_beside_the_app_image(self):
        self.assertIn("ghcr.io/${{ github.repository_owner }}/doom-${{ matrix.target }}",
                      job("build-and-push-support-images"))

    def test_one_failing_image_does_not_stop_the_other(self):
        self.assertIn("fail-fast: false", job("build-and-push-support-images"))

    def test_the_token_can_push_packages_and_nothing_wider(self):
        body = job("build-and-push-support-images")
        self.assertIn("packages: write", body)
        self.assertNotIn("id-token", body)
        self.assertNotIn("contents: write", body)

    def test_every_action_is_pinned_by_sha(self):
        for use in re.findall(r"uses:\s*(\S+)", job("build-and-push-support-images")):
            if use.startswith("./"):
                continue
            self.assertRegex(use, r"@[0-9a-f]{40}$", use)


if __name__ == "__main__":
    unittest.main()
