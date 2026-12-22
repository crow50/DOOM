"""The running version is set by CI at build time, and stays wired that way.

Read as text, like the other tests here. What they hold in place: the image
takes BUILD_COMMIT and BUILD_DATE as build arguments, every build that CI
publishes or scans passes them, and nothing in the repo hard-codes a value.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "app" / "Dockerfile").read_text()
COMPOSE = (ROOT / "docker-compose.yml").read_text()
MAKEFILE = (ROOT / "Makefile").read_text()
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
PUBLISH = (ROOT / ".github" / "workflows" / "build-and-push-container.yml").read_text()
AGENTS = (ROOT / "AGENTS.md").read_text()


class BuildVersionWiring(unittest.TestCase):
    def test_the_image_takes_both_values_as_build_arguments(self):
        self.assertRegex(DOCKERFILE, r"(?m)^ARG BUILD_COMMIT=unknown$")
        self.assertRegex(DOCKERFILE, r"(?m)^ARG BUILD_DATE=unknown$")
        self.assertIn("DOOM_BUILD_COMMIT=${BUILD_COMMIT}", DOCKERFILE)
        self.assertIn("DOOM_BUILD_DATE=${BUILD_DATE}", DOCKERFILE)

    def test_the_arguments_come_after_the_slow_layers(self):
        # A build argument that changes every commit invalidates every layer
        # after it, so it must sit after the package install and the copy.
        self.assertGreater(DOCKERFILE.index("ARG BUILD_COMMIT"), DOCKERFILE.index("COPY --chown=root:root doom"))

    def test_ci_passes_the_commit_and_a_computed_date_when_it_builds_the_image(self):
        self.assertRegex(CI, r"--build-arg BUILD_COMMIT=\$\{\{ github\.sha \}\}")
        self.assertRegex(CI, r'--build-arg BUILD_DATE="\$\(date -u \+%Y-%m-%d\)"')

    def test_the_publish_workflow_passes_them_too(self):
        self.assertRegex(PUBLISH, r"BUILD_COMMIT=\$\{\{ github\.sha \}\}")
        self.assertRegex(PUBLISH, r"BUILD_DATE=\$\{\{ steps\.build\.outputs\.date \}\}")
        self.assertIn("date -u +%Y-%m-%d", PUBLISH)

    def test_compose_and_make_take_them_from_the_environment_or_git(self):
        self.assertIn("BUILD_COMMIT: ${DOOM_BUILD_COMMIT:-unknown}", COMPOSE)
        self.assertIn("BUILD_DATE: ${DOOM_BUILD_DATE:-unknown}", COMPOSE)
        self.assertRegex(MAKEFILE, r"(?m)^export DOOM_BUILD_COMMIT \?= \$\(shell git rev-parse HEAD")
        self.assertRegex(MAKEFILE, r"(?m)^export DOOM_BUILD_DATE\s+\?= \$\(shell git log")

    def test_no_commit_hash_is_written_into_a_build_input(self):
        # Image digests are 64 hex characters and do not match; a bare 40 is a
        # commit someone typed.
        for name, text in (("Dockerfile", DOCKERFILE), ("docker-compose.yml", COMPOSE), ("Makefile", MAKEFILE)):
            self.assertIsNone(re.search(r"\b[0-9a-f]{40}\b", text), f"{name} hard-codes a commit")

    def test_the_standard_is_written_down(self):
        self.assertIn("Running version", AGENTS)
        self.assertIn("BUILD_COMMIT", AGENTS)


if __name__ == "__main__":
    unittest.main()
