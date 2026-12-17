"""Every FROM and image: line that pulls from a registry has a digest (#81).

A tag is a mutable pointer: without ``@sha256:`` a re-pushed image goes
unnoticed. Renovate moves the digests along with their tags.

Not checked: images built here (``doom-*``) and build stages (``FROM runtime``),
which no registry serves, and images named on a ``docker run`` command line.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")

FILES = (
    list(ROOT.glob("*/Dockerfile"))
    + list(ROOT.glob("docker-compose*.yml"))
    + list(ROOT.glob(".github/workflows/*.y*ml"))
)


def pulled_images(path):
    """The registry references on a file's FROM, image: and container: lines."""
    stages = set()
    for line in path.read_text().splitlines():
        if path.name == "Dockerfile":
            match = re.match(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
            if not match:
                continue
            image, stage = match.groups()
            if image not in stages:
                yield image
            stages.add(stage)
        else:
            match = re.match(r"\s*(?:image|container):\s*(\S+)", line)
            if match and not match.group(1).startswith("doom-"):
                yield match.group(1)


class ImagePinTests(unittest.TestCase):
    def test_every_pulled_image_has_a_digest(self):
        found = [(str(p.relative_to(ROOT)), image)
                 for p in FILES for image in pulled_images(p)]
        # Guards the scan itself: a pattern that matches nothing passes anything.
        self.assertTrue({"db/Dockerfile", "docker-compose.yml"} <= {p for p, _ in found})
        unpinned = [f"{p}: {image}" for p, image in found if not DIGEST.search(image)]
        self.assertEqual(unpinned, [])

    def test_renovate_keeps_the_digests_current(self):
        config = json.loads((ROOT / ".github" / "renovate.json").read_text())
        self.assertIn("docker:pinDigests", config["extends"])


if __name__ == "__main__":
    unittest.main()
