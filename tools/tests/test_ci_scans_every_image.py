"""Every image the stack runs is built or pulled once and scanned by both scanners (#79, D-64).

Read as text, like the other tests here. They hold the five-image list in place:
the build job, the grype job and the Trivy job must name the same images, the
stock ones must come from the digest-pinned reference in docker-compose.yml, and a
change to docker-compose.yml must count as an image change.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
COMPOSE = (ROOT / "docker-compose.yml").read_text()
IMAGES = ("app", "clamav", "db", "caddy", "redis")


def job(name):
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", CI)
    assert match, f"no job {name}"
    return match.group(1)


class EveryImageIsScanned(unittest.TestCase):
    def test_the_artifact_carries_all_five_images(self):
        body = job("build-images")
        for name in IMAGES:
            with self.subTest(image=name):
                self.assertIn(f"doom-organizer-{name}:${{{{ github.sha }}}}", body)
                self.assertIn(f"candidate-image-inspect-{name}.json", body)
        saved = re.search(r"docker save(.*?)gzip", body, re.S).group(1)
        for name in IMAGES:
            self.assertIn(f"doom-organizer-{name}:", saved)

    def test_both_scanners_cover_the_same_images(self):
        sbom, trivy = job("sbom-scan"), job("trivy-scan")
        for name in IMAGES:
            with self.subTest(image=name):
                self.assertIn(f"image: doom-organizer-{name}:", sbom)
                self.assertIn(f"id: grype_{name}", sbom)
                self.assertIn(f"category: 'grype-sbom-scan-{name}'", sbom)
                self.assertIn(f"image-ref: doom-organizer-{name}:", trivy)
                self.assertIn(f"id: security_gate_{name}", trivy)
                self.assertIn(f"category: 'trivy-container-scan-{name}'", trivy)

    def test_the_gate_step_reads_every_outcome(self):
        for jobname, prefix in (("sbom-scan", "grype_"), ("trivy-scan", "security_gate_")):
            body = job(jobname)
            gate = body[body.index("Fail if any image's scan gated"):]
            for name in IMAGES:
                with self.subTest(job=jobname, image=name):
                    self.assertIn(f"steps.{prefix}{name}.outcome", gate)

    def test_the_stock_images_are_pinned_in_compose_and_pulled_from_there(self):
        for name in ("caddy", "redis"):
            with self.subTest(image=name):
                pins = re.findall(rf"(?m)^\s*image: {name}:\S+@sha256:[0-9a-f]{{64}}\s*$", COMPOSE)
                self.assertEqual(len(pins), 1, f"{name} must be pinned by digest exactly once in docker-compose.yml")
        self.assertIn("docker-compose.yml", job("build-images"))

    def test_a_compose_change_counts_as_an_image_change(self):
        match = re.search(r"grep -qE '(\^\(app/[^']*)'", CI)
        self.assertTrue(match)
        images = re.compile(match.group(1).replace("\\\\", "\\"))
        for path in ("docker-compose.yml", "db/Dockerfile", "caddy/Caddyfile", "app/doom/models.py"):
            with self.subTest(path=path):
                self.assertTrue(images.match(path))
        self.assertFalse(images.match("docs/PIPELINE-NOTES.md"))


if __name__ == "__main__":
    unittest.main()
