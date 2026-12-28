"""An accepted dependency advisory is narrow, recorded, time-limited and removable (#291, D-75).

Read as text and data, like the other tests here. What they hold in place: the pip-audit step
ignores only advisories that have an unexpired entry in docs/security/exceptions.json (so an
ignore cannot outlive its acceptance), the grype scan of the app image reads the VEX file that
says why, and the image build deletes the module the advisory is about.
"""
import datetime as dt
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIP_AUDIT = (ROOT / ".github" / "workflows" / "pip-audit.yml").read_text()
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
DOCKERFILE = (ROOT / "app" / "Dockerfile").read_text()
EXCEPTIONS = {e["id"]: e for e in json.loads((ROOT / "docs" / "security" / "exceptions.json").read_text())}
VEX = json.loads((ROOT / "app" / "app-vex.json").read_text())


def ignored_advisories() -> list[str]:
    """The ids on the ``ignore-vulns:`` block of the pip-audit step, comments excluded."""
    block = re.search(r"(?m)^(\s+)ignore-vulns:\s*\|\n((?:\1\s+\S.*\n?)+)", PIP_AUDIT)
    if block is None:
        return []
    return [line.strip() for line in block.group(2).splitlines() if line.strip() and not line.strip().startswith("#")]


class PipAuditIgnore(unittest.TestCase):
    def test_exactly_the_pillow_advisory_is_ignored(self):
        self.assertEqual(ignored_advisories(), ["GHSA-rr9w-vmjp-9cg9"])

    def test_every_ignored_advisory_has_an_unexpired_exception(self):
        today = dt.datetime.now(dt.timezone.utc).date()
        for advisory in ignored_advisories():
            entry = EXCEPTIONS.get(f"EXC-{advisory}")
            self.assertIsNotNone(entry, f"{advisory} is ignored but has no entry in exceptions.json")
            self.assertGreater(dt.date.fromisoformat(entry["expires"]), today,
                               f"the acceptance of {advisory} has expired: reassess it or bump Pillow")
            self.assertTrue(entry["approved_by"] and entry["reassessment_trigger"])

    def test_the_acceptance_is_about_ninety_days(self):
        entry = EXCEPTIONS["EXC-GHSA-rr9w-vmjp-9cg9"]
        decided = dt.date(2026, 12, 28)
        self.assertLessEqual((dt.date.fromisoformat(entry["expires"]) - decided).days, 90)

    def test_the_ignore_does_not_make_the_job_non_blocking(self):
        self.assertNotIn("continue-on-error", PIP_AUDIT)


class VexForTheAppImage(unittest.TestCase):
    def test_grype_reads_it(self):
        step = CI.split("name: Scan app SBOM with grype")[1].split("- name:")[0]
        self.assertIn("vex: app/app-vex.json", step)
        self.assertIn("fail-build: true", step)                 # the gate is unchanged

    def test_it_says_not_affected_for_exactly_the_pinned_version(self):
        (statement,) = VEX["statements"]
        self.assertEqual(statement["vulnerability"]["name"], "GHSA-rr9w-vmjp-9cg9")
        self.assertEqual(statement["status"], "not_affected")
        self.assertEqual(statement["justification"], "vulnerable_code_not_present")
        lock = (ROOT / "app" / "requirements.txt").read_text()
        pinned = re.search(r"(?m)^pillow==([0-9.]+)", lock).group(1)
        self.assertEqual([p["@id"] for p in statement["products"]], [f"pkg:pypi/pillow@{pinned}"],
                         "Pillow was bumped: remove the ignore, the exception, this file and the module removal")


class TheModuleIsGone(unittest.TestCase):
    def test_the_builder_stage_deletes_it_before_the_test_venv_is_copied(self):
        removal = DOCKERFILE.index("PIL/ImageMath.py")
        self.assertLess(DOCKERFILE.index("pip install --no-cache-dir --require-hashes -r requirements.txt"), removal)
        self.assertLess(removal, DOCKERFILE.index("cp -a /opt/venv /opt/venv-test"))
        self.assertIn('"$site"/PIL/_imagingmath.*', DOCKERFILE)
        # An explicit exit: a bare `! command` does not stop a `set -e` shell (hadolint SC2251).
        self.assertIn('if /opt/venv/bin/python -c "import PIL.ImageMath"', DOCKERFILE)
        self.assertIn("is still importable", DOCKERFILE)

    def test_the_application_never_uses_it(self):
        offenders = [str(p.relative_to(ROOT)) for p in (ROOT / "app" / "doom").rglob("*.py")
                     if "ImageMath" in p.read_text() or "_imagingmath" in p.read_text()]
        self.assertEqual(offenders, [], "ImageMath is back in the code: reassess the Pillow acceptance (D-75)")


if __name__ == "__main__":
    unittest.main()
