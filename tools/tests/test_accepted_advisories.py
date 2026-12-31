"""An accepted dependency advisory is narrow, recorded, time-limited and removable (#291, D-75; #392, D-77).

Read as text and data, like the other tests here. What they hold in place:
- The pip-audit step ignores only advisories that have an unexpired entry in
  docs/security/exceptions.json (so an ignore cannot outlive its acceptance).
- The grype scans of app, clamav and db read their committed VEX files while
  keeping fail-build: true.
- Every VEX statement has an unexpired exception (<= 90 days) and pins exact
  package versions so an upstream bump makes the statement inert.
- The app image build deletes PIL/ImageMath, and no service installs a
  permissive TLS verify callback.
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
APP_VEX = json.loads((ROOT / "app" / "app-vex.json").read_text())
CLAMAV_VEX = json.loads((ROOT / "clamav" / "clamav-vex.json").read_text())
DB_VEX = json.loads((ROOT / "db" / "db-vex.json").read_text())

ALPINE_BUSYBOX_PURLS = [
    "pkg:apk/alpine/busybox@1.38.0-r13?arch=x86_64&distro=alpine-3.25.1",
    "pkg:apk/alpine/busybox-binsh@1.38.0-r13?arch=x86_64&distro=alpine-3.25.1&upstream=busybox",
    "pkg:apk/alpine/ssl_client@1.38.0-r13?arch=x86_64&distro=alpine-3.25.1&upstream=busybox",
]
ALPINE_OPENSSL_PURLS = [
    "pkg:apk/alpine/libcrypto3@3.5.10-r0?arch=x86_64&distro=alpine-3.25.1&upstream=openssl",
    "pkg:apk/alpine/libssl3@3.5.10-r0?arch=x86_64&distro=alpine-3.25.1&upstream=openssl",
]


def ignored_advisories() -> list[str]:
    """The ids on the ``ignore-vulns:`` block of the pip-audit step, comments excluded."""
    block = re.search(r"(?m)^(\s+)ignore-vulns:\s*\|\n((?:\1\s+\S.*\n?)+)", PIP_AUDIT)
    if block is None:
        return []
    return [line.strip() for line in block.group(2).splitlines() if line.strip() and not line.strip().startswith("#")]


def statements_by_vuln(vex: dict) -> dict[str, dict]:
    return {s["vulnerability"]["name"]: s for s in vex["statements"]}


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


class VexForTheGatingImages(unittest.TestCase):
    def test_grype_reads_each_vex_and_keeps_the_gate(self):
        for image, vex_path in (
            ("app", "app/app-vex.json"),
            ("clamav", "clamav/clamav-vex.json"),
            ("db", "db/db-vex.json"),
        ):
            with self.subTest(image=image):
                step = CI.split(f"name: Scan {image} SBOM with grype")[1].split("- name:")[0]
                self.assertIn(f"vex: {vex_path}", step)
                self.assertIn("fail-build: true", step)

    def test_app_vex_pins_pillow_to_exact_locked_version(self):
        by_vuln = statements_by_vuln(APP_VEX)
        self.assertEqual(set(by_vuln), {"GHSA-rr9w-vmjp-9cg9", "CVE-2026-157324", "CVE-2026-120664"})
        pillow = by_vuln["GHSA-rr9w-vmjp-9cg9"]
        self.assertEqual(pillow["status"], "not_affected")
        self.assertEqual(pillow["justification"], "vulnerable_code_not_present")
        lock = (ROOT / "app" / "requirements.txt").read_text()
        pinned = re.search(r"(?m)^pillow==([0-9.]+)", lock).group(1)
        self.assertEqual([p["@id"] for p in pillow["products"]], [f"pkg:pypi/pillow@{pinned}"],
                         "Pillow was bumped: remove the ignore, the exception, this statement and the module removal")

    def test_alpine_325_vex_statements_pin_exact_versions_and_have_unexpired_exceptions(self):
        today = dt.datetime.now(dt.timezone.utc).date()
        decided = dt.date(2026, 12, 31)
        for cve in ("CVE-2026-157324", "CVE-2026-120664"):
            entry = EXCEPTIONS.get(f"EXC-{cve}")
            self.assertIsNotNone(entry, f"{cve} is in VEX but has no entry in exceptions.json")
            expires = dt.date.fromisoformat(entry["expires"])
            self.assertGreater(expires, today, f"the acceptance of {cve} has expired: reassess or drop VEX (#392)")
            self.assertLessEqual((expires - decided).days, 90)
            self.assertTrue(entry["approved_by"] and entry["reassessment_trigger"])

        for label, vex, expected_cves in (
            ("app", APP_VEX, {"GHSA-rr9w-vmjp-9cg9", "CVE-2026-157324", "CVE-2026-120664"}),
            ("clamav", CLAMAV_VEX, {"CVE-2026-157324", "CVE-2026-120664"}),
            ("db", DB_VEX, {"CVE-2026-157324", "CVE-2026-120664"}),
        ):
            with self.subTest(image=label):
                by_vuln = statements_by_vuln(vex)
                self.assertEqual(set(by_vuln), expected_cves)
                busybox = by_vuln["CVE-2026-157324"]
                self.assertEqual(busybox["status"], "not_affected")
                self.assertEqual(busybox["justification"], "vulnerable_code_not_present")
                self.assertEqual([p["@id"] for p in busybox["products"]], ALPINE_BUSYBOX_PURLS)

                openssl = by_vuln["CVE-2026-120664"]
                self.assertEqual(openssl["status"], "not_affected")
                self.assertEqual(openssl["justification"], "vulnerable_code_not_in_execute_path")
                self.assertEqual([p["@id"] for p in openssl["products"]], ALPINE_OPENSSL_PURLS)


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

    def test_no_permissive_tls_verify_callback_exists_in_runtime_code(self):
        pattern = re.compile(r"\b(CERT_NONE|SSL_VERIFY_NONE|SSL_CTX_set_verify)\b|check_hostname\s*=\s*False")
        offenders = []
        for base in (ROOT / "app" / "doom", ROOT / "app" / "egress"):
            for path in base.rglob("*.py"):
                if pattern.search(path.read_text()):
                    offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [],
                         "Permissive TLS verification found: reassess CVE-2026-120664 acceptance (D-77)")


if __name__ == "__main__":
    unittest.main()
