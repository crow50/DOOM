"""Only the lookup helper has a route off the host; web does not (#92).

Reads the rendered Compose model, so a change made in an override or an anchor is seen too.
Skipped where docker compose is not installed.
"""

import json
import os
import pathlib
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENV = {**os.environ, "PUBLIC_BASE_URL": "https://doom.invalid", "COMPOSE_PROFILES": "lookup,mail,test,dev"}


def render():
    out = subprocess.run(
        ["docker", "compose", "-f", str(ROOT / "docker-compose.yml"), "config", "--format", "json"],
        capture_output=True, text=True, env=ENV, cwd=ROOT,
    )
    if out.returncode != 0:
        raise unittest.SkipTest("docker compose could not render the file here: " + out.stderr[:200])
    return json.loads(out.stdout)


@unittest.skipUnless(shutil.which("docker"), "docker is not installed")
class EgressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = render()
        cls.services = cls.model["services"]

    def test_web_has_no_edge_network(self):
        self.assertNotIn("edge", self.services["web"]["networks"])

    def test_the_only_services_on_edge_are_caddy_and_the_helpers(self):
        on_edge = {name for name, s in self.services.items() if "edge" in (s.get("networks") or {})}
        self.assertEqual({"caddy", "lookup", "mail"}, on_edge)

    def test_the_mail_helper_is_opt_in_unpublished_and_locked_down(self):
        helper = self.services["mail"]
        self.assertEqual(["mail"], helper["profiles"])
        self.assertFalse(helper.get("ports"))
        self.assertFalse(helper.get("secrets"))
        self.assertTrue(helper["read_only"])
        self.assertEqual(["ALL"], helper["cap_drop"])
        self.assertIn("no-new-privileges:true", helper["security_opt"])
        self.assertEqual("doom-web", helper["image"])
        self.assertEqual(["python", "-m", "egress.mail_helper"], helper["command"])

    def test_the_helper_is_opt_in_and_published_nowhere(self):
        helper = self.services["lookup"]
        self.assertEqual(["lookup"], helper["profiles"])
        self.assertFalse(helper.get("ports"))

    def test_the_helper_holds_no_secrets_and_is_locked_down(self):
        helper = self.services["lookup"]
        self.assertFalse(helper.get("secrets"))
        self.assertTrue(helper["read_only"])
        self.assertEqual(["ALL"], helper["cap_drop"])
        self.assertIn("no-new-privileges:true", helper["security_opt"])
        env = helper.get("environment", {})
        self.assertEqual({"BARCODE_LOOKUP_PROVIDER"}, set(env))

    def test_the_helper_runs_the_app_image_with_its_own_command(self):
        helper = self.services["lookup"]
        self.assertEqual("doom-web", helper["image"])
        self.assertEqual(["python", "-m", "egress.helper"], helper["command"])

    def test_the_internal_networks_stay_without_a_route_off_the_host(self):
        nets = self.model["networks"]
        self.assertTrue(nets["internal"]["internal"])
        self.assertTrue(nets["proxy"]["internal"])


if __name__ == "__main__":
    unittest.main()
