"""The one-shot migrate service and the admin-credential boundary (#41, #50).

``web`` must never hold the schema owner's password (T-35: "the application
never holds admin credentials"), and must not start before ``migrate`` has
completed. Both are read from ``docker compose config``, so they hold for what
Compose would actually run. Skipped where Docker Compose is not installed; CI's
runners have it.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def render(*profiles):
    """The compose file as Compose resolves it. No secrets/ or .env needed."""
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy(ROOT / "docker-compose.yml", tmp)
        env = {**os.environ, "PUBLIC_BASE_URL": "https://example.invalid"}
        flags = [arg for p in profiles for arg in ("--profile", p)]
        out = subprocess.run(
            ["docker", "compose", *flags, "config", "--format", "json"],
            cwd=tmp, env=env, capture_output=True, text=True, check=True,
        )
    return json.loads(out.stdout)["services"]


def render_with_profile(profile):
    return render(profile)


def secret_names(service):
    return {s["source"] if isinstance(s, dict) else s for s in service.get("secrets") or []}


@unittest.skipUnless(shutil.which("docker"), "docker compose is not installed")
class MigrateServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.services = render()
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            raise unittest.SkipTest("docker compose config is unavailable: %s" % exc)

    def test_web_does_not_hold_the_admin_password(self):
        web = self.services["web"]
        self.assertNotIn("doom_postgres_password", secret_names(web))
        env = web.get("environment") or {}
        self.assertFalse([k for k in env if k.startswith("DB_CONNECT")], "web signs in as the app role only")

    def test_migrate_holds_the_admin_password_as_a_file_and_not_the_app_password(self):
        migrate = self.services["migrate"]
        self.assertIn("doom_postgres_password", secret_names(migrate))
        self.assertNotIn("doom_app_db_password", secret_names(migrate))
        env = migrate["environment"]
        self.assertEqual(env["DB_CONNECT_PASSWORD_FILE"], "/run/secrets/doom_postgres_password")
        self.assertNotIn("DATABASE_URL", env)

    def test_migrate_still_names_the_app_role_for_the_privilege_rules(self):
        # db-grants revokes from APP_DB_USER, so migrate signing in as the admin
        # must not rename it, or the REVOKE would hit the schema owner.
        env = self.services["migrate"]["environment"]
        self.assertEqual(env["APP_DB_USER"], self.services["web"]["environment"]["APP_DB_USER"])
        self.assertNotEqual(env["DB_CONNECT_USER"], env["APP_DB_USER"])

    def test_web_waits_for_migrate_to_complete_successfully(self):
        depends = self.services["web"]["depends_on"]
        self.assertEqual(depends["migrate"]["condition"], "service_completed_successfully")

    def test_migrate_runs_once_and_does_not_restart(self):
        migrate = self.services["migrate"]
        self.assertEqual(migrate["restart"], "no")
        self.assertEqual(migrate["command"], ["flask", "db-deploy"])

    def test_migrate_is_hardened_like_web(self):
        migrate = self.services["migrate"]
        self.assertTrue(migrate["read_only"])
        self.assertEqual(migrate["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", migrate["security_opt"])
        self.assertNotIn("ports", migrate)
        self.assertEqual(list(migrate["networks"]), ["internal"])


@unittest.skipUnless(shutil.which("docker"), "docker compose is not installed")
class MigrateDevServiceTests(unittest.TestCase):
    """`make migrate` and `make baseline` run through migrate-dev (#51)."""

    @classmethod
    def setUpClass(cls):
        try:
            cls.services = render_with_profile("dev")
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            raise unittest.SkipTest("docker compose config is unavailable: %s" % exc)

    def test_migrate_dev_is_developer_only(self):
        # Behind a profile, so make up never starts it.
        self.assertNotIn("migrate-dev", render())
        self.assertIn("migrate-dev", self.services)

    def test_migrate_dev_has_the_admin_password_as_a_file_and_web_does_not(self):
        dev = self.services["migrate-dev"]
        self.assertIn("doom_postgres_password", secret_names(dev))
        self.assertNotIn("doom_postgres_password", secret_names(self.services["web"]))
        self.assertEqual(dev["environment"]["DB_CONNECT_PASSWORD_FILE"], "/run/secrets/doom_postgres_password")

    def test_migrate_dev_can_write_the_migration_it_generates(self):
        dev = self.services["migrate-dev"]
        self.assertFalse(dev.get("read_only"))
        self.assertEqual(dev["user"], "root")

    def test_the_recipes_use_the_service_and_pass_no_secret(self):
        makefile = (ROOT / "Makefile").read_text()
        for target in ("migrate", "baseline"):
            start = makefile.index("\n%s:" % target)
            recipe = makefile[start:makefile.index("\n.PHONY", start + 1)]
            self.assertIn("migrate-dev", recipe, target)
            self.assertNotIn("docker run", recipe, target)
            self.assertNotRegex(recipe, r"(?<![\w-])-e\s+\w+=", target)
        self.assertNotIn("ADMIN_DSN", makefile)


if __name__ == "__main__":
    unittest.main()
