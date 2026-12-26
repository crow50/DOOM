"""`make init` is tools/init-secrets.sh, which the release bundle also ships (#80).

One script, so a host with no checkout generates the same secrets, CA and certificates a
contributor does. These tests need openssl and nothing else.
"""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "init-secrets.sh"
FILES = ["secret_key", "postgres_password", "app_db_password", "redis_password", "redis.conf",
         "internal_ca.crt", "internal_ca.key", "totp_key",
         "db_tls.crt", "db_tls.key", "cache_tls.crt", "cache_tls.key", "web_tls.crt", "web_tls.key"]


def run(cwd):
    return subprocess.run(["sh", str(SCRIPT)], cwd=cwd, capture_output=True, text=True, check=True)


class InitScript(unittest.TestCase):
    def test_make_init_runs_the_script(self):
        makefile = (ROOT / "Makefile").read_text()
        self.assertIn("init: ## ", makefile)
        recipe = makefile.split("\ninit: ## ", 1)[1].split("\n\n", 1)[0]
        self.assertIn("tools/init-secrets.sh", recipe)
        self.assertNotIn("openssl", recipe, "the recipe must not grow a second copy of the script")

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_generates_everything_with_the_documented_modes_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(ROOT / ".env.example", tmp)
            run(tmp)
            secrets = Path(tmp, "secrets")
            self.assertEqual(stat.S_IMODE(secrets.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(Path(tmp, ".env").stat().st_mode), 0o600)
            for name in FILES:
                self.assertEqual(stat.S_IMODE((secrets / name).stat().st_mode), 0o444, name)
            self.assertNotIn("=CHANGE_ME", Path(tmp, ".env").read_text())
            before = {n: (secrets / n).read_bytes() for n in FILES}
            second = run(tmp)
            self.assertIn("already set, leaving it alone", second.stdout)
            self.assertEqual(before, {n: (secrets / n).read_bytes() for n in FILES})
            os.chmod(secrets, 0o700)


if __name__ == "__main__":
    unittest.main()
