"""The proxy writes no access log, so it cannot log a path or a query string (#283).

Caddy writes an access log only when the Caddyfile has a log directive. DOOM's has
none, and app/tests/test_logs_carry_no_content.py proves the application's and
gunicorn's logs carry no content. If a log directive is ever added, this fails so
that it is reviewed against that test first: a proxy access log would record every
request path and query string, which the application log deliberately drops.
"""

import pathlib
import unittest

CADDYFILE = pathlib.Path(__file__).resolve().parents[2] / "caddy" / "Caddyfile"


class CaddyAccessLog(unittest.TestCase):
    def test_there_is_no_log_directive(self):
        directives = [
            line.strip() for line in CADDYFILE.read_text().splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        found = [d for d in directives if d == "log" or d.startswith(("log ", "log{"))]
        self.assertEqual(
            found, [],
            "the Caddyfile now has a log directive: make sure it records no path or "
            "query string, then extend app/tests/test_logs_carry_no_content.py to cover it",
        )

    def test_the_file_is_the_one_we_think_it_is(self):
        self.assertTrue(CADDYFILE.exists())
        self.assertIn("reverse_proxy", CADDYFILE.read_text())


if __name__ == "__main__":
    unittest.main()
