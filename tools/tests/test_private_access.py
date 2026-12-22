"""DOOM_EXTRA_HOSTS and DOOM_TRUSTED_PROXIES stay safe and stay in step (D-50).

Read as text, like the other tests here: the job that runs them installs no
Caddy and no YAML parser. What they hold in place is the shape that was proved
by running Caddy against a stub upstream - the extra names on `tls internal`, a
trusted-proxy list that is empty unless an operator fills it, and one shared
definition of a site so the two blocks cannot drift.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CADDYFILE = (ROOT / "caddy" / "Caddyfile").read_text()
COMPOSE = (ROOT / "docker-compose.yml").read_text()
ENV_EXAMPLE = (ROOT / ".env.example").read_text()
PRIVATE_ACCESS = (ROOT / "docs" / "PRIVATE-ACCESS.md").read_text()
CONF_D_README = (ROOT / "caddy" / "conf.d" / "README.md").read_text()


def blocks(text):
    """Top-level blocks of a Caddyfile as {header: body}, comments removed.

    A header is the text before the opening brace; blocks end at a closing
    brace in column 0, which is how this Caddyfile is written throughout.
    """
    lines = [re.sub(r"(?m)^\s*#.*$", "", line) for line in text.split("\n")]
    found, header, body = {}, None, []
    for line in lines:
        if header is None:
            if line.endswith("{") and not line.startswith((" ", "\t")):
                header, body = line[:-1].strip(), []
        elif line == "}":
            found[header] = "\n".join(body)
            header = None
        else:
            body.append(line)
    return found


BLOCKS = blocks(CADDYFILE)
EXTRA_DEFAULT = re.search(r"\{\$DOOM_EXTRA_HOSTS:([^}]+)\}", CADDYFILE).group(1)


class CaddyfileTests(unittest.TestCase):
    def test_both_sites_import_one_shared_definition(self):
        self.assertIn("(doom_site)", BLOCKS)
        main = BLOCKS["{$DOOM_DOMAIN:localhost}"]
        extra = BLOCKS["{$DOOM_EXTRA_HOSTS:%s}" % EXTRA_DEFAULT]
        for body in (main, extra):
            self.assertEqual(len(re.findall(r"(?m)^\s*import doom_site\s*$", body)), 1)

    def test_the_protections_live_in_the_shared_definition_only(self):
        shared = BLOCKS["(doom_site)"]
        own = BLOCKS["{$DOOM_DOMAIN:localhost}"] + BLOCKS["{$DOOM_EXTRA_HOSTS:%s}" % EXTRA_DEFAULT]
        for needle in (
            "request_body",
            "header -Server",
            "Strict-Transport-Security",
            "handle_errors",
            "reverse_proxy https://web:8000",
            "header_up X-Forwarded-For {client_ip}",
        ):
            self.assertIn(needle, shared, needle)
            self.assertNotIn(needle, own, "%s is copied into a site block, so it can drift" % needle)

    def test_extra_hosts_use_the_internal_ca_and_the_main_site_does_not(self):
        extra = BLOCKS["{$DOOM_EXTRA_HOSTS:%s}" % EXTRA_DEFAULT]
        self.assertRegex(extra, r"(?m)^\s*tls internal\b")
        # `tls internal` on the main block would take a public DOOM_DOMAIN off
        # Let's Encrypt.
        self.assertNotRegex(BLOCKS["{$DOOM_DOMAIN:localhost}"], r"tls\s+internal")

    def test_tls_floor_is_stated_on_both_sites(self):
        for header in ("{$DOOM_DOMAIN:localhost}", "{$DOOM_EXTRA_HOSTS:%s}" % EXTRA_DEFAULT):
            self.assertIn("protocols tls1.2 tls1.3", BLOCKS[header])

    def test_the_default_extra_host_is_a_reserved_name(self):
        # An address nothing can resolve, so the default adds no reachable name.
        self.assertTrue(EXTRA_DEFAULT.endswith(".invalid"), EXTRA_DEFAULT)

    def test_trusted_proxies_comes_from_the_environment_and_defaults_to_nobody(self):
        found = re.findall(r"(?m)^\s*trusted_proxies\b.*$", re.sub(r"(?m)^\s*#.*$", "", CADDYFILE))
        self.assertEqual([line.strip() for line in found], ["trusted_proxies static {$DOOM_TRUSTED_PROXIES:}"])

    def test_every_served_name_has_its_own_plaintext_redirect(self):
        # Automatic redirects are off (they would run ahead of the extra-host
        # redirect and drop the port), so a name with no block here would get
        # no redirect at all.
        self.assertRegex(BLOCKS[""], r"auto_https disable_redirects")
        self.assertIn("http://{$DOOM_DOMAIN:localhost}", BLOCKS)
        self.assertIn("{$DOOM_EXTRA_HOSTS:%s}" % EXTRA_DEFAULT, BLOCKS["http://"])
        for body in (BLOCKS["http://{$DOOM_DOMAIN:localhost}"], BLOCKS["http://"]):
            self.assertIn("import doom_redirect", body)
        self.assertIn("redir https://{host}:{$HTTPS_PORT:443}{uri} 308", BLOCKS["(doom_redirect)"])


class ComposeAndEnvTests(unittest.TestCase):
    def test_compose_passes_both_settings_to_caddy(self):
        caddy = COMPOSE.split("\n  caddy:\n", 1)[1].split("\n  web:\n", 1)[0]
        self.assertIn("DOOM_TRUSTED_PROXIES: ${DOOM_TRUSTED_PROXIES:-}", caddy)
        match = re.search(r"DOOM_EXTRA_HOSTS: \$\{DOOM_EXTRA_HOSTS:-([^}]*)\}", caddy)
        self.assertIsNotNone(match, "DOOM_EXTRA_HOSTS is not passed to caddy")
        # An empty value does not trigger Caddy's own default (only an unset
        # one does), so compose must carry the same inert default.
        self.assertEqual(match.group(1), EXTRA_DEFAULT)

    def test_env_example_documents_both_and_sets_neither(self):
        for name in ("DOOM_EXTRA_HOSTS", "DOOM_TRUSTED_PROXIES"):
            self.assertRegex(ENV_EXAMPLE, r"(?m)^#\s+%s=\S+" % name, "no example for %s" % name)
            self.assertNotRegex(ENV_EXAMPLE, r"(?m)^%s=" % name, "%s must stay unset by default" % name)


class DocsTests(unittest.TestCase):
    def test_the_tailscale_steps_are_the_ones_that_work(self):
        self.assertIn("sudo tailscale set --operator=$USER", PRIVATE_ACCESS)
        commands = re.findall(r"(?m)^tailscale serve .*$", PRIVATE_ACCESS)
        self.assertEqual(len(commands), 1)
        self.assertIn("--bg", commands[0])
        self.assertIn("--https=443", commands[0])
        # The backend must be a listed name: Serve sends the backend's host as
        # the TLS server name, and a loopback address sends none.
        target = re.search(r"https\+insecure://([^:/\s]+)", commands[0]).group(1)
        self.assertNotIn(target, ("127.0.0.1", "localhost", "::1"))

    def test_funnel_is_ruled_out_and_serve_is_the_only_publisher(self):
        self.assertRegex(PRIVATE_ACCESS, r"Do not use Funnel")
        self.assertNotRegex(PRIVATE_ACCESS, r"(?m)^\s*(sudo )?tailscale funnel (--|http|\d)")

    def test_the_conf_d_readme_no_longer_tells_operators_to_break_caddy(self):
        # `servers { trusted_proxies ... }` in conf.d collides with the
        # Caddyfile's own servers block and Caddy will not start.
        self.assertNotRegex(CONF_D_README, r"(?m)^\s*trusted_proxies static")
        self.assertIn("DOOM_TRUSTED_PROXIES", CONF_D_README)

    def test_the_decision_is_recorded_and_referenced(self):
        decisions = (ROOT / "docs" / "DECISIONS.md").read_text()
        self.assertRegex(decisions, r"(?m)^## D-50 ")
        for doc in ("THREAT-MODEL.md", "SECURITY.md"):
            self.assertIn("D-50", (ROOT / "docs" / doc).read_text())


if __name__ == "__main__":
    unittest.main()
