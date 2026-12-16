"""The topology C pre-flight: `make verify-public-reachability` (#38).

Three seams, each tested through its public function, with the resolver and the
local-port probe injected so nothing here touches a network:

  non_public_reason(address)         - why an address cannot be reached from outside
  nothing_to_check(domain, confd)    - when the check does not apply at all
  check(...)                         - the report lines and the exit code
  main(argv, env, ...)               - the make entry points, `up` hook included
"""
import io
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify_public_reachability as vpr

PUBLIC_V4 = "35.137.235.126"
PUBLIC_V6 = "2606:4700:4700::1111"


def resolver_for(*addresses):
    seen = []

    def resolve(host):
        seen.append(host)
        return list(addresses)

    resolve.seen = seen
    return resolve


def unresolvable(host):
    raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")


def probe(*open_ports):
    seen = []

    def listening(port):
        seen.append(port)
        return port in open_ports

    listening.seen = seen
    return listening


def run_check(resolver, listening, domain="doom.example.test", http=8080, https=8443):
    return vpr.check(domain, http, https, resolver, listening)


def lines_of(report):
    return [line for _level, line in report.lines]


class NonPublicReasonTests(unittest.TestCase):
    def test_public_addresses_have_no_reason(self):
        for address in (PUBLIC_V4, PUBLIC_V6, "100.128.0.1", "100.63.255.255"):
            with self.subTest(address=address):
                self.assertIsNone(vpr.non_public_reason(address))

    def test_private_loopback_and_link_local_are_named(self):
        cases = {
            "192.168.1.20": "private",
            "10.0.0.5": "private",
            "172.16.4.4": "private",
            "127.0.0.1": "loopback",
            "169.254.10.10": "link-local",
            "::1": "loopback",
            "fe80::1": "link-local",
            "fd12:3456::1": "private",
        }
        for address, word in cases.items():
            with self.subTest(address=address):
                self.assertIn(word, vpr.non_public_reason(address))

    def test_cgnat_range_is_called_out_as_cgnat(self):
        for address in ("100.64.0.1", "100.100.50.5", "100.127.255.254"):
            with self.subTest(address=address):
                self.assertIn("CGNAT", vpr.non_public_reason(address))

    def test_an_ipv4_mapped_ipv6_address_is_judged_as_the_ipv4_address(self):
        self.assertIn("private", vpr.non_public_reason("::ffff:10.0.0.1"))
        self.assertIsNone(vpr.non_public_reason("::ffff:" + PUBLIC_V4))

    def test_other_unroutable_addresses_are_not_public_either(self):
        for address in ("0.0.0.0", "224.0.0.1", "::"):
            with self.subTest(address=address):
                self.assertIsNotNone(vpr.non_public_reason(address))


class CheckTests(unittest.TestCase):
    def test_a_name_that_does_not_resolve_fails_and_says_so(self):
        report = run_check(unresolvable, probe(8080, 8443))
        self.assertEqual(report.exit_code, 1)
        failed = [text for level, text in report.lines if level == "fail"]
        self.assertEqual(len(failed), 1)
        self.assertIn("does not resolve", failed[0])
        self.assertIn("doom.example.test", failed[0])

    def test_an_empty_answer_is_the_same_as_not_resolving(self):
        report = run_check(resolver_for(), probe(8080, 8443))
        self.assertEqual(report.exit_code, 1)
        self.assertTrue(any("does not resolve" in t for l, t in report.lines if l == "fail"))

    def test_a_non_public_address_fails_and_names_the_address(self):
        for address in ("192.168.1.20", "127.0.0.1", "169.254.1.1", "100.64.9.9"):
            with self.subTest(address=address):
                report = run_check(resolver_for(address), probe(8080, 8443))
                self.assertEqual(report.exit_code, 1)
                failed = [t for l, t in report.lines if l == "fail"]
                self.assertEqual(len(failed), 1)
                self.assertIn(address, failed[0])

    def test_a_public_name_with_caddy_listening_passes(self):
        report = run_check(resolver_for(PUBLIC_V4), probe(8080, 8443))
        self.assertEqual(report.exit_code, 0)
        self.assertEqual([l for l, _ in report.lines if l == "fail"], [])
        text = "\n".join(lines_of(report))
        self.assertIn(PUBLIC_V4, text)
        # The forward the operator needs, with this host's actual ports.
        self.assertIn("external 80 -> this host:8080", text)
        self.assertIn("external 443 -> this host:8443", text)

    def test_caddy_not_listening_warns_but_does_not_fail(self):
        report = run_check(resolver_for(PUBLIC_V4), probe())
        self.assertEqual(report.exit_code, 0)
        warned = [t for l, t in report.lines if l == "warn"]
        self.assertTrue(any("8080" in t for t in warned), warned)
        self.assertTrue(any("8443" in t for t in warned), warned)

    def test_one_public_address_is_enough_and_the_other_is_a_warning(self):
        # Let's Encrypt retries over IPv4 when an IPv6 validation fails, so a
        # stray private AAAA beside a good A record is not a definite failure.
        report = run_check(resolver_for(PUBLIC_V4, "fd00::5"), probe(8080, 8443))
        self.assertEqual(report.exit_code, 0)
        warned = [t for l, t in report.lines if l == "warn"]
        self.assertTrue(any("fd00::5" in t for t in warned), warned)

    def test_the_last_line_always_says_outside_is_unverified(self):
        for resolver, open_ports in (
            (resolver_for(PUBLIC_V4), (8080, 8443)),
            (resolver_for(PUBLIC_V4), ()),
            (resolver_for("10.1.1.1"), (8080, 8443)),
            (unresolvable, ()),
        ):
            with self.subTest(resolver=resolver):
                last = run_check(resolver, probe(*open_ports)).lines[-1][1]
                self.assertIn("unverified", last.lower())
                self.assertIn("cellular", last)
                self.assertIn("80", last)
                self.assertIn("443", last)
                self.assertIn("hairpin", last.lower())

    def test_only_the_domain_is_resolved_and_only_the_local_ports_probed(self):
        resolver = resolver_for(PUBLIC_V4)
        listening = probe(8080, 8443)
        run_check(resolver, listening)
        self.assertEqual(resolver.seen, ["doom.example.test"])
        self.assertEqual(sorted(listening.seen), [8080, 8443])

    def test_default_ports_need_no_remap(self):
        report = run_check(resolver_for(PUBLIC_V4), probe(80, 443), http=80, https=443)
        text = "\n".join(lines_of(report))
        self.assertNotIn("80 -> 80", text)
        self.assertIn("80", text)


class NothingToCheckTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.confd = Path(self._dir.name)
        (self.confd / "site").mkdir()

    def test_localhost_and_an_unset_domain_have_nothing_to_check(self):
        for domain in ("localhost", "", None, "LOCALHOST", "app.localhost"):
            with self.subTest(domain=domain):
                self.assertIn("localhost", vpr.nothing_to_check(domain, self.confd))

    def test_a_public_name_with_no_other_tls_config_is_topology_c(self):
        self.assertIsNone(vpr.nothing_to_check("doom.example.test", self.confd))

    def test_acme_options_do_not_change_that(self):
        (self.confd / "acme.caddy").write_text(
            "email you@example.com\nacme_ca https://acme-staging-v02.api.letsencrypt.org/directory\n"
        )
        self.assertIsNone(vpr.nothing_to_check("doom.example.test", self.confd))

    def test_a_certificate_brought_here_means_no_acme_attempt(self):
        # Topology B: Caddy serves a certificate it was given.
        (self.confd / "site" / "tls.caddy").write_text(
            "tls /etc/caddy/certs/wildcard.pem /etc/caddy/certs/wildcard-key.pem\n"
        )
        self.assertIn("certificate", vpr.nothing_to_check("doom.example.test", self.confd))

    def test_a_commented_out_tls_line_does_not_count(self):
        (self.confd / "site" / "tls.caddy").write_text(
            "# tls /etc/caddy/certs/wildcard.pem /etc/caddy/certs/wildcard-key.pem\n"
        )
        self.assertIsNone(vpr.nothing_to_check("doom.example.test", self.confd))

    def test_a_trusted_proxy_means_something_else_terminates_tls(self):
        # Topology A.
        (self.confd / "trusted-proxy.caddy").write_text(
            "servers {\n\ttrusted_proxies static 172.18.0.0/16\n}\n"
        )
        self.assertIn("proxy", vpr.nothing_to_check("doom.example.test", self.confd))

    def test_a_missing_conf_d_is_not_an_error(self):
        self.assertIsNone(vpr.nothing_to_check("doom.example.test", self.confd / "absent"))


class MainTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.confd = Path(self._dir.name)

    def run_main(self, argv, env, resolver=None, listening=None):
        out = io.StringIO()
        code = vpr.main(
            argv,
            env,
            confd=self.confd,
            resolver=resolver or resolver_for(PUBLIC_V4),
            listening=listening or probe(8080, 8443),
            out=out,
        )
        return code, out.getvalue()

    ENV = {"DOOM_DOMAIN": "doom.example.test", "HTTP_PORT": "8080", "HTTPS_PORT": "8443"}

    def test_localhost_prints_that_there_is_nothing_to_check_and_exits_0(self):
        code, out = self.run_main([], {"DOOM_DOMAIN": "localhost"})
        self.assertEqual(code, 0)
        self.assertIn("nothing to check", out.lower())

    def test_unset_environment_means_localhost(self):
        code, out = self.run_main([], {})
        self.assertEqual(code, 0)
        self.assertIn("nothing to check", out.lower())

    def test_a_definite_failure_exits_non_zero(self):
        code, out = self.run_main([], self.ENV, resolver=unresolvable)
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)

    def test_a_passing_check_exits_zero_and_prints_the_report(self):
        code, out = self.run_main([], self.ENV)
        self.assertEqual(code, 0)
        self.assertIn(PUBLIC_V4, out)
        self.assertIn("unverified", out.lower())

    def test_a_port_that_is_not_a_number_fails_instead_of_crashing(self):
        code, out = self.run_main([], {**self.ENV, "HTTP_PORT": "eighty"})
        self.assertEqual(code, 1)
        self.assertIn("HTTP_PORT", out)
        self.assertIn("unverified", out.splitlines()[-1].lower())

    def test_warn_only_prints_nothing_for_localhost(self):
        code, out = self.run_main(["--warn-only"], {"DOOM_DOMAIN": "localhost"})
        self.assertEqual((code, out), (0, ""))

    def test_warn_only_prints_nothing_when_the_check_passes(self):
        code, out = self.run_main(["--warn-only"], self.ENV)
        self.assertEqual((code, out), (0, ""))

    def test_warn_only_prints_nothing_for_a_warning_alone(self):
        code, out = self.run_main(["--warn-only"], self.ENV, listening=probe())
        self.assertEqual((code, out), (0, ""))

    def test_warn_only_names_the_failed_check_points_at_the_checklist_and_exits_0(self):
        code, out = self.run_main(
            ["--warn-only"], self.ENV, resolver=resolver_for("192.168.1.20")
        )
        self.assertEqual(code, 0)          # never blocks `make up`
        self.assertIn("192.168.1.20", out)
        self.assertIn("topology C", out)
        self.assertIn("caddy/conf.d/README.md", out)

    def test_nothing_secret_is_printed(self):
        # Built, not written as a literal: a recognisable value under a key
        # named like a secret is what the repo's own scanners flag.
        planted = "pl" + "anted-" + "0123456789abcdef"
        env = {**self.ENV, "SECRET_KEY": planted, "POSTGRES_PASSWORD": planted,
               "REDIS_PASSWORD": planted}
        for resolver in (resolver_for(PUBLIC_V4), resolver_for("10.0.0.9"), unresolvable):
            with self.subTest(resolver=resolver):
                _code, out = self.run_main([], env, resolver=resolver)
                self.assertNotIn(planted, out)


if __name__ == "__main__":
    unittest.main()
