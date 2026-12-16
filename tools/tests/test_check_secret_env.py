"""The 6.4.1 static check: a secret value must not reach a container's
environment, command or entrypoint, or a Makefile argv.

Three seams, each tested through its public function:

  compose_leaks(render, secrets)   - a rendered Compose config, as a dict
  makefile_leaks(text)             - the text of a Makefile
  evaluate(found, allowlist)       - the ratchet: what fails, and the report

The fixtures plant a recognisable fake secret. Nothing here reads secrets/.
"""
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_secret_env as check

# Built, not written out as name/value literals: a literal under a key named
# like a secret is what gitleaks flags, and these are not secrets.
SECRETS = {
    name: "%s-planted-%s" % (prefix, "0123456789abcdef")
    for name, prefix in (("secret_key", "sk"), ("postgres_password", "pg"),
                         ("app_db_password", "app"), ("redis_password", "rd"))
}


def render(**services):
    return {"services": services}


class ComposeRenderTests(unittest.TestCase):
    def test_clean_render_has_no_leaks(self):
        r = render(web={"environment": {"SECRET_KEY_FILE": "/run/secrets/doom_secret_key"}},
                   db={"command": ["postgres", "-c", "ssl=on"]})
        self.assertEqual(check.compose_leaks(r, SECRETS), set())

    def test_secret_in_an_environment_value_is_found(self):
        dsn = "postgresql://u:%s@db/x" % SECRETS["postgres_password"]
        r = render(test={"environment": {"DATABASE_URL": dsn}})
        self.assertEqual(check.compose_leaks(r, SECRETS),
                         {"compose:test:postgres_password"})

    def test_secret_in_command_or_entrypoint_is_found_as_list_or_string(self):
        r = render(
            cache={"command": ["redis-server", "--requirepass", SECRETS["redis_password"]]},
            db={"entrypoint": "sh -c 'x=%s'" % SECRETS["secret_key"]},
        )
        self.assertEqual(check.compose_leaks(r, SECRETS),
                         {"compose:cache:redis_password", "compose:db:secret_key"})

    def test_one_finding_per_service_and_secret(self):
        v = SECRETS["redis_password"]
        r = render(test={"environment": {"A": v, "B": "x" + v}})
        self.assertEqual(check.compose_leaks(r, SECRETS), {"compose:test:redis_password"})

    def test_an_empty_secret_never_matches(self):
        r = render(web={"environment": {"A": "anything"}})
        self.assertEqual(check.compose_leaks(r, {"secret_key": ""}), set())


class MakefileScanTests(unittest.TestCase):
    def leaks(self, recipe):
        return check.makefile_leaks("target:\n" + recipe)

    def test_dash_e_carrying_a_secret_variable_is_found(self):
        cases = {
            '\tdocker run -e DATABASE_URL="$(ADMIN_DSN)" img': "makefile:target:DATABASE_URL",
            '\tdocker run -e SECRET_KEY="$(SECRET_KEY)" img': "makefile:target:SECRET_KEY",
            '\tdocker run -e X="$$REDIS_PASSWORD" img': "makefile:target:X",
            '\tdocker run -e R="rediss://:$(REDIS_PASSWORD)@cache" img': "makefile:target:R",
        }
        for line, key in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.leaks(line), {key})

    def test_pgpassword_passed_with_dash_e_is_found(self):
        self.assertEqual(
            self.leaks("\t$(COMPOSE) exec -e PGPASSWORD=$(APP_DB_PASSWORD) db psql"),
            {"makefile:target:PGPASSWORD"})

    def test_pgpassword_with_a_make_expansion_is_found_without_dash_e(self):
        self.assertEqual(self.leaks("\tPGPASSWORD=$(APP_DB_PASSWORD) psql"),
                         {"makefile:target:PGPASSWORD"})

    def test_any_other_pgpassword_assignment_is_found(self):
        for line in ("\tPGPASSWORD=hunter2 psql",
                     "\tPGPASSWORD=$$APP_DB_PASSWORD psql",
                     "\tsh -c 'PGPASSWORD=\"$$(cat /tmp/pw)\" psql'"):
            with self.subTest(line=line):
                self.assertEqual(self.leaks(line), {"makefile:target:PGPASSWORD"})

    def test_pgpassword_read_inside_the_container_is_not_a_leak(self):
        line = ("\t$(COMPOSE) exec db sh -c "
                "'PGPASSWORD=\"$$(cat /run/secrets/doom_app_db_password)\" exec psql' sh")
        self.assertEqual(self.leaks(line), set())

    def test_non_secret_dash_e_and_file_variables_are_clean(self):
        for line in ('\tdocker run -e PUBLIC_BASE_URL="$(PUBLIC_BASE_URL)" img',
                     "\tdocker run -e SECRET_KEY_FILE=/run/secrets/doom_secret_key img"):
            with self.subTest(line=line):
                self.assertEqual(self.leaks(line), set())

    def test_continuation_lines_are_joined(self):
        text = 'up:\n\tdocker run \\\n\t\t-e SECRET_KEY="$(SECRET_KEY)" \\\n\t\timg\n'
        self.assertEqual(check.makefile_leaks(text), {"makefile:up:SECRET_KEY"})

    def test_a_definition_outside_a_recipe_is_not_scanned(self):
        text = 'ADMIN_DSN := postgresql://$(POSTGRES_ADMIN_USER):$(POSTGRES_PASSWORD)@db\n'
        self.assertEqual(check.makefile_leaks(text), set())

    def test_the_same_site_twice_in_a_target_is_one_finding(self):
        recipe = ('\tdocker run -e DATABASE_URL="$(ADMIN_DSN)" a\n'
                  '\tdocker run -e DATABASE_URL="$(ADMIN_DSN)" b\n')
        self.assertEqual(self.leaks(recipe), {"makefile:target:DATABASE_URL"})


class RatchetTests(unittest.TestCase):
    def test_a_leak_not_on_the_list_fails(self):
        problems = check.evaluate({"compose:test:redis_password"}, {})
        self.assertEqual(len(problems), 1)
        self.assertIn("compose:test:redis_password", problems[0])

    def test_a_listed_leak_passes(self):
        self.assertEqual(
            check.evaluate({"compose:test:redis_password"},
                           {"compose:test:redis_password": "#1"}), [])

    def test_a_list_entry_that_no_longer_leaks_fails(self):
        problems = check.evaluate(set(), {"compose:test:redis_password": "#1"})
        self.assertEqual(len(problems), 1)
        self.assertIn("compose:test:redis_password", problems[0])
        self.assertIn("#1", problems[0])

    def test_allowlist_parsing_needs_an_issue_per_entry(self):
        parsed = check.parse_allowlist(
            "# comment\n\ncompose:test:redis_password  #1\n")
        self.assertEqual(parsed, {"compose:test:redis_password": "#1"})
        with self.assertRaises(ValueError):
            check.parse_allowlist("compose:test:redis_password\n")


class ReportTests(unittest.TestCase):
    def test_failure_output_names_service_and_file_but_never_a_value(self):
        dsn = "postgresql://u:%s@db/x" % SECRETS["postgres_password"]
        r = render(test={"environment": {"DATABASE_URL": dsn,
                                         "REDIS_URL": SECRETS["redis_password"]}})
        found = check.compose_leaks(r, SECRETS)
        out = "\n".join(check.evaluate(found, {}))
        self.assertIn("test", out)
        self.assertIn("postgres_password", out)
        for value in SECRETS.values():
            self.assertNotIn(value, out)
        self.assertNotIn("DATABASE_URL", out)

    def test_a_compose_failure_message_has_secret_values_redacted(self):
        failed = subprocess.CompletedProcess(
            [], 1, stdout="", stderr="bad value %s in config" % SECRETS["redis_password"])
        with mock.patch.object(check.subprocess, "run", return_value=failed):
            with self.assertRaises(check.CheckError) as ctx:
                check.compose_render(SECRETS)
        self.assertNotIn(SECRETS["redis_password"], str(ctx.exception))
        self.assertIn("<redacted>", str(ctx.exception))

    def test_a_render_that_cannot_be_parsed_does_not_echo_it(self):
        with self.assertRaises(check.CheckError) as ctx:
            check.parse_render("not json " + SECRETS["secret_key"])
        self.assertNotIn(SECRETS["secret_key"], str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
