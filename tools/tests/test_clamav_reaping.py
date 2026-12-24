"""clamd must not be left as PID 1 without an init (#191).

freshclam daemonises, its first process exits, and a PID 1 that never wait()s
leaves it defunct for the life of the container. Two guards, each enough alone:
the compose service runs an init, and the entrypoint keeps freshclam in the
foreground so it never forks.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def clamav_service():
    text = (ROOT / "docker-compose.yml").read_text()
    match = re.search(r"^  clamav:\n(.*?)(?=^\S|^  \w[\w-]*:\n)", text, re.S | re.M)
    assert match, "no clamav service in docker-compose.yml"
    return match.group(1)


class ClamavReapingTests(unittest.TestCase):
    def test_the_service_runs_an_init(self):
        self.assertRegex(clamav_service(), r"(?m)^    init: true$")

    def test_hardening_is_unchanged(self):
        service = clamav_service()
        for line in ('user: "clamav"', "read_only: true", "- ALL", "no-new-privileges:true"):
            self.assertIn(line, service)

    def test_the_entrypoint_keeps_freshclam_in_the_foreground(self):
        script = (ROOT / "clamav" / "entrypoint.sh").read_text()
        self.assertRegex(script, r"(?m)^freshclam -d --foreground --stdout &$")


if __name__ == "__main__":
    unittest.main()
