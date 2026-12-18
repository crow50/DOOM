"""`make scorecard` and `make scorecard-local` (#98), run for real against a fake
`docker` and `gh`: what reaches the container, and what never does.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PINNED = r"ghcr\.io/ossf/scorecard:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}"
TOKEN = "planted-" + "0123456789abcdef"

# Appends each call to a log: its arguments, the token it inherited, and, for
# `docker cp -`, the files in the tar stream it was given.
FAKE_DOCKER = """#!/usr/bin/env python3
import json, os, sys, tarfile
call = {"argv": sys.argv[1:], "token": os.environ.get("GITHUB_AUTH_TOKEN"), "copied": {}}
if sys.argv[1:3] == ["cp", "-"]:
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
        for member in tar:
            if member.isfile():
                call["copied"][member.name] = tar.extractfile(member).read().decode()
with open(os.environ["DOCKER_LOG"], "a") as log:
    log.write(json.dumps(call) + "\\n")
if sys.argv[1] == "create":
    print("fake-container-id")
if sys.argv[1] == os.environ.get("DOCKER_FAILS"):
    sys.exit(1)
"""


class ScorecardTargetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name) / "repo"
        self.bin = Path(tmp.name) / "bin"
        self.log = Path(tmp.name) / "docker.log"
        self.repo.mkdir()
        self.bin.mkdir()
        self._fake("docker", FAKE_DOCKER)
        self._fake("gh", "#!/bin/sh\necho %s\n" % TOKEN)

        shutil.copy(ROOT / "Makefile", self.repo / "Makefile")
        (self.repo / "tracked.txt").write_text("committed\n")
        self._git("init", "-q")
        self._git("add", "Makefile", "tracked.txt")
        self._git("-c", "user.name=t", "-c", "user.email=t@localhost",
                  "-c", "commit.gpgsign=false", "commit", "-qm", "base")
        # What a working tree holds and a commit does not.
        (self.repo / "tracked.txt").write_text("edited, not committed\n")
        (self.repo / ".env").write_text("PLANTED=1\n")
        (self.repo / "secrets").mkdir()
        (self.repo / "secrets" / "secret_key").write_text("planted\n")

    def _fake(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o755)

    def _git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True)

    def make(self, target, **extra):
        env = {k: v for k, v in os.environ.items()
               if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "GITHUB_AUTH_TOKEN")}
        env["PATH"] = "%s:%s" % (self.bin, env["PATH"])
        env["DOCKER_LOG"] = str(self.log)
        env.update(extra)
        return subprocess.run(["make", "-C", str(self.repo), target], env=env,
                              capture_output=True, text=True)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_remote_run_takes_the_token_from_gh_and_shows_it_to_nobody(self):
        result = self.make("scorecard")
        self.assertEqual(result.returncode, 0, result.stderr)
        call, = self.calls()
        self.assertEqual(call["token"], TOKEN)
        self.assertNotIn(TOKEN, " ".join(call["argv"]))
        self.assertNotIn(TOKEN, result.stdout + result.stderr)
        self.assertIn("GITHUB_AUTH_TOKEN", call["argv"])
        self.assertIn("--repo=github.com/crow50/DOOM", call["argv"])
        self.assertIn("--show-details", call["argv"])

    def test_remote_run_stops_when_gh_has_no_token(self):
        self._fake("gh", "#!/bin/sh\nexit 1\n")
        result = self.make("scorecard")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [], "scorecard ran without a token")
        self.assertIn("gh auth login", result.stdout + result.stderr)

    def test_local_run_gives_the_container_the_last_commit_and_nothing_else(self):
        result = self.make("scorecard-local")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        copied = {name: body for call in calls for name, body in call["copied"].items()}
        self.assertEqual(sorted(copied), ["src/Makefile", "src/tracked.txt"])
        self.assertEqual(copied["src/tracked.txt"], "committed\n")
        create = next(c["argv"] for c in calls if c["argv"][0] == "create")
        self.assertIn("--local=/src", create)
        for call in calls:
            # No host path at all: nothing of the working tree can be reached.
            self.assertFalse({"-v", "--volume", "--mount"} & set(call["argv"]))
            self.assertIsNone(call["token"])
        self.assertEqual(calls[-1]["argv"], ["start", "-a", "fake-container-id"])

    def test_local_run_leaves_no_container_behind_when_the_copy_fails(self):
        result = self.make("scorecard-local", DOCKER_FAILS="cp")
        self.assertNotEqual(result.returncode, 0)
        ran = [call["argv"] for call in self.calls()]
        self.assertNotIn("start", [argv[0] for argv in ran])
        self.assertEqual(ran[-1], ["rm", "fake-container-id"])

    def test_both_run_the_same_digest_pinned_image(self):
        for target in ("scorecard", "scorecard-local"):
            self.assertEqual(self.make(target).returncode, 0)
        images = [a for call in self.calls() for a in call["argv"] if re.fullmatch(PINNED, a)]
        self.assertEqual(len(images), 2)
        self.assertEqual(images[0], images[1])


class ScorecardImageUpdateTests(unittest.TestCase):
    """A custom manager whose pattern matches nothing is silent: the pin just
    never moves again."""

    def test_renovate_can_read_the_image_pin_in_the_makefile(self):
        config = json.loads((ROOT / ".github" / "renovate.json").read_text())
        makefile = (ROOT / "Makefile").read_text()
        found = []
        for manager in config["customManagers"]:
            if not any(re.search(p.strip("/"), "Makefile")
                       for p in manager["managerFilePatterns"]):
                continue
            for pattern in manager["matchStrings"]:
                found += [m.groupdict() for m in
                          re.finditer(pattern.replace("(?<", "(?P<"), makefile)]
        self.assertEqual([f["depName"] for f in found], ["ghcr.io/ossf/scorecard"])
        self.assertRegex(found[0]["currentValue"], r"^v\d+\.\d+\.\d+$")
        self.assertRegex(found[0]["currentDigest"], r"^sha256:[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
