"""The release bundle's compose file runs published images and needs no checkout (#80, slice C)."""
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release_bundle as rb  # noqa: E402

ROOT = rb.ROOT
HEX = "a" * 64
APP = f"ghcr.io/crow50/doom-organizer@sha256:{HEX}"
DB = f"ghcr.io/crow50/doom-db@sha256:{'b' * 64}"
CLAMAV = f"ghcr.io/crow50/doom-clamav@sha256:{'c' * 64}"
SOURCE = (ROOT / "docker-compose.yml").read_text()


def rendered():
    return rb.render_compose(SOURCE, APP, DB, CLAMAV)


def resolved(text):
    """The services as Compose resolves them (no secrets/ or .env needed), or skip where Compose is absent."""
    if not shutil.which("docker"):
        raise unittest.SkipTest("needs docker compose")
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "docker-compose.yml").write_text(text)
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "PUBLIC_BASE_URL": "https://example.invalid"}
        out = subprocess.run(["docker", "compose", "--profile", "dev", "--profile", "test", "--profile", "lookup", "--profile", "mail",
                              "config", "--format", "json"], cwd=tmp, env=env, capture_output=True, text=True)
        if out.returncode:
            raise unittest.SkipTest("docker compose unavailable here: " + out.stderr[:200])
        # Compose makes bind-mount sources absolute; the temporary directory is not part of the answer
        return json.loads(out.stdout.replace(tmp, "."))["services"]


class Render(unittest.TestCase):
    def setUp(self):
        self.doc = resolved(rendered())

    def test_every_image_of_ours_is_the_given_digest(self):
        self.assertEqual(self.doc["web"]["image"], APP)
        self.assertEqual(self.doc["migrate"]["image"], APP)
        self.assertEqual(self.doc["lookup"]["image"], APP)
        self.assertEqual(self.doc["mail"]["image"], APP)
        self.assertEqual(self.doc["db"]["image"], DB)
        self.assertEqual(self.doc["clamav"]["image"], CLAMAV)

    def test_nothing_needs_a_checkout_or_a_build(self):
        for name, service in self.doc.items():
            for key in ("build", "extends", "pull_policy"):
                self.assertNotIn(key, service, f"{name}.{key}")

    def test_developer_services_are_left_out_and_the_rest_kept(self):
        source = set(resolved(SOURCE))
        self.assertEqual(set(self.doc), source - set(rb.DEV_ONLY))
        self.assertEqual(set(rb.DEV_ONLY) - set(source), set())

    def test_everything_but_the_image_lines_is_carried_over(self):
        source, out = resolved(SOURCE), self.doc
        for name in out:
            for key in set(source[name]) - {"build", "image", "pull_policy"}:
                self.assertEqual(out[name][key], source[name][key], f"{name}.{key}")
        self.assertIn("ASVS 6.4.1", rendered(), "comments are the operator's documentation, keep them")

    def test_the_rendered_file_passes_its_own_check(self):
        files = {p for p in rb.tracked("caddy")} | {p for p in rb.tracked("db/init")}
        init = (ROOT / "tools/init-secrets.sh").read_text()
        self.assertEqual(rb.problems(rendered(), lambda p: any(f == p or f.startswith(p.rstrip("/") + "/") for f in files), init), [])

    def test_a_compose_file_of_another_shape_is_refused_not_guessed_at(self):
        with self.assertRaises(ValueError):
            rb.render_compose(SOURCE.replace("    image: doom-web\n    build:", "    image: doom-web\n    xbuild:", 1), APP, DB, CLAMAV)
        with self.assertRaises(ValueError):
            rb.render_compose(SOURCE.replace("\n  clamav:\n", "\n  clamav2:\n", 1), APP, DB, CLAMAV)


class Check(unittest.TestCase):
    INIT = (ROOT / "tools/init-secrets.sh").read_text()

    def test_it_finds_an_unpinned_image_a_build_and_a_missing_mount(self):
        text = rendered().replace(f"image: {DB}", "image: ghcr.io/crow50/doom-db:main", 1)
        text = text.replace(f"image: {CLAMAV}", "build:\n      context: ./clamav", 1)
        found = "\n".join(rb.problems(text, lambda p: p.startswith("db/"), self.INIT))
        self.assertIn("db: image ghcr.io/crow50/doom-db:main is not pinned", found)
        self.assertIn("clamav: no image", found)
        self.assertIn("clamav: build", found)
        self.assertIn("caddy: mounts ./caddy/Caddyfile", found)

    def test_a_secret_that_init_does_not_make_is_found(self):
        found = rb.problems(rendered().replace("./secrets/totp_key", "./secrets/nothing_makes_this"),
                            lambda p: False, self.INIT)
        self.assertTrue(any("nothing_makes_this" in f for f in found), found)


class Build(unittest.TestCase):
    def files(self):
        return rb.build("9.9.9", APP, DB, CLAMAV)

    def test_contents_modes_and_no_key_material(self):
        files = self.files()
        for need in ("docker-compose.yml", ".env.example", "init.sh", "README.md", "MANIFEST.json",
                     "caddy/Caddyfile", "db/init/00-hba.sh", "db/init/01-roles.sh"):
            self.assertIn(need, files)
        self.assertEqual(files["init.sh"][1], 0o755)
        self.assertEqual(files["db/init/01-roles.sh"][1], 0o755)
        for path in files:
            self.assertFalse(path.startswith("secrets/") or path in (".env",) or path.endswith((".key", ".crt", ".pem")), path)

    def test_manifest_names_the_images_and_hashes_every_other_file(self):
        files = self.files()
        manifest = json.loads(files["MANIFEST.json"][0])
        self.assertEqual(manifest["images"], {"app": APP, "db": DB, "clamav": CLAMAV})
        self.assertEqual(set(manifest["files"]), set(files) - {"MANIFEST.json"})

    def test_the_archive_is_reproducible_and_unpacks_to_a_checked_bundle(self):
        files = self.files()
        first, second = rb.archive("9.9.9", files), rb.archive("9.9.9", self.files())
        self.assertEqual(first, second)
        with tempfile.TemporaryDirectory() as tmp:
            with tarfile.open(fileobj=io.BytesIO(first)) as tar:
                names = tar.getnames()
                self.assertTrue(all(n.startswith("doom-9.9.9/") for n in names), names)
                tar.extractall(tmp, filter="data")
            rb.cmd_check(type("A", (), {"dir": str(Path(tmp, "doom-9.9.9"))}))

    def test_refuses_refs_that_are_not_digest_pinned(self):
        with self.assertRaises(SystemExit):
            rb.build("9.9.9", "ghcr.io/crow50/doom-organizer:main", DB, CLAMAV)
        with self.assertRaises(SystemExit):
            rb.build("9.9.9", APP, DB.replace("doom-db", "doom-other"), CLAMAV)


class Candidate(unittest.TestCase):
    def test_an_unreviewed_candidate_makes_no_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "candidate.json")
            path.write_text(json.dumps({"registry_ref": APP, "support_images": None}))
            old, rb.rc.CANDIDATE = rb.rc.CANDIDATE, path
            try:
                with self.assertRaises(SystemExit) as caught:
                    rb.refs_from_candidate()
            finally:
                rb.rc.CANDIDATE = old
        self.assertIn("reviewed identity", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
