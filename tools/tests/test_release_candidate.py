"""The reviewed identity of db and clamav is checked against the registry (#80 slice B, D-67)."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release_candidate as rc

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/build-and-push-container.yml").read_text()


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class FakeRegistry:
    """Serves manifests by digest reference, as `imagetools inspect --raw` would."""

    def __init__(self):
        self.blobs = {}
        self.tags = {}

    def add_image(self, name, config):
        raw = json.dumps({"schemaVersion": 2, "config": {"digest": config}}).encode()
        self.blobs[f"ghcr.io/crow50/doom-{name}@{digest(raw)}"] = raw
        return digest(raw)

    def add_index(self, name, children, tag=None):
        manifests = [{"digest": d, "platform": {"os": o, "architecture": a}} for d, o, a in children]
        raw = json.dumps({"schemaVersion": 2, "manifests": manifests}).encode()
        ref = f"ghcr.io/crow50/doom-{name}@{digest(raw)}"
        self.blobs[ref] = raw
        if tag:
            self.tags[f"ghcr.io/crow50/doom-{name}:{tag}"] = raw
        return ref

    def __call__(self, ref):
        if ref in self.tags:
            return self.tags[ref]
        return self.blobs[ref]


def registry_with(names=rc.SUPPORT):
    reg, stanza = FakeRegistry(), {}
    for name in names:
        amd = reg.add_image(name, "sha256:" + "a" * 64)
        arm = reg.add_image(name, "sha256:" + "b" * 64)
        att = reg.add_image(name, "sha256:" + "e" * 64)
        ref = reg.add_index(name, [(amd, "linux", "amd64"), (att, "unknown", "unknown"), (arm, "linux", "arm64")],
                            tag="main-abc")
        stanza[name] = {"registry_ref": ref, "platforms": {"linux/amd64": "sha256:" + "a" * 64,
                                                            "linux/arm64": "sha256:" + "b" * 64}}
    return reg, stanza


class ReleaseCandidateTests(unittest.TestCase):
    def test_a_proposal_for_a_tag_verifies(self):
        reg, _ = registry_with()
        stanza = rc.propose("main-abc", reg)
        self.assertEqual(set(stanza), {"db", "clamav"})
        self.assertEqual(rc.verify(stanza, reg), [])

    def test_a_matching_stanza_verifies(self):
        reg, stanza = registry_with()
        self.assertEqual(rc.verify(stanza, reg), [])

    def test_a_changed_image_id_is_refused(self):
        reg, stanza = registry_with()
        stanza["db"]["platforms"]["linux/arm64"] = "sha256:" + "f" * 64
        self.assertTrue(any("linux/arm64" in p for p in rc.verify(stanza, reg)))

    def test_an_index_that_does_not_hash_to_its_reference_is_refused(self):
        reg, stanza = registry_with()
        ref = stanza["clamav"]["registry_ref"]
        reg.blobs[ref] = reg.blobs[ref] + b" "
        self.assertTrue(any("does not hash" in p for p in rc.verify(stanza, reg)))

    def test_an_index_missing_a_platform_is_refused(self):
        reg = FakeRegistry()
        amd = reg.add_image("db", "sha256:" + "a" * 64)
        ref = reg.add_index("db", [(amd, "linux", "amd64")])
        _, stanza = registry_with()
        stanza["db"] = {"registry_ref": ref, "platforms": stanza["db"]["platforms"]}
        self.assertTrue(any("no linux/arm64" in p for p in rc.verify(stanza, reg)))

    def test_a_tag_is_not_an_identity(self):
        _, stanza = registry_with()
        stanza["db"]["registry_ref"] = "ghcr.io/crow50/doom-db:main"
        self.assertTrue(any("immutable" in p for p in rc.well_formed(stanza)))

    def test_both_images_and_both_platforms_are_required(self):
        _, stanza = registry_with()
        del stanza["clamav"]
        self.assertTrue(any("clamav" in p for p in rc.well_formed(stanza)))
        _, stanza = registry_with()
        del stanza["db"]["platforms"]["linux/arm64"]
        self.assertTrue(any("exactly" in p for p in rc.well_formed(stanza)))
        self.assertTrue(rc.well_formed(None))

    def test_another_owners_image_is_refused(self):
        _, stanza = registry_with()
        stanza["db"]["registry_ref"] = "ghcr.io/someone-else/doom-db@sha256:" + "a" * 64
        self.assertTrue(rc.well_formed(stanza))


class WorkflowTests(unittest.TestCase):
    def test_the_tag_path_verifies_and_promotes_db_and_clamav_by_digest(self):
        step = WORKFLOW[WORKFLOW.index("Promote the reviewed db and clamav images"):]
        step = step[:step.index("\n  build-and-push-support-images")] if "\n  build-and-push-support-images" in step else step
        self.assertIn("if: github.ref_type == 'tag'", step)
        self.assertIn("python3 tools/release_candidate.py verify", step)
        self.assertIn("docker buildx imagetools create", step)
        self.assertNotIn("docker build ", step)
        self.assertNotIn("push-by-digest", step)


if __name__ == "__main__":
    unittest.main()
