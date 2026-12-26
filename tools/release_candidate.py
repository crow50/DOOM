#!/usr/bin/env python3
"""The reviewed identity of the support images a release promotes (#80, slice B; D-67).

docs/security/release-candidate.json names the app image as before. For db and
clamav, which are published as multi-arch indexes (D-66), it names the index by
its digest and records the image ID (the config digest) of each platform build:

    "support_images": {
      "db": {"registry_ref": "ghcr.io/crow50/doom-db@sha256:<index digest>",
             "platforms": {"linux/amd64": "sha256:<config>", "linux/arm64": "sha256:<config>"}},
      "clamav": {...}
    }

  propose --tag main-<sha>   print that stanza for the images CI published at a tag
  verify                     check the file's stanza against the registry
  verify --offline           only check it is well formed

A release promotes what `verify` accepts and nothing else. Proposing is not
reviewing: the stanza reaches the file by a pull request, and the review is that
pull request, as for the app image.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / "docs" / "security" / "release-candidate.json"
OWNER = "crow50"
SUPPORT = ("db", "clamav")
PLATFORMS = ("linux/amd64", "linux/arm64")
DIGEST = r"sha256:[a-f0-9]{64}"


def ref_pattern(name):
    return re.compile(rf"ghcr\.io/{OWNER}/doom-{name}@({DIGEST})")


def fetch_raw(ref):
    """The manifest exactly as the registry holds it (bytes), through buildx."""
    out = subprocess.run(["docker", "buildx", "imagetools", "inspect", "--raw", ref],
                         check=True, capture_output=True)
    return out.stdout


def _digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def index_of(name, reference, fetch=fetch_raw):
    """{platform: config digest} of an index, after checking its bytes hash to its digest."""
    match = ref_pattern(name).fullmatch(reference or "")
    if not match:
        raise ValueError(f"{name}: not an immutable ghcr.io/{OWNER}/doom-{name}@sha256 reference")
    raw = fetch(reference)
    if _digest(raw) != match.group(1):
        raise ValueError(f"{name}: the registry's index does not hash to {match.group(1)}")
    index = json.loads(raw)
    found = {}
    for entry in index.get("manifests", []):
        platform = entry.get("platform", {})
        key = f"{platform.get('os')}/{platform.get('architecture')}"
        if key not in PLATFORMS:
            continue                      # BuildKit's attestation manifests are unknown/unknown
        if key in found:
            raise ValueError(f"{name}: {key} appears twice in the index")
        child = f"ghcr.io/{OWNER}/doom-{name}@{entry['digest']}"
        child_raw = fetch(child)
        if _digest(child_raw) != entry["digest"]:
            raise ValueError(f"{name}: {key} manifest does not hash to {entry['digest']}")
        found[key] = json.loads(child_raw)["config"]["digest"]
    missing = [p for p in PLATFORMS if p not in found]
    if missing:
        raise ValueError(f"{name}: the index has no {', '.join(missing)}")
    return found


def well_formed(stanza):
    """Problems with the shape of support_images, with no registry access."""
    problems = []
    if not isinstance(stanza, dict):
        return ["support_images is missing"]
    for name in SUPPORT:
        entry = stanza.get(name)
        if not isinstance(entry, dict):
            problems.append(f"{name}: no reviewed identity recorded")
            continue
        if not ref_pattern(name).fullmatch(entry.get("registry_ref") or ""):
            problems.append(f"{name}: registry_ref must be an immutable ghcr.io/{OWNER}/doom-{name}@sha256 reference")
        platforms = entry.get("platforms")
        if not isinstance(platforms, dict) or set(platforms) != set(PLATFORMS) \
                or not all(re.fullmatch(DIGEST, str(v)) for v in platforms.values()):
            problems.append(f"{name}: platforms must give an image ID for exactly {' and '.join(PLATFORMS)}")
    return problems


def verify(stanza, fetch=fetch_raw):
    problems = well_formed(stanza)
    if problems:
        return problems
    for name in SUPPORT:
        try:
            actual = index_of(name, stanza[name]["registry_ref"], fetch)
        except (ValueError, KeyError, subprocess.CalledProcessError) as error:
            problems.append(str(error))
            continue
        for platform in PLATFORMS:
            if actual[platform] != stanza[name]["platforms"][platform]:
                problems.append(f"{name}: {platform} is {actual[platform]}, the reviewed image ID is "
                                f"{stanza[name]['platforms'][platform]}")
    return problems


def propose(tag, fetch=fetch_raw):
    stanza = {}
    for name in SUPPORT:
        image = f"ghcr.io/{OWNER}/doom-{name}"
        raw = fetch(f"{image}:{tag}")
        reference = f"{image}@{_digest(raw)}"
        stanza[name] = {"registry_ref": reference, "platforms": index_of(name, reference, fetch)}
    return stanza


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("propose")
    p.add_argument("--tag", required=True, help="a tag CI pushed, for example main-<sha>")
    v = sub.add_parser("verify")
    v.add_argument("--offline", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "propose":
        print(json.dumps({"support_images": propose(args.tag)}, indent=2))
        return 0
    stanza = json.loads(CANDIDATE.read_text()).get("support_images")
    problems = well_formed(stanza) if args.offline else verify(stanza)
    for problem in problems:
        print(f"FAIL: {problem}")
    if not problems:
        print("support images: reviewed identities match the registry" if not args.offline
              else "support images: well formed")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
