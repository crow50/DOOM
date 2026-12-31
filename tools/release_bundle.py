#!/usr/bin/env python3
"""The release bundle: a compose file that runs published images, and what it needs beside it (#80, slice C).

    python3 tools/release_bundle.py build [--version X.Y.Z] [--out DIR]
        [--app REF --db REF --clamav REF]
    python3 tools/release_bundle.py check BUNDLE_DIR

`build` renders docker-compose.yml from the repository's own, so what an operator runs is
what CI tested and nothing is written twice: the three services CI builds (web, db, clamav)
and the two that reuse the web image (migrate, lookup) take an image reference pinned by
digest; the developer-only services (migrate-dev, test) are left out. Everything else in the
file, comments included, is carried over as it is. The references come from
docs/security/release-candidate.json, the reviewed identities slice B put there. While those
are null the build refuses, exactly as a release does. Explicit --app/--db/--clamav are for
trying a bundle on a commit CI published (python3 tools/release_candidate.py propose).

The bundle holds docker-compose.yml, .env.example, init.sh (the script behind `make init`),
the Caddy and database files the compose file mounts, a README for the operator, and
MANIFEST.json (what it was built from). It is a .tar.gz with fixed order, owner and times, so
the same inputs make the same bytes, and a SHA256SUMS file beside it.

`check` reads a bundle the way Compose will: no build contexts, no unpinned image of ours,
every bind mount present, no services left that need a checkout.
"""
import argparse
import gzip
import hashlib
import io
import json
import pathlib
import re
import subprocess
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release_candidate as rc  # noqa: E402

OWNER = rc.OWNER
APP_REF = re.compile(rf"ghcr\.io/{OWNER}/doom-organizer@{rc.DIGEST}")
DEV_ONLY = ("migrate-dev", "test")
BUILT = {"db": "./db", "clamav": "./clamav"}          # service -> its build context
SHARED_IMAGE = "doom-web"                              # web builds it; migrate and lookup reuse it
FILES_FROM_REPO = ("caddy", "db/init")                 # tracked files copied as they are
BUNDLE_README = """\
# D.O.O.M. {version}

This bundle runs published images, pinned by digest, with plain `docker compose`. It needs
Docker with the compose plugin, and `openssl` for the first step. It has no source code and
no build step. Which images, and the commit it was built from, are in `MANIFEST.json`.

## First run

1. `cp .env.example .env`, then set `DOOM_DOMAIN` and `PUBLIC_BASE_URL` in it. Labels bake the
   public address in for good, so set it before you print any.
2. `sh init.sh` creates `.env` values and `secrets/`: strong passwords, the key that seals
   two-factor seeds, and a private CA with certificates for the internal hops. It is safe to
   run again; it never replaces what exists. Keep a copy of `secrets/totp_key` and of the CA
   somewhere that is not this host.
3. `docker compose up -d`. It pulls the images, applies the migrations in the one-shot
   `migrate` service, and starts the rest once that has finished. Open `PUBLIC_BASE_URL`.

## Upgrading

Back up first (migrations are not always reversible). Take the new bundle, keep your `.env`
and `secrets/`, replace the other files, and run `docker compose pull && docker compose up -d`.

## What is not in here yet

`make backup`, `make restore` and the other contributor targets need a checkout of the
repository (docs/RESTORE.md). Running them from a bundle is tracked in #89.
"""


def render_compose(text, app, db, clamav):
    """The repository's compose file with image: in place of build:, dev services removed."""
    lines = text.split("\n")
    head = lines.index("services:")
    tail = next(i for i in range(head + 1, len(lines)) if re.match(r"^[a-z]", lines[i]))
    starts = [i for i in range(head + 1, tail) if re.match(r"^  [a-z][\w-]*:\s*$", lines[i])]
    blocks = []                                        # (name, first line, last line + 1)
    for n, start in enumerate(starts):
        first = start
        while first - 1 > head and re.match(r"^  #", lines[first - 1]):
            first -= 1                                 # the header comment above the service
        end = starts[n + 1] if n + 1 < len(starts) else tail
        blocks.append([lines[start].strip().rstrip(":"), first, end])
    names = [b[0] for b in blocks]
    for need in (*DEV_ONLY, *BUILT, "web", "migrate", "lookup", "mail"):
        if need not in names:
            raise ValueError(f"docker-compose.yml has no {need} service; update tools/release_bundle.py")
    out = lines[:head + 1]
    previous = head + 1
    for name, first, end in blocks:
        out += lines[previous:first]                   # blank lines and comments between services
        previous = end
        if name in DEV_ONLY:
            continue
        body = "\n".join(lines[first:end])
        if name == "web":
            body, n = re.subn(
                r"    # Named so `migrate` below runs[^\n]*\n(?:    #[^\n]*\n)*    image: doom-web\n    build:\n(?:      [^\n]*\n)+",
                f"    # The published image, by digest; migrate and lookup run the same one.\n    image: {app}\n", body + "\n")
            body = body.rstrip("\n")
            if n != 1:
                raise ValueError("web: the image/build block is not the shape release_bundle.py expects")
        elif name in ("migrate", "lookup", "mail"):
            body, n = re.subn(r"    image: doom-web\n", f"    image: {app}\n", body + "\n")
            body, m = re.subn(r"(?:    #[^\n]*\n)*    pull_policy: never\n", "", body)
            body = body.rstrip("\n")
            if n != 1 or m != 1:
                raise ValueError(f"{name}: expected one image: doom-web and one pull_policy: never")
        elif name in BUILT:
            ref = db if name == "db" else clamav
            body, n = re.subn(rf"    build:\n      context: {re.escape(BUILT[name])}\n", f"    image: {ref}\n", body + "\n")
            body = body.rstrip("\n")
            if n != 1:
                raise ValueError(f"{name}: the build block is not the shape release_bundle.py expects")
        out += body.split("\n")
    out += lines[previous:]
    return "\n".join(out)


def problems(compose_text, present, init_script):
    """What is wrong with a rendered compose file; present(path) says whether a bind-mount source exists,
    and init_script is the text of init.sh, which has to make every file under secrets/ the file reads.

    The file is read line by line, not parsed: the repository's compose file has one fixed layout (two-space
    services, four-space keys), and a line that stops matching is a reason to look, not to guess."""
    bad = []
    # init.sh loops over db, cache and web for the certificates; expand the loop variable
    expanded = "\n".join(init_script.replace("${svc}", svc) for svc in ("db", "cache", "web"))

    def provided(path):
        return present(path) or (path.startswith("secrets/") and path.removeprefix("secrets/") in expanded)

    section = service = None
    images = {}
    for line in compose_text.split("\n"):
        top = re.match(r"^([a-z][\w-]*):", line)
        if top:
            section, service = top.group(1), None
            continue
        if section == "services":
            named = re.match(r"^  ([a-z][\w-]*):\s*$", line)
            if named:
                service = named.group(1)
                images[service] = None
                continue
            key = re.match(r"^    (build|extends|pull_policy):", line)
            if key:
                bad.append(f"{service}: {key.group(1)} needs a checkout or a local build")
            image = re.match(r"^    image: (\S+)", line)
            if image:
                images[service] = image.group(1)
            mount = re.match(r"^\s+- (\./[^:\s]+):", line)
            if mount and not provided(mount.group(1)[2:]):
                bad.append(f"{service}: mounts {mount.group(1)}, which neither the bundle nor init.sh provides")
        elif section == "secrets":
            file = re.match(r"^    file: (\S+)", line)
            if file and not (file.group(1).startswith("./secrets/") and provided(file.group(1)[2:])):
                bad.append(f"secret file {file.group(1)}: init.sh does not make it")
    for name, image in images.items():
        if not image:
            bad.append(f"{name}: no image")
        elif "@sha256:" not in image:
            bad.append(f"{name}: image {image} is not pinned by digest")
    return bad


def tracked(prefix):
    out = subprocess.run(["git", "ls-files", "-z", "--", prefix], cwd=ROOT, check=True, capture_output=True, text=True)
    return sorted(p for p in out.stdout.split("\0") if p)


def version_of():
    match = re.search(r'^__version__ = "([^"]+)"', (ROOT / "app/doom/__init__.py").read_text(), re.M)
    return match.group(1)


def refs_from_candidate():
    data = json.loads(rc.CANDIDATE.read_text())
    support = data.get("support_images")
    if not data.get("registry_ref") or not support or not support.get("db") or not support.get("clamav"):
        raise SystemExit("release-candidate.json does not hold a reviewed identity for all three images yet "
                         "(app registry_ref and support_images). A bundle is built from reviewed images only; "
                         "to try one on a commit CI published, pass --app, --db and --clamav.")
    return data["registry_ref"], support["db"]["registry_ref"], support["clamav"]["registry_ref"]


def build(version, app, db, clamav):
    """{path: (bytes, mode)} for the bundle, in the order it is archived."""
    if not APP_REF.fullmatch(app):
        raise SystemExit(f"--app must be ghcr.io/{OWNER}/doom-organizer@sha256:<64 hex>, got {app}")
    for name, ref in (("db", db), ("clamav", clamav)):
        if not rc.ref_pattern(name).fullmatch(ref):
            raise SystemExit(f"--{name} must be ghcr.io/{OWNER}/doom-{name}@sha256:<64 hex>, got {ref}")
    files = {}
    compose = render_compose((ROOT / "docker-compose.yml").read_text(), app, db, clamav)
    banner = (f"# D.O.O.M. {version}: rendered from docker-compose.yml by tools/release_bundle.py. It runs the published\n"
              "# images below, by digest. Edit .env, not this file; upgrading replaces it.\n")
    files["docker-compose.yml"] = ((banner + compose).encode(), 0o644)
    files[".env.example"] = ((ROOT / ".env.example").read_bytes(), 0o644)
    files["init.sh"] = ((ROOT / "tools/init-secrets.sh").read_bytes(), 0o755)
    files["README.md"] = (BUNDLE_README.format(version=version).encode(), 0o644)
    for prefix in FILES_FROM_REPO:
        for path in tracked(prefix):
            source = ROOT / path
            files[path] = (source.read_bytes(), 0o755 if source.stat().st_mode & 0o100 else 0o644)
    bad = problems(files["docker-compose.yml"][0].decode(),
                   lambda p: any(f == p or f.startswith(p.rstrip("/") + "/") for f in files),
                   files["init.sh"][0].decode())
    if bad:
        raise SystemExit("the rendered compose file is not runnable from a bundle:\n  " + "\n  ".join(bad))
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    manifest = {"version": version, "source_commit": commit,
                "images": {"app": app, "db": db, "clamav": clamav},
                "files": {p: hashlib.sha256(files[p][0]).hexdigest() for p in sorted(files)}}
    files["MANIFEST.json"] = ((json.dumps(manifest, indent=2) + "\n").encode(), 0o644)
    return dict(sorted(files.items()))


def archive(version, files):
    """A reproducible .tar.gz: sorted, owner root, time zero."""
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path, (data, mode) in files.items():
            info = tarfile.TarInfo(f"doom-{version}/{path}")
            info.size, info.mode, info.mtime = len(data), mode, 0
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def cmd_build(args):
    version = args.version or version_of()
    given = [args.app, args.db, args.clamav]
    if any(given) and not all(given):
        raise SystemExit("give --app, --db and --clamav together, or none of them")
    app, db, clamav = given if all(given) else refs_from_candidate()
    files = build(version, app, db, clamav)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    tarball = out / f"doom-{version}-bundle.tar.gz"
    blob = archive(version, files)
    tarball.write_bytes(blob)
    (out / f"doom-{version}-bundle.tar.gz.sha256").write_text(f"{hashlib.sha256(blob).hexdigest()}  {tarball.name}\n")
    print(f"wrote {tarball} ({len(files)} files)")


def cmd_check(args):
    root = pathlib.Path(args.dir)
    bad = problems((root / "docker-compose.yml").read_text(), lambda p: (root / p).exists(),
                   (root / "init.sh").read_text())
    manifest = json.loads((root / "MANIFEST.json").read_text())
    for path, digest in manifest["files"].items():
        if hashlib.sha256((root / path).read_bytes()).hexdigest() != digest:
            bad.append(f"{path} differs from MANIFEST.json")
    if bad:
        raise SystemExit("\n".join(bad))
    print("ok")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--version")
    b.add_argument("--out", default="dist")
    for name in ("app", "db", "clamav"):
        b.add_argument(f"--{name}")
    b.set_defaults(fn=cmd_build)
    c = sub.add_parser("check")
    c.add_argument("dir")
    c.set_defaults(fn=cmd_check)
    args = parser.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
