#!/usr/bin/env python3
"""Pre-flight for topology C: say what is wrong before the first ACME attempt.

`make verify-public-reachability` (#38). Topology C is this stack's own Caddy
getting a certificate from Let's Encrypt, which needs the CA to reach the host
on ports 80 and 443 from the internet. When that fails, "connection refused" on
both ports looks the same whether DNS has not propagated, the ISP is doing CGNAT,
a firewall is in the way or the router forwards to the wrong port. This tells
those apart where it can, locally, and says plainly what it cannot know.

Local only, by design. The one thing looked up is `DOOM_DOMAIN`, through this
host's resolver; the only connections made are to Caddy's own listeners on
127.0.0.1. Nothing goes to a third-party reachability service or to the CA: the
hostname is not in Certificate Transparency logs until a certificate is issued,
and this project treats a public hostname as sensitive. Whether the outside path
works is therefore always reported as unverified, and the last line says how to
check it by hand.

Exit status is 1 only on a definite failure: the name does not resolve, or it
resolves only to addresses nobody outside can reach. Warnings never fail it.

`--warn-only` is the `make up` hook. It prints nothing unless a check FAILED,
then prints that failure and a pointer to the checklist, and always exits 0:
it must never stop the stack from starting.

Output carries no secrets: the environment is read for three variables
(DOOM_DOMAIN, HTTP_PORT, HTTPS_PORT) and nothing else.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Mapping, Optional, Sequence, TextIO

CONF_D = Path(__file__).resolve().parents[1] / "caddy" / "conf.d"

# RFC 6598 shared address space: what an ISP's carrier-grade NAT hands out.
# Python does not call it private, but nothing outside can route to it.
CGNAT = ipaddress.ip_network("100.64.0.0/10")

CHECKLIST = "the topology C checklist in caddy/conf.d/README.md"

UNVERIFIED = (
    "outside reachability is UNVERIFIED: this only looked at DNS and at this "
    "host. Test from a network outside your LAN (a phone on cellular data), "
    "against ports 80 and 443 as the CA sees them - a same-LAN result is "
    "unreliable either way because of hairpin NAT."
)


def non_public_reason(address: str) -> Optional[str]:
    """Why nobody outside can reach `address`, or None if it looks public."""
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT:
        return "in 100.64.0.0/10, the carrier-grade NAT (CGNAT) range"
    if ip.is_private:
        return "private"
    if not ip.is_global:
        return "not publicly routable"
    return None


def _directives(path: Path) -> Iterable[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            yield line


def nothing_to_check(domain: Optional[str], confd: Path) -> Optional[str]:
    """The reason this check does not apply, or None when it does."""
    name = (domain or "").strip().lower()
    if not name or name == "localhost" or name.endswith(".localhost"):
        return "DOOM_DOMAIN is localhost, which Caddy serves from its own internal CA"

    for path in sorted((confd / "site").glob("*.caddy")):
        for line in _directives(path):
            match = re.match(r"tls\s+(\S+)", line)
            if not match:
                continue
            first = match.group(1)
            if first == "internal":
                return "a `tls internal` line makes Caddy use its own CA, not ACME"
            if "@" not in first and first != "{":
                return f"{path.name} gives Caddy a certificate, so it will not ask a CA for one"

    for path in sorted(confd.glob("*.caddy")) + sorted((confd / "site").glob("*.caddy")):
        if any(line.startswith("trusted_proxies") for line in _directives(path)):
            return (
                f"{path.name} declares a trusted proxy, so something else "
                "terminates TLS (topology A)"
            )
    return None


@dataclass
class Report:
    lines: list[tuple[str, str]] = field(default_factory=list)

    def add(self, level: str, text: str) -> None:
        self.lines.append((level, text))

    @property
    def exit_code(self) -> int:
        return 1 if any(level == "fail" for level, _ in self.lines) else 0


def check(
    domain: str,
    http_port: int,
    https_port: int,
    resolver: Callable[[str], Sequence[str]],
    listening: Callable[[int], bool],
) -> Report:
    report = Report()

    try:
        addresses = list(dict.fromkeys(resolver(domain)))
    except OSError:
        addresses = []

    if not addresses:
        report.add(
            "fail",
            f"{domain} does not resolve. Create the DNS record first, and "
            "allow for it to propagate; Let's Encrypt cannot find a name "
            "that is not there.",
        )
    else:
        verdicts = [(a, non_public_reason(a)) for a in addresses]
        public = [a for a, reason in verdicts if reason is None]
        bad = [f"{a} ({reason})" for a, reason in verdicts if reason is not None]
        if public:
            report.add("pass", f"{domain} resolves to {', '.join(public)}")
            for entry in bad:
                report.add(
                    "warn",
                    f"{domain} also resolves to {entry}; the CA will retry over "
                    "the public address, but remove the stray record",
                )
        else:
            report.add(
                "fail",
                f"{domain} resolves only to {', '.join(bad)}, which nobody outside "
                "your network can reach. CGNAT means the ISP has no inbound path to "
                "you at all; a private address can also mean split-horizon DNS, in "
                "which case this is the inside view - check the public record from "
                "outside.",
            )

    for name, port in (("HTTP_PORT", http_port), ("HTTPS_PORT", https_port)):
        if listening(port):
            report.add("pass", f"Caddy is listening on 127.0.0.1:{port} ({name})")
        else:
            report.add(
                "warn",
                f"nothing is listening on 127.0.0.1:{port} ({name}) - is the stack "
                "up? (make up)",
            )

    if (http_port, https_port) == (80, 443):
        report.add(
            "info",
            "forward: external 80 and 443 reach this host on its own ports 80 and "
            "443; no remapping is needed",
        )
    else:
        report.add(
            "info",
            f"forward on your router: external 80 -> this host:{http_port}, "
            f"external 443 -> this host:{https_port}",
        )

    report.add("info", UNVERIFIED)
    return report


def system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def local_listener(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            return True
    except OSError:
        return False


PREFIX = {"pass": "  ok: ", "warn": "  WARN: ", "fail": "FAIL: ", "info": "  note: "}


def _port(env: Mapping[str, str], name: str, default: int) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    if not raw.isdigit() or not 0 < int(raw) < 65536:
        raise ValueError(f"{name} is {raw!r}, which is not a port number")
    return int(raw)


def main(
    argv: Sequence[str],
    env: Optional[Mapping[str, str]] = None,
    confd: Path = CONF_D,
    resolver: Callable[[str], Sequence[str]] = system_resolver,
    listening: Callable[[int], bool] = local_listener,
    out: Optional[TextIO] = None,
) -> int:
    env = os.environ if env is None else env
    out = sys.stdout if out is None else out
    warn_only = "--warn-only" in argv
    domain = env.get("DOOM_DOMAIN") or "localhost"

    reason = nothing_to_check(domain, confd)
    if reason:
        if not warn_only:
            print(f"nothing to check: {reason}.", file=out)
        return 0

    try:
        http_port = _port(env, "HTTP_PORT", 80)
        https_port = _port(env, "HTTPS_PORT", 443)
    except ValueError as exc:
        report = Report([("fail", str(exc)), ("info", UNVERIFIED)])
    else:
        report = check(domain, http_port, https_port, resolver, listening)

    if warn_only:
        failed = [text for level, text in report.lines if level == "fail"]
        if failed:
            for text in failed:
                print(f"WARNING: public-reachability pre-flight: {text}", file=out)
            print(
                f"  The stack will start anyway. See {CHECKLIST}, "
                "or run: make verify-public-reachability",
                file=out,
            )
        return 0

    print(f"checking {domain} (local checks only; nothing leaves this host)...", file=out)
    for level, text in report.lines:
        print(f"{PREFIX[level]}{text}", file=out)
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
