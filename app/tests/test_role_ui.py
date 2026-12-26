"""A page offers only the actions the signed-in role may take (#67, D-55).

The server already refuses what a role may not do (tests/test_roles.py). This is the
other half: it does not show the control either. For every role it opens the pages
people use, finds every link and form on them, resolves each to its route, and fails
when the route needs more than the role holds. The pages are crawled, not listed by
control, so a button added tomorrow is held to the same rule.
"""

from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urlsplit

import pytest
from test_roles import ROLES, sign_in_as, url_for_endpoint, world  # noqa: F401  (fixtures)
from werkzeug.exceptions import HTTPException

from doom.security import roles

PAGES = (
    "main.index", "locations.index", "locations.detail", "items.index", "items.detail",
    "items.trash_view", "checkouts.index", "search.index", "nfc.index",
)


class Controls(HTMLParser):
    """Every internal link (GET) and form (its own method) on a page."""

    def __init__(self):
        super().__init__()
        self.found: list[tuple[str, str]] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.found.append((a["href"], "GET"))
        elif tag == "form":
            self.found.append((a.get("action") or "", (a.get("method") or "GET").upper()))


def needed_role(app, target, method):
    path = urlsplit(target).path
    if not path.startswith("/") or path.startswith("//"):
        return None
    try:
        endpoint, _ = app.url_map.bind("localhost").match(path, method=method)
    except HTTPException:
        return None
    rule = roles.ROUTE_ACCESS.get(endpoint)
    if rule in (None, roles.SELF, roles.PUBLIC):
        return None
    permission = rule.get(method) if isinstance(rule, dict) else rule
    return endpoint, roles.PERMISSIONS.get(permission) if permission else None


@pytest.mark.parametrize("role", ROLES)
def test_no_page_offers_a_role_an_action_it_cannot_take(app, client, world, role):  # noqa: F811
    sign_in_as(client, world, role)
    offered = []
    for endpoint in PAGES:
        response = client.get(url_for_endpoint(app, world, endpoint))
        if response.status_code != 200:
            continue
        parser = Controls()
        parser.feed(response.get_data(as_text=True))
        for target, method in parser.found:
            found = needed_role(app, target, method)
            if found and found[1] and roles.role_rank(role) < roles.role_rank(found[1]):
                offered.append(f"{endpoint}: {method} {target} -> {found[0]} needs {found[1]}")
    assert not offered, "\n".join(sorted(set(offered)))
