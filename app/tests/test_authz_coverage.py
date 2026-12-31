"""Ownership enforcement, checked across every route rather than asserted.

The ledger used to answer object-level authorization with "No IDOR" and point at
``get_owned_or_404()``.  A helper existing proves nothing about the routes that
forget to call it, and an audit said so.  This module replaces the claim with two
checks that can fail:

* :class:`TestEveryEndpointIsClassified` walks ``app.url_map`` and requires every
  endpoint to be accounted for by name, with its scoping mechanism recorded.  A
  new route is a failure until someone says which mechanism protects it, so the
  mapping cannot quietly fall behind the code the way the documentation did.

* :class:`TestCrossAccountAccess` signs in as bob and asks for alice's objects
  through every route that takes an object id.  This is the property 4.2.1
  actually describes, and it does not care how any given view is implemented.
"""

from __future__ import annotations

import inspect

import pytest
from conftest import login

from doom.extensions import db
from doom.models import Attachment, DocLink

# --- scoping mechanisms -------------------------------------------------------

VETTED = "vetted"           # calls get_owned_or_404 / get_owned_for_update / owned_query
DELEGATED = "delegated"     # calls a module-level query builder that does
MOVEMENTS = "movements"     # hands ids to doom.movements, which owner-scopes both ends
NODE = "node"               # hands the kind and id to doom.nodes, which owner-scopes the lookup
HAND_ROLLED = "hand-rolled"  # writes the ownership predicate inline
NO_OBJECT = "no-object"     # reaches no user-owned row addressed by the request
CAPABILITY = "capability"   # deliberately unauthenticated, guarded by a token

VETTED_HELPERS = ("get_owned_or_404", "get_owned_for_update", "owned_query")

#: Every endpoint in the application and what stops it serving someone else's
#: row.  The comment on a non-vetted entry is the justification; a reviewer
#: disagreeing with one of those six is the point of writing them down.
SCOPING: dict[str, str] = {
    "static": NO_OBJECT,

    "main.index": NO_OBJECT,
    "main.healthz": NO_OBJECT,
    "main.robots": NO_OBJECT,

    "auth.register": NO_OBJECT,
    "auth.login": NO_OBJECT,
    "auth.login_passkey_begin": NO_OBJECT,      # unauthenticated; discoverable challenge (no user lookup)
    "auth.login_passkey_complete": NO_OBJECT,   # unauthenticated; guarded by signed WebAuthn assertion
    "auth.reset": NO_OBJECT,                    # unauthenticated; guarded by a one-time code
    "auth.reset_request": NO_OBJECT,            # unauthenticated; generic anti-enumeration response
    "auth.reset_email": NO_OBJECT,              # unauthenticated; guarded by a single-use token
    "auth.change_password": NO_OBJECT,          # acts on current_user only
    # Reads a UserSession by an id that came from this visitor's own signed
    # cookie, then still compares user_id before revoking it.
    "auth.logout": HAND_ROLLED,

    # The account pages are scoped by user_id / actor_user_id rather than
    # owner_id, because UserSession and AuditLog have no owner_id column - the
    # helper is inapplicable to them by construction.
    # Workspaces: everything acts on the workspace named by the session, which is
    # checked against the memberships in the database. A member or invitation id from
    # the URL is looked up inside that workspace, so an id from another one is a 404.
    "workspaces.index": NO_OBJECT,
    "workspaces.switch": HAND_ROLLED,           # only a workspace the user belongs to
    "workspaces.join": HAND_ROLLED,             # a code, hashed and compared; generic refusal
    "workspaces.leave": HAND_ROLLED,
    "workspaces.invite_create": NO_OBJECT,
    "workspaces.invite_revoke": HAND_ROLLED,    # the invitation is looked up in this workspace
    "workspaces.member_role": HAND_ROLLED,      # the member is looked up in this workspace
    "workspaces.member_remove": HAND_ROLLED,
    "workspaces.member_reactivate": HAND_ROLLED,
    "workspaces.settings": NO_OBJECT,           # the workspace is the session's, never the request's
    "workspaces.audit": NO_OBJECT,              # reads the session's workspace only; owners only (roles table)

    "account.profile": HAND_ROLLED,
    "account.send_email_verification": NO_OBJECT,  # acts on current_user only
    "account.verify_email": NO_OBJECT,             # acts on current_user only
    "account.passkeys": HAND_ROLLED,               # scoped by UserPasskey.user_id == current_user.id
    "account.passkey_register_begin": HAND_ROLLED,
    "account.passkey_register_complete": HAND_ROLLED,
    "account.passkey_rename": HAND_ROLLED,         # UserPasskey.user_id == current_user.id
    "account.passkey_delete": HAND_ROLLED,         # UserPasskey.user_id == current_user.id
    "account.revoke_session": HAND_ROLLED,
    "account.activity": HAND_ROLLED,
    "account.export_csv": HAND_ROLLED,

    "locations.index": VETTED,
    "locations.detail": VETTED,
    "locations.create": VETTED,                 # parent id is checked
    "locations.edit": VETTED,
    "locations.delete": VETTED,

    "items.index": VETTED,
    "checkouts.index": VETTED,                  # owned_query(Item) joined to its checkouts
    "imports.index": NO_OBJECT,                 # addresses no row
    "imports.template": NO_OBJECT,
    "imports.preview": NO_OBJECT,               # reads an upload; owner-scopes the location paths
    "imports.commit": MOVEMENTS,                # creates every item through movements.capture
    "items.detail": VETTED,
    "items.barcode_lookup": VETTED,
    "items.quick": MOVEMENTS,                   # the destination Location is checked there
    "items.create": MOVEMENTS,                  # the destination Location is checked there
    "items.edit": VETTED,
    "items.adjust": VETTED,
    "items.move": VETTED,                       # both ends checked
    "items.checkout": VETTED,                   # get_owned_for_update
    "items.quick_checkout": VETTED,             # get_owned_for_update
    "items.batch_checkout": VETTED,             # get_owned_for_update, per item
    "items.check_in": VETTED,
    "items.delete": VETTED,
    "items.restore": VETTED,                    # get_owned_or_404(..., include_trashed=True)
    "items.trash_view": HAND_ROLLED,            # trash.trashed_items(current_workspace_id())
    "items.trash_empty": HAND_ROLLED,           # trash.purge_eligible(current_workspace_id())

    "labels.label": NODE,
    "labels.sheet": VETTED,
    "labels.share_sheet": VETTED,               # get_owned_or_404 per id, then the password
    "labels.rotate": NODE,

    "links.add": NODE,
    "links.delete": NODE,                       # node checked; the link is scoped by the node

    "files.upload": NODE,
    "files.download": VETTED,
    "files.thumbnail": VETTED,
    "files.delete": VETTED,
    "files.set_cover": VETTED,

    # Listing is scoped inline; registration goes through the helper.
    "nfc.index": HAND_ROLLED,
    "nfc.register": NODE,

    # index() delegates to search_items()/search_locations(), both of which
    # start from owned_query() - see the module docstring in search.py.
    "search.index": DELEGATED,

    # Second factor. auth.verify is reachable without a session on purpose -
    # it is half of a sign-in - and is scoped by the pending marker it reads,
    # which names an account, expires in five minutes and grants nothing on
    # its own. Everything under /account/two-factor is login_required and
    # additionally re-authenticates (ASVS 5.0.0-7.5.1).
    "auth.verify": CAPABILITY,
    # Every one of these acts on current_user and reaches no row addressed by
    # the request, exactly like auth.change_password - so the helper is
    # inapplicable rather than forgotten. Each additionally re-authenticates
    # before it changes anything (ASVS 5.0.0-7.5.1).
    "account.two_factor": NO_OBJECT,
    "account.two_factor_begin": NO_OBJECT,
    "account.two_factor_confirm": NO_OBJECT,
    "account.two_factor_disable": NO_OBJECT,
    "account.regenerate_recovery_codes": NO_OBJECT,
    "account.delete": NO_OBJECT,

    # The token is the credential (T-36). Unauthenticated by design, and the
    # response is built from a reduced dict with no owner in it.
    #
    # The credential no longer travels in the URL: unlock() serves the page a
    # scanned label lands on, open_share() takes the code out of the POST body
    # and files it in the visitor's signed session, and view() addresses that
    # entry by a handle which is worth nothing without the cookie holding it
    # (ASVS 14.2.1). Each still resolves the token on the request, so none of
    # them reaches a row that is not marked shared.
    "share.unlock": CAPABILITY,
    "share.open_share": CAPABILITY,
    "share.view": CAPABILITY,
}


class TestEveryEndpointIsClassified:
    def test_no_endpoint_is_unaccounted_for(self, app):
        """A new route must be classified before it can ship.

        This is the check that makes the 4.2.1 claim maintainable: without it,
        adding a view that queries by id and forgets the ownership predicate
        breaks nothing and no test notices.
        """
        live = {rule.endpoint for rule in app.url_map.iter_rules()}
        unclassified = sorted(live - set(SCOPING))
        removed = sorted(set(SCOPING) - live)

        assert not unclassified, (
            "these endpoints are not in SCOPING - record how each one is scoped: "
            f"{unclassified}"
        )
        assert not removed, (
            f"SCOPING names endpoints that no longer exist: {removed}"
        )

    @pytest.mark.parametrize(
        "endpoint",
        sorted(name for name, how in SCOPING.items() if how == VETTED),
    )
    def test_vetted_endpoints_still_call_a_helper(self, app, endpoint):
        """A route classified as vetted must actually use the vetted mechanism."""
        source = inspect.getsource(app.view_functions[endpoint])
        assert any(helper in source for helper in VETTED_HELPERS), (
            f"{endpoint} is classified {VETTED!r} but calls none of "
            f"{VETTED_HELPERS}"
        )

    @pytest.mark.parametrize(
        "endpoint",
        sorted(name for name, how in SCOPING.items() if how == MOVEMENTS),
    )
    def test_endpoints_that_hand_ids_to_movements_still_do(self, app, endpoint):
        """Classified as scoped by ``doom.movements``, so the view must call it.

        Whether the module scopes both ends is proved against the module itself
        (``test_movements.TestOwnership``); this only keeps the classification
        honest if someone writes the destination straight onto the row again.
        """
        source = inspect.getsource(app.view_functions[endpoint])
        assert "movements.capture(" in source, (
            f"{endpoint} is classified {MOVEMENTS!r} but does not call movements.capture"
        )

    @pytest.mark.parametrize(
        "endpoint",
        sorted(name for name, how in SCOPING.items() if how == NODE),
    )
    def test_endpoints_that_look_up_a_node_still_go_through_doom_nodes(self, app, endpoint):
        """Classified as scoped by ``doom.nodes``, so the view must call it.

        Whether the lookup is owner-scoped is proved against the module itself
        (next test and ``test_nodes.TestLookup``); this only keeps the
        classification honest if someone loads a node by id inline again.
        """
        source = inspect.getsource(app.view_functions[endpoint])
        assert "nodes.get_node_or_404(" in source, (
            f"{endpoint} is classified {NODE!r} but does not call nodes.get_node_or_404"
        )

    def test_the_node_lookup_goes_through_the_vetted_helper(self):
        from doom import nodes

        assert "get_owned_or_404(" in inspect.getsource(nodes.get_node_or_404)

    def test_delegated_endpoints_reach_a_helper_in_their_module(self, app):
        for endpoint, how in SCOPING.items():
            if how != DELEGATED:
                continue
            module = inspect.getmodule(app.view_functions[endpoint])
            source = inspect.getsource(module)
            assert any(helper in source for helper in VETTED_HELPERS), (
                f"{endpoint} delegates, but its module calls no vetted helper"
            )


class TestCrossAccountAccess:
    """bob asks for alice's objects, through every route that takes an id."""

    @staticmethod
    def _paths(item_id, location_id, attachment_id, link_id, checkout_id):
        """(method, path) for every route addressing a specific object."""
        return [
            ("GET", f"/items/{item_id}"),
            ("GET", f"/items/{item_id}/edit"),
            ("POST", f"/items/{item_id}/edit"),
            ("POST", f"/items/{item_id}/adjust"),
            ("POST", f"/items/{item_id}/move"),
            ("POST", f"/items/{item_id}/checkout"),
            ("POST", f"/items/{item_id}/return/{checkout_id}"),
            ("POST", f"/items/{item_id}/delete"),
            ("POST", f"/items/{item_id}/restore"),
            ("POST", f"/links/item/{item_id}"),
            ("POST", f"/links/item/{item_id}/{link_id}/delete"),
            ("GET", f"/locations/{location_id}"),
            ("GET", f"/locations/{location_id}/edit"),
            ("POST", f"/locations/{location_id}/edit"),
            ("POST", f"/locations/{location_id}/delete"),
            ("POST", f"/links/location/{location_id}"),
            ("POST", f"/links/location/{location_id}/{link_id}/delete"),
            ("GET", f"/files/{attachment_id}"),
            ("GET", f"/files/{attachment_id}/thumb"),
            ("POST", f"/files/{attachment_id}/delete"),
            ("POST", f"/files/upload/item/{item_id}"),
            ("GET", f"/labels/item/{item_id}"),
            ("POST", f"/labels/item/{item_id}/rotate"),
            # labels.sheet takes repeatable ?location= / ?item=, which is what
            # templates/labels/label.html builds. Getting the parameter name
            # wrong makes the selection empty, and an empty sheet redirects
            # rather than 404s - so the wrong name silently tests nothing.
            ("GET", f"/labels/sheet?location={location_id}"),
            ("GET", f"/labels/sheet?item={item_id}"),
            ("POST", f"/nfc/register/item/{item_id}"),
        ]

    def test_bob_gets_404_everywhere(
        self, client, alice, bob, alice_item, alice_bin
    ):
        attachment = Attachment(
            owner_id=alice.id,
            item_id=alice_item.id,
            kind="photo",
            stored_name="deadbeef.jpg",
            thumbnail_name="deadbeef-thumb.jpg",
            original_name="photo.jpg",
            content_type="image/jpeg",
            byte_size=1024,
            sha256="0" * 64,
        )
        link = DocLink(item_id=alice_item.id, label="manual", url="https://example.invalid/m")
        db.session.add_all([attachment, link])
        db.session.commit()

        paths = self._paths(
            alice_item.id, alice_bin.id, attachment.id, link.id, alice_item.id
        )

        login(client, "bob")

        leaked = []
        for method, path in paths:
            response = client.open(path, method=method)
            # 404 is the required answer. 405 means the route does not accept
            # this verb, which is fine; anything else is a leak or a crash.
            if response.status_code not in (404, 405):
                leaked.append((method, path, response.status_code))

        assert not leaked, f"cross-account access did not 404: {leaked}"
